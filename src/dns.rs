//! DNS 劫持服务：把所有 A 查询解析到指定 IP。
//!
//! 其余类型（AAAA / HTTPS / MX / ...）回 NOERROR 空答案，让客户端按标准
//! 行为回落到 A —— 而不是给每条查询都塞一条类型不匹配的 A 记录
//! （严格客户端会判 malformed）。
//!
//! 同时支持 UDP 与 TCP（大响应/被截断的客户端会按 RFC 1035 走 TCP 重试），
//! 并带来源 ACL，避免把「万能解析」暴露给整个网络。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::DnsConfig;
use crate::net::Network;
use crate::{log_debug, log_info, log_warn};

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_ANY: u16 = 255;
const QTYPE_OPT: u16 = 41;
const MAX_UDP: usize = 512;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

fn qtype_name(t: u16) -> String {
    match t {
        QTYPE_A => "A".into(),
        QTYPE_AAAA => "AAAA".into(),
        QTYPE_ANY => "ANY".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        65 => "HTTPS".into(),
        other => other.to_string(),
    }
}

/// 解析出来的问题段。
#[derive(Debug, Clone)]
pub struct Question {
    pub name: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
}

/// 一个最小的 DNS 报文视图：只解析头 + 第一个问题，够这个用途了。
#[derive(Debug)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub questions: Vec<Question>,
    /// OPT 记录里的 UDP 预算（没有 OPT 就是 None）
    pub edns_budget: Option<u16>,
    /// OPT 里的 ext_rcode / version / DO 位
    pub edns_ext_rcode: u8,
    pub edns_version: u8,
    pub edns_do: bool,
}

impl Message {
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 12 {
            return Err("报文短于 DNS 头".into());
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        let qdcount = u16::from_be_bytes([data[4], data[5]]);
        let ancount = u16::from_be_bytes([data[6], data[7]]);
        let nscount = u16::from_be_bytes([data[8], data[9]]);
        let arcount = u16::from_be_bytes([data[10], data[11]]);

        let mut pos = 12usize;
        let mut questions = Vec::new();
        for _ in 0..qdcount {
            let (name, next) = read_name(data, pos)?;
            pos = next;
            if pos + 4 > data.len() {
                return Err("问题段被截断".into());
            }
            let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let qclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
            pos += 4;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }

        // 跳过 answer / authority，扫 additional 找 OPT
        let mut edns_budget = None;
        let mut edns_ext_rcode = 0u8;
        let mut edns_version = 0u8;
        let mut edns_do = false;
        let skip = ancount as usize + nscount as usize + arcount as usize;
        for i in 0..skip {
            let Ok((_, next)) = read_name(data, pos) else {
                break;
            };
            pos = next;
            if pos + 10 > data.len() {
                break;
            }
            let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let ttl =
                u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
            let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > data.len() {
                break;
            }
            let is_additional = i >= ancount as usize + nscount as usize;
            if rtype == QTYPE_OPT && is_additional {
                // OPT 的 class 字段就是 UDP payload size，TTL 里装 ext_rcode/version/flags
                let udp_len = u16::from_be_bytes([data[pos - 8], data[pos - 7]]);
                edns_budget = Some(udp_len);
                edns_ext_rcode = ((ttl >> 24) & 0xff) as u8;
                edns_version = ((ttl >> 16) & 0xff) as u8;
                edns_do = ttl & 0x8000 != 0;
            }
            pos += rdlen;
        }

        Ok(Self {
            id,
            flags,
            qdcount,
            questions,
            edns_budget,
            edns_ext_rcode,
            edns_version,
            edns_do,
        })
    }
}

/// 读一个域名，返回（原始标签字节, 下一个位置）。
fn read_name(data: &[u8], start: usize) -> Result<(Vec<u8>, usize), String> {
    let mut pos = start;
    let mut out = Vec::new();
    loop {
        let Some(&len) = data.get(pos) else {
            return Err("域名越界".into());
        };
        pos += 1;
        if len == 0 {
            out.push(0);
            return Ok((out, pos));
        }
        // 压缩指针不该出现在问题段里，但真遇到了也别崩
        if len & 0xc0 == 0xc0 {
            if pos + 1 > data.len() {
                return Err("压缩指针越界".into());
            }
            let ptr = u16::from_be_bytes([len & 0x3f, data[pos]]);
            let (tail, _) = read_name(data, ptr as usize)?;
            out.extend_from_slice(&tail);
            return Ok((out, pos + 1));
        }
        let len = len as usize;
        if pos + len > data.len() {
            return Err("标签越界".into());
        }
        out.push(len as u8);
        out.extend_from_slice(&data[pos..pos + len]);
        pos += len;
        if out.len() > 255 {
            return Err("域名过长".into());
        }
    }
}

/// 把域名标签渲染成可读形式（仅日志用）。
pub fn name_text(name: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < name.len() {
        let len = name[pos] as usize;
        if len == 0 || pos + 1 + len > name.len() {
            break;
        }
        parts.push(String::from_utf8_lossy(&name[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    if parts.is_empty() {
        ".".into()
    } else {
        parts.join(".")
    }
}

/// 按 qtype 构造应答。
pub fn build_reply(request: &Message, cfg: &DnsConfig) -> Vec<u8> {
    // 应答标志：QR=1、AA=1，其余从请求里继承（RD 之类）
    let mut flags = 0x8000u16 | (request.flags & 0x0100);
    let qd = request.qdcount;

    if qd != 1 {
        // FORMERR：不支持多问题/无问题
        flags |= 1;
        return encode(
            &Message {
                id: request.id,
                flags,
                qdcount: qd,
                questions: request.questions.clone(),
                edns_budget: request.edns_budget,
                edns_ext_rcode: request.edns_ext_rcode,
                edns_version: request.edns_version,
                edns_do: request.edns_do,
            },
            &[],
            cfg,
        );
    }

    flags |= 0x0400; // AA
    let q = &request.questions[0];
    let target: IpAddr = cfg.target_ip.parse().expect("已校验过");

    let answer: Vec<(Vec<u8>, u16, u32, Vec<u8>)> = match q.qtype {
        QTYPE_A => vec![(q.name.clone(), QTYPE_A, cfg.ttl, ipv4_bytes(target))],
        QTYPE_ANY => vec![(q.name.clone(), QTYPE_A, cfg.ttl, ipv4_bytes(target))],
        QTYPE_AAAA if cfg.answer_aaaa => {
            // 显式兼容模式：仍然给 A（类型与问题不符，仅当客户端足够宽容时可用）
            vec![(q.name.clone(), QTYPE_A, cfg.ttl, ipv4_bytes(target))]
        }
        // 默认：NOERROR + 空答案，客户端会立刻回落 A
        _ => Vec::new(),
    };

    encode(
        &Message {
            id: request.id,
            flags,
            qdcount: 1,
            questions: vec![q.clone()],
            edns_budget: request.edns_budget,
            edns_ext_rcode: request.edns_ext_rcode,
            edns_version: request.edns_version,
            edns_do: request.edns_do,
        },
        &answer,
        cfg,
    )
}

fn ipv4_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        // A 记录只放 4 字节；配置成 IPv6 时给全零，别写出畸形报文
        IpAddr::V6(_) => vec![0, 0, 0, 0],
    }
}

fn encode(msg: &Message, answers: &[(Vec<u8>, u16, u32, Vec<u8>)], _cfg: &DnsConfig) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&msg.id.to_be_bytes());
    out.extend_from_slice(&msg.flags.to_be_bytes());
    out.extend_from_slice(&msg.qdcount.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount
    let has_opt = msg.edns_budget.is_some();
    out.extend_from_slice(&(if has_opt { 1u16 } else { 0u16 }).to_be_bytes());

    for q in &msg.questions {
        out.extend_from_slice(&q.name);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }

    for (name, rtype, ttl, rdata) in answers {
        out.extend_from_slice(name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    if let Some(budget) = msg.edns_budget {
        out.push(0); // 根名
        out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        // EDNS 预算本身不放大：夹在 512..1232
        let clamped = budget.clamp(MAX_UDP as u16, 1232);
        out.extend_from_slice(&clamped.to_be_bytes());
        let mut ttl = ((msg.edns_ext_rcode as u32) << 24) | ((msg.edns_version as u32) << 16);
        if msg.edns_do {
            ttl |= 0x8000;
        }
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // rdlen
    }
    out
}

/// UDP 预算。
fn udp_budget(request: &Message) -> usize {
    match request.edns_budget {
        Some(n) => (n as usize).clamp(MAX_UDP, 4096),
        None => MAX_UDP,
    }
}

/// 解析 + 应答。返回 None 表示「静默丢弃」。
pub fn handle_packet(data: &[u8], peer_ip: &str, cfg: &DnsConfig, tcp: bool) -> Option<Vec<u8>> {
    if !permits(peer_ip, &cfg.allowed) {
        log_info!("拒绝 {peer_ip}（不在允许网段内）");
        return None;
    }
    let request = match Message::parse(data) {
        Ok(m) => m,
        Err(e) => {
            log_debug!("{peer_ip}: 无法解析 DNS 包: {e}");
            return None;
        }
    };
    if request.is_response() {
        return None; // 是应答不是查询
    }

    let mut payload = build_reply(&request, cfg);

    if !tcp && payload.len() > udp_budget(&request) {
        // 超预算：置 TC 位并清空答案，让客户端走 TCP 重试
        if payload.len() >= 4 {
            payload[2] |= 0x02;
            // 直接重建一个无答案的应答更稳
            let mut flags = u16::from_be_bytes([payload[2], payload[3]]);
            flags |= 0x0200;
            let stripped = Message {
                id: request.id,
                flags,
                qdcount: request.qdcount,
                questions: request.questions.clone(),
                edns_budget: request.edns_budget,
                edns_ext_rcode: request.edns_ext_rcode,
                edns_version: request.edns_version,
                edns_do: request.edns_do,
            };
            payload = encode(&stripped, &[], cfg);
        }
    }

    if crate::log::verbose() {
        if let Some(q) = request.questions.first() {
            let answered = matches!(q.qtype, QTYPE_A | QTYPE_ANY)
                || (q.qtype == QTYPE_AAAA && cfg.answer_aaaa);
            log_debug!(
                "{peer_ip}: {} {} -> {}",
                name_text(&q.name),
                qtype_name(q.qtype),
                if answered {
                    format!("A {}", cfg.target_ip)
                } else {
                    "空答案".to_string()
                }
            );
        }
    }
    Some(payload)
}

fn permits(ip_text: &str, allowed: &[Network]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let host = ip_text.split('%').next().unwrap_or(ip_text);
    match host.parse::<IpAddr>() {
        Ok(ip) => allowed.iter().any(|n| n.contains(ip)),
        Err(_) => false,
    }
}

async fn handle_tcp(mut stream: TcpStream, peer: SocketAddr, cfg: Arc<DnsConfig>) {
    let peer_ip = peer.ip().to_string();
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return;
        }
        let mut body = vec![0u8; len];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut body)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(payload) = handle_packet(&body, &peer_ip, &cfg, true) else {
            return;
        };
        if stream
            .write_all(&(payload.len() as u16).to_be_bytes())
            .await
            .is_err()
        {
            return;
        }
        if stream.write_all(&payload).await.is_err() {
            return;
        }
        if stream.flush().await.is_err() {
            return;
        }
    }
}

/// 绑 UDP。失败时补一句人话，因为 53 端口被占是最常见的情况，
/// 而 `os error 10048` 本身不告诉用户是谁占的。
async fn bind_udp(cfg: &DnsConfig) -> std::io::Result<UdpSocket> {
    UdpSocket::bind((cfg.listen_host.as_str(), cfg.listen_port))
        .await
        .map_err(|e| explain_bind_error(e, cfg.listen_port, "udp"))
}

/// 绑 TCP。UDP 成功而 TCP 失败说明端口被别的程序单独占了 TCP 侧。
async fn bind_tcp(cfg: &DnsConfig) -> std::io::Result<TcpListener> {
    TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port))
        .await
        .map_err(|e| explain_bind_error(e, cfg.listen_port, "tcp"))
}

/// 把 bind 失败翻译成可操作的提示，保留原始错误码。
///
/// 注意别假设端口号：53 被 ICS 占用是最常见的情况，但换到别的端口
/// 也可能撞上别的程序（比如 5353 常被 Chrome 的 mDNS 占用），
/// 所以提示里同时给出「怎么查占用者」和「换个端口」两条路。
fn explain_bind_error(e: std::io::Error, port: u16, proto: &str) -> std::io::Error {
    let hint = match e.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "端口 {port}/{proto} 已被占用。\n\
             查占用者：Get-NetUDPEndpoint -LocalPort {port} | ForEach-Object {{\n\
             \x20 (Get-Process -Id $_.OwningProcess).ProcessName }}\n\
             如果是 53 端口，占用者多半是 Windows 的「Internet 连接共享」\n\
             (ICS, 服务名 SharedAccess)：Stop-Service SharedAccess（需管理员）。\n\
             或者直接换个空闲端口，例如 --port 15353"
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "端口 {port} 需要管理员权限（1024 以下是特权端口）。\n\
             用管理员身份运行，或改用 --port 指定高位端口。"
        ),
        std::io::ErrorKind::AddrNotAvailable => format!(
            "本机没有这个地址，无法绑定。\n\
             如果你用 PROXY_IP 或 --listen 指定了地址，确认它是本机某张网卡的 IP：\n\
             Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,InterfaceAlias\n\
             自动探测可能选错了网卡，用 --listen 显式指定即可。"
        ),
        _ => return e,
    };
    std::io::Error::new(e.kind(), format!("{hint}\n原始错误：{e}"))
}

/// 启动 UDP + TCP 双栈。
pub async fn serve(cfg: DnsConfig) -> std::io::Result<()> {
    let cfg = Arc::new(cfg);
    let udp = bind_udp(&cfg).await?;
    let tcp = bind_tcp(&cfg).await?;

    let allow = if cfg.allowed.is_empty() {
        "0.0.0.0/0 (全部)".to_string()
    } else {
        cfg.allowed
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    log_info!(
        "DNS 已启动：{}:{}/udp+tcp，A -> {} (TTL {}s)，允许来源: {}",
        cfg.listen_host,
        cfg.listen_port,
        cfg.target_ip,
        cfg.ttl,
        allow
    );

    let udp_cfg = cfg.clone();
    let udp = Arc::new(udp);
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let data = buf[..n].to_vec();
            let peer_ip = peer.ip().to_string();
            let cfg = udp_cfg.clone();
            let socket = udp.clone();
            tokio::spawn(async move {
                if let Some(payload) = handle_packet(&data, &peer_ip, &cfg, false) {
                    let _ = socket.send_to(&payload, peer).await;
                }
            });
        }
    });

    let tcp_cfg = cfg.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let cfg = tcp_cfg.clone();
            tokio::spawn(async move { handle_tcp(stream, peer, cfg).await });
        }
    });

    tokio::select! {
        _ = udp_task => {}
        _ = tcp_task => {}
        _ = tokio::signal::ctrl_c() => {
            log_warn!("已退出");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DnsConfig {
        DnsConfig {
            target_ip: "192.168.100.17".into(),
            ..Default::default()
        }
    }

    /// 拼一个查询包。
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.').filter(|s| !s.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    fn parse_reply(data: &[u8]) -> (u16, u16, u16, Vec<u8>) {
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = u16::from_be_bytes([data[2], data[3]]);
        let ancount = u16::from_be_bytes([data[6], data[7]]);
        // 从尾部找 4 字节的 A 记录 rdata
        let ip = if ancount > 0 {
            data[data.len() - 4..].to_vec()
        } else {
            Vec::new()
        };
        (id, flags, ancount, ip)
    }

    #[test]
    fn answers_a_with_target() {
        let q = query("a.test", QTYPE_A);
        let reply = handle_packet(&q, "127.0.0.1", &cfg(), false).unwrap();
        let (id, flags, ancount, ip) = parse_reply(&reply);
        assert_eq!(id, 0x1234);
        assert_eq!(flags & 0x8000, 0x8000, "QR 位");
        assert_eq!(flags & 0x0400, 0x0400, "AA 位");
        assert_eq!(ancount, 1);
        assert_eq!(ip, vec![192, 168, 100, 17]);
    }

    #[test]
    fn aaaa_gets_empty_answer() {
        let q = query("a.test", QTYPE_AAAA);
        let reply = handle_packet(&q, "127.0.0.1", &cfg(), false).unwrap();
        let (_, flags, ancount, _) = parse_reply(&reply);
        assert_eq!(ancount, 0);
        assert_eq!(flags & 0x000f, 0, "NOERROR");
    }

    #[test]
    fn aaaa_compat_mode_answers_a() {
        let mut c = cfg();
        c.answer_aaaa = true;
        let q = query("a.test", QTYPE_AAAA);
        let reply = handle_packet(&q, "127.0.0.1", &c, false).unwrap();
        let (_, _, ancount, ip) = parse_reply(&reply);
        assert_eq!(ancount, 1);
        assert_eq!(ip, vec![192, 168, 100, 17]);
    }

    #[test]
    fn other_types_empty() {
        for t in [15u16, 16, 65] {
            let q = query("a.test", t);
            let reply = handle_packet(&q, "127.0.0.1", &cfg(), false).unwrap();
            let (_, _, ancount, _) = parse_reply(&reply);
            assert_eq!(ancount, 0, "qtype {t} 不该有答案");
        }
    }

    #[test]
    fn malformed_is_dropped() {
        assert!(handle_packet(b"\x00\x01", "127.0.0.1", &cfg(), false).is_none());
    }

    #[test]
    fn response_packets_are_ignored() {
        let mut q = query("a.test", QTYPE_A);
        q[2] |= 0x80; // QR=1
        assert!(handle_packet(&q, "127.0.0.1", &cfg(), false).is_none());
    }

    #[test]
    fn acl_blocks_outsider() {
        let mut c = cfg();
        c.allowed = vec![Network::parse("127.0.0.0/8").unwrap()];
        assert!(handle_packet(&query("a.test", 1), "127.0.0.1", &c, false).is_some());
        assert!(handle_packet(&query("a.test", 1), "8.8.8.8", &c, false).is_none());
    }

    #[test]
    fn name_text_renders() {
        let (name, _) = read_name(&query("foo.bar.test", 1), 12).unwrap();
        assert_eq!(name_text(&name), "foo.bar.test");
    }

    #[test]
    fn edns_opt_is_echoed() {
        // 手工加一条 OPT
        let mut q = query("a.test", QTYPE_A);
        q[10] = 0;
        q[11] = 1; // arcount = 1
        q.push(0); // 根名
        q.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        q.extend_from_slice(&1232u16.to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        let reply = handle_packet(&q, "127.0.0.1", &cfg(), false).unwrap();
        // arcount 应为 1
        assert_eq!(u16::from_be_bytes([reply[10], reply[11]]), 1);
    }
}
