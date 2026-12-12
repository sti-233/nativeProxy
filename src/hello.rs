//! ClientHello 增量重组与 SNI 解析。
//!
//! 为什么不能直接用 TLS 库拿 SNI：这条连接要先看域名再决定**怎么处理**，
//! 而 TLS 库一旦接管就会把 ClientHello 吃掉。所以这里自己按 record 层拼，
//! 拼好的字节再原样喂给后面的 TLS 层（或透传给上游），一个字节都不能丢。

use std::fmt;

/// 当前缓冲区还不足以判定，需要继续读。
#[derive(Debug)]
pub struct NeedMore;

/// 数据完整但协议非法 / 无法用于路由。
#[derive(Debug)]
pub struct Invalid(pub String);

/// 报文本身合法，只是里面没有可用的 server_name（IP 直连、ECH 等）。
///
/// 与 [`Invalid`] 的区别在于这是**可以兜底**的情况：调用方可以改用别的
/// 路由依据，而不必直接断开连接。
#[derive(Debug)]
pub struct NoSni(pub String);

/// 握手阶段失败，连接应当关闭。
#[derive(Debug)]
pub struct HelloError(pub String);

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HelloError {}

const RECORD_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST: u8 = 0x00;

pub const MAX_HELLO_BYTES: usize = 128 * 1024;
const MAX_RECORD_BYTES: usize = 16384 + 2048;
const MAX_HANDSHAKE_BYTES: usize = 65536;

fn ver_text(raw: &[u8]) -> String {
    if raw.len() < 2 {
        return "?".into();
    }
    match u16::from_be_bytes([raw[0], raw[1]]) {
        0x0300 => "SSL3.0".into(),
        0x0301 => "TLS1.0".into(),
        0x0302 => "TLS1.1".into(),
        0x0303 => "TLS1.2".into(),
        0x0304 => "TLS1.3".into(),
        v => format!("0x{v:04x}"),
    }
}

fn ext_name(t: u16) -> &'static str {
    match t {
        0 => "server_name",
        1 => "max_fragment_length",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        16 => "alpn",
        18 => "sct",
        21 => "padding",
        23 => "extended_master_secret",
        27 => "compress_certificate",
        35 => "session_ticket",
        43 => "supported_versions",
        45 => "psk_key_exchange_modes",
        51 => "key_share",
        0xFF01 => "renegotiation_info",
        0xFE0D => "encrypted_client_hello",
        _ => "",
    }
}

fn cipher_name(v: u16) -> String {
    match v {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xC02B => "ECDHE_ECDSA_AES128_GCM".into(),
        0xC02F => "ECDHE_RSA_AES128_GCM".into(),
        0xC02C => "ECDHE_ECDSA_AES256_GCM".into(),
        0xC030 => "ECDHE_RSA_AES256_GCM".into(),
        v => format!("0x{v:04x}"),
    }
}

/// 把一个 ClientHello 的现场整理成一行人能读的诊断信息。
///
/// 只在解析失败时用，所以必须容错：任何字段读不到就写「?」，绝不 panic。
pub fn describe_hello(hs: &[u8], raw: &[u8]) -> String {
    let mut notes = vec![format!("收到 {} 字节", raw.len())];
    if raw.len() >= 5 {
        notes.push(format!("记录版本 {}", ver_text(&raw[1..3])));
    }
    if hs.len() < 5 {
        notes.push(format!(
            "握手消息只有 {} 字节，不足一个 ClientHello",
            hs.len()
        ));
        return notes.join("；");
    }

    let body = &hs[4..];
    let mut pos = 0usize;
    let mut exts: Vec<String> = Vec::new();
    let mut alpn: Vec<String> = Vec::new();

    // 越界就整体中止，把已收集的写出去
    macro_rules! take {
        ($n:expr) => {{
            let n = $n;
            if pos + n > body.len() {
                notes.push(format!(
                    "解析到第 {} 字节时数据不足（报文被截断或分帧异常）",
                    pos
                ));
                return notes.join("；");
            }
            let s = &body[pos..pos + n];
            pos += n;
            s
        }};
    }

    notes.push(format!("legacy_version {}", ver_text(take!(2))));
    let rnd = take!(32);
    if rnd.iter().all(|b| *b == 0) {
        notes.push("random 全 0（空 cipher / 扫描器常见）".into());
    } else {
        notes.push(format!("random {}…", hex(&rnd[..4])));
    }
    let sid_len = take!(1)[0] as usize;
    take!(sid_len);
    notes.push(format!("session_id {sid_len}B"));

    let cs = take!(2);
    let cs_len = u16::from_be_bytes([cs[0], cs[1]]) as usize;
    let cs = take!(cs_len);
    let names: Vec<String> = cs
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| cipher_name(u16::from_be_bytes([p[0], p[1]])))
        .collect();
    let shown = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
    let ellipsis = if names.len() > 4 { "…" } else { "" };
    notes.push(format!("{} 个 cipher（{shown}{ellipsis}）", names.len()));

    let comp_len = take!(1)[0] as usize;
    let comp = take!(comp_len);
    notes.push(format!(
        "compression {}",
        if comp.is_empty() {
            "空".into()
        } else {
            hex(comp)
        }
    ));

    let e = take!(2);
    let ext_total = u16::from_be_bytes([e[0], e[1]]) as usize;
    let end = (pos + ext_total).min(body.len());
    while pos + 4 <= end {
        let t = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let l = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + l > body.len() {
            notes.push(format!(
                "解析到第 {} 字节时数据不足（报文被截断或分帧异常）",
                pos
            ));
            return notes.join("；");
        }
        let payload = &body[pos..pos + l];
        pos += l;

        let name = ext_name(t);
        if name.is_empty() {
            exts.push(format!("0x{t:04x}"));
        } else {
            exts.push(format!("0x{t:04x}/{name}"));
        }
        if t == EXT_SERVER_NAME {
            notes.push(format!("server_name 扩展存在，{l}B"));
        }
        if t == 16 && payload.len() >= 2 {
            let alpn_end =
                (2 + u16::from_be_bytes([payload[0], payload[1]]) as usize).min(payload.len());
            let mut i = 2;
            while i < alpn_end {
                let n = payload[i] as usize;
                i += 1;
                if n == 0 || i + n > alpn_end {
                    break;
                }
                alpn.push(String::from_utf8_lossy(&payload[i..i + n]).into_owned());
                i += n;
            }
            alpn.truncate(4);
        }
    }

    notes.push(format!(
        "扩展 {} 个：{}",
        exts.len(),
        if exts.is_empty() {
            "无".to_string()
        } else {
            exts.join(", ")
        }
    ));
    if !alpn.is_empty() {
        notes.push(format!("ALPN {alpn:?}"));
    }
    if exts.iter().any(|e| e.starts_with("0xfe0d")) {
        notes.push("用了 ECH（encrypted_client_hello），SNI 被加密、无法按域名路由".into());
    } else if !exts.iter().any(|e| e.starts_with("0x0000")) {
        notes.push(
            "客户端没发 server_name，最可能是直接用 IP 连（https://<ip>/），\
             也可能是健康检查/扫描器；这种连接按连接进来的 IP 兜底反代"
                .into(),
        );
    }
    notes.join("；")
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// 带越界检查的只读游标。
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        if self.pos + n > self.buf.len() {
            return Err(Invalid("字段越界".into()));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Invalid> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Invalid> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// 把开头连续的 TLS handshake record 拼起来，返回第一条完整握手消息。
///
/// 数据不完整时返回 [`NeedMore`]；协议不对时返回 [`Invalid`]。
pub fn collect_handshake(buf: &[u8]) -> Result<Vec<u8>, CollectError> {
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        if buf.len() - pos < 5 {
            return Err(CollectError::NeedMore);
        }
        if buf[pos] != RECORD_HANDSHAKE {
            return Err(CollectError::Invalid(Invalid(
                "首字节不是 TLS 握手记录".into(),
            )));
        }
        if buf[pos + 1] != 0x03 {
            return Err(CollectError::Invalid(Invalid(
                "不是 TLS 记录（major version 非 3）".into(),
            )));
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_RECORD_BYTES {
            return Err(CollectError::Invalid(Invalid(format!(
                "记录长度异常: {rec_len}"
            ))));
        }
        let end = pos + 5 + rec_len;
        if buf.len() < end {
            return Err(CollectError::NeedMore);
        }
        hs.extend_from_slice(&buf[pos + 5..end]);
        pos = end;
        if hs.len() >= 4 {
            let msg_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if msg_len > MAX_HANDSHAKE_BYTES {
                return Err(CollectError::Invalid(Invalid(format!(
                    "握手消息过长: {msg_len}"
                ))));
            }
            if hs.len() >= 4 + msg_len {
                hs.truncate(4 + msg_len);
                return Ok(hs);
            }
        }
        // 一条记录拼完还凑不出完整握手消息，继续拼下一条
    }
}

/// [`collect_handshake`] 的两种失败，分开是为了让调用方能分别处理。
#[derive(Debug)]
pub enum CollectError {
    NeedMore,
    Invalid(Invalid),
}

/// 解析 server_name 扩展，返回 host_name。
fn parse_sni(data: &[u8]) -> Result<String, Invalid> {
    if data.len() < 2 {
        return Err(Invalid("SNI 扩展过短".into()));
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + list_len > data.len() {
        return Err(Invalid("SNI 列表越界".into()));
    }
    let mut pos = 2usize;
    let limit = 2 + list_len;
    while pos + 3 <= limit {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if name_len == 0 || pos + name_len > limit {
            return Err(Invalid("SNI 名称越界".into()));
        }
        let raw = &data[pos..pos + name_len];
        pos += name_len;
        if name_type != SNI_NAME_TYPE_HOST {
            continue;
        }
        let host = std::str::from_utf8(raw)
            .map_err(|_| Invalid("SNI 不是合法 UTF-8".into()))?
            .trim()
            .trim_end_matches('.')
            .to_string();
        if host.is_empty()
            || host.len() > 255
            || host
                .chars()
                .any(|c| matches!(c, '/' | '\\' | ' ' | '\t' | '\r' | '\n' | '\0'))
        {
            return Err(Invalid(format!("SNI 非法: {host:?}")));
        }
        return Ok(host);
    }
    Err(Invalid("SNI 里没有 host_name".into()))
}

/// 解析一条完整的 ClientHello 握手消息，返回 SNI。
pub fn parse_client_hello(hs: &[u8]) -> Result<String, ParseError> {
    if hs.len() < 4 || hs[0] != HANDSHAKE_CLIENT_HELLO {
        return Err(ParseError::Invalid(Invalid(
            "第一条握手消息不是 ClientHello".into(),
        )));
    }
    let body = &hs[4..];
    let mut cur = Cursor::new(body);
    let map = |e: Invalid| ParseError::Invalid(e);
    cur.take(2).map_err(map)?; // legacy_version
    cur.take(32).map_err(map)?; // random
    let sid = cur.u8().map_err(map)? as usize;
    cur.take(sid).map_err(map)?;
    let cs_len = cur.u16().map_err(map)? as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return Err(ParseError::Invalid(Invalid(
            "cipher_suites 长度异常".into(),
        )));
    }
    cur.take(cs_len).map_err(map)?;
    let comp_len = cur.u8().map_err(map)? as usize;
    if comp_len < 1 {
        return Err(ParseError::Invalid(Invalid(
            "compression_methods 为空".into(),
        )));
    }
    cur.take(comp_len).map_err(map)?;
    if cur.remaining() == 0 {
        return Err(ParseError::NoSni(NoSni(
            "没有扩展段（也就不可能有 SNI）".into(),
        )));
    }
    let ext_total = cur.u16().map_err(map)? as usize;
    if cur.remaining() < ext_total {
        return Err(ParseError::Invalid(Invalid("扩展段被截断".into())));
    }
    let end = cur.pos + ext_total;
    while cur.pos + 4 <= end {
        let ext_type = cur.u16().map_err(map)?;
        let ext_len = cur.u16().map_err(map)? as usize;
        if cur.pos + ext_len > end {
            return Err(ParseError::Invalid(Invalid("扩展长度越界".into())));
        }
        if ext_type == EXT_SERVER_NAME {
            let payload = cur.take(ext_len).map_err(map)?;
            return parse_sni(payload).map_err(ParseError::Invalid);
        }
        cur.take(ext_len).map_err(map)?;
    }
    if cur.pos != end {
        return Err(ParseError::Invalid(Invalid("扩展段尾部有残留字节".into())));
    }
    Err(ParseError::NoSni(NoSni(
        "ClientHello 里没有 SNI 扩展".into(),
    )))
}

#[derive(Debug)]
pub enum ParseError {
    Invalid(Invalid),
    NoSni(NoSni),
}

/// 兼容旧接口：能解析出 SNI 就返回，否则 None。
pub fn extract_sni_from_client_hello(data: &[u8]) -> Option<String> {
    let hs = collect_handshake(data).ok()?;
    parse_client_hello(&hs).ok()
}

/// 增量读取直到能拿到 SNI，返回（已读到的全部字节, SNI）。
///
/// 已读字节必须原样转发给目标，因为其中可能含握手之后的记录。
///
/// SNI 是 Option：报文合法但客户端没发 server_name（最典型的是直接用
/// IP 连 https://<ip>/）时返回 None，由调用方决定按什么兜底。
pub async fn read_client_hello<R>(reader: &mut R) -> Result<(Vec<u8>, Option<String>), HelloError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    loop {
        if buf.len() >= MAX_HELLO_BYTES {
            return Err(HelloError(format!(
                "超过 {MAX_HELLO_BYTES} 字节仍未解析出 SNI"
            )));
        }
        let mut chunk = [0u8; 4096];
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| HelloError(format!("读 ClientHello 失败: {e}")))?;
        if n == 0 {
            return Err(HelloError("连接在 ClientHello 完成前关闭".into()));
        }
        buf.extend_from_slice(&chunk[..n]);

        let hs = match collect_handshake(&buf) {
            Ok(hs) => hs,
            Err(CollectError::NeedMore) => continue,
            Err(CollectError::Invalid(e)) => {
                // 这一步失败在 record 层，还没有完整的握手消息可拆
                return Err(HelloError(format!(
                    "ClientHello 非法: {}（{}）",
                    e.0,
                    describe_hello(&[], &buf)
                )));
            }
        };
        match parse_client_hello(&hs) {
            Ok(sni) => return Ok((buf, Some(sni))),
            Err(ParseError::NoSni(_)) => return Ok((buf, None)),
            Err(ParseError::Invalid(e)) => {
                return Err(HelloError(format!(
                    "无法从 ClientHello 取到 SNI: {}（{}）",
                    e.0,
                    describe_hello(&hs, &buf)
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 拼一条最小但合法的 ClientHello 记录，可选带 SNI。
    fn build_hello(sni: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(host) = sni {
            let h = host.as_bytes();
            let mut entry = Vec::new();
            entry.push(0u8); // host_name
            entry.extend_from_slice(&(h.len() as u16).to_be_bytes());
            entry.extend_from_slice(h);
            let mut list = Vec::new();
            list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
            list.extend_from_slice(&entry);
            ext.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
            ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            ext.extend_from_slice(&list);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS1.2
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 一个 TLS1.3 cipher
        body.extend_from_slice(&[0x01, 0x00]); // compression: null
        if sni.is_some() {
            body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext);
        }

        let mut hs = Vec::new();
        hs.push(HANDSHAKE_CLIENT_HELLO);
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(RECORD_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_sni() {
        let rec = build_hello(Some("a.test"));
        let hs = collect_handshake(&rec).unwrap();
        assert_eq!(parse_client_hello(&hs).unwrap(), "a.test");
    }

    #[test]
    fn strips_trailing_dot_and_case() {
        let rec = build_hello(Some("Example.COM."));
        let hs = collect_handshake(&rec).unwrap();
        assert_eq!(parse_client_hello(&hs).unwrap(), "Example.COM");
    }

    #[test]
    fn no_sni_is_not_an_error() {
        let rec = build_hello(None);
        let hs = collect_handshake(&rec).unwrap();
        assert!(matches!(parse_client_hello(&hs), Err(ParseError::NoSni(_))));
    }

    #[test]
    fn split_across_records_is_reassembled() {
        let rec = build_hello(Some("split.test"));
        let mut joined = Vec::new();
        // 拆成两条 record：第一条只放前 20 字节握手消息
        let hs_start = 5;
        let first_len = 20;
        let hs = &rec[hs_start..];
        for (i, part) in [&hs[..first_len], &hs[first_len..]].iter().enumerate() {
            joined.push(RECORD_HANDSHAKE);
            joined.extend_from_slice(&[0x03, if i == 0 { 0x01 } else { 0x03 }]);
            joined.extend_from_slice(&(part.len() as u16).to_be_bytes());
            joined.extend_from_slice(part);
        }
        let got = collect_handshake(&joined).unwrap();
        assert_eq!(parse_client_hello(&got).unwrap(), "split.test");
    }

    #[test]
    fn truncated_hello_needs_more() {
        let rec = build_hello(Some("cut.test"));
        let short = &rec[..rec.len() - 5];
        assert!(matches!(
            collect_handshake(short),
            Err(CollectError::NeedMore)
        ));
    }

    #[test]
    fn rejects_non_tls() {
        let junk = b"GET / HTTP/1.1\r\n\r\n";
        assert!(matches!(
            collect_handshake(junk),
            Err(CollectError::Invalid(_))
        ));
    }

    #[test]
    fn describe_does_not_panic_on_garbage() {
        let s = describe_hello(&[], b"");
        assert!(s.contains("收到 0 字节"));
        let s = describe_hello(&[0x01], &[0x16, 0x03, 0x01]);
        assert!(!s.is_empty());
    }

    #[tokio::test]
    async fn reads_hello_from_stream() {
        let rec = build_hello(Some("stream.test"));
        let mut cur = std::io::Cursor::new(rec.clone());
        let (all, sni) = read_client_hello(&mut cur).await.unwrap();
        assert_eq!(all, rec);
        assert_eq!(sni.as_deref(), Some("stream.test"));
    }

    #[tokio::test]
    async fn read_hello_returns_none_without_sni() {
        let rec = build_hello(None);
        let mut cur = std::io::Cursor::new(rec);
        let (_, sni) = read_client_hello(&mut cur).await.unwrap();
        assert!(sni.is_none());
    }
}
