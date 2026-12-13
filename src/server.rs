//! 连接处理主流程：抓 SNI -> 决定走向 -> 反代 / 透传。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::cert::{load_ca, Ca, CertStore};
use crate::config::ProxyConfig;
use crate::hello::{read_client_hello, HelloError};
use crate::http;
use crate::origin::{self, Origin};
use crate::record::Recorder;
use crate::tls::TlsChannel;
use crate::{log_debug, log_error, log_info, log_warn};

/// 隧道建连失败。
#[derive(Debug)]
pub struct TunnelError(pub String);

impl std::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// 全局运行态。
pub struct State {
    pub cfg: ProxyConfig,
    pub ca: Option<Arc<Ca>>,
    pub certs: CertStore,
    pub redirect: Option<(
        Vec<rustls_pki_types::CertificateDer<'static>>,
        Arc<dyn rustls::sign::SigningKey>,
    )>,
    pub allow: Vec<crate::net::Network>,
    pub deny: Vec<crate::net::Network>,
    /// 本机管理模式的瞬时窗口状态，所有连接共享。
    pub local_admin: Arc<crate::mock::LocalAdmin>,
    /// 连源站用的 TLS 客户端配置，**整个进程只建一次**。
    ///
    /// 以前是在 `open_origin` 里每请求现建一个 `ClientConfig`。这不只是
    /// 白造一个 builder 的开销——`ClientConfig` 里挂着会话复用缓存
    /// （TLS 1.3 的 PSK / TLS 1.2 的 session id），每建一个新的就等于把
    /// 缓存清空，于是**每个请求都要跟源站完整握手一次**。
    ///
    /// 每个请求都重新握手意味着：多一次 TCP 往返、多一次密钥交换、
    /// 源站还要重新签一次证书链。放到一个页面几十个静态资源上，
    /// 累积起来就是肉眼可见的「好慢」。
    pub client_tls: Arc<rustls::ClientConfig>,
    /// 每个 SNI 的 `ServerConfig` 缓存。
    ///
    /// 和上面同理：`ServerConfig` 里带着服务端会话存储
    /// （`session_storage`，默认存 256 条）。以前每个连接现建一个，
    /// 等于把服务端会话缓存也一起丢了，浏览器那边根本没法恢复会话。
    server_cfgs: std::sync::Mutex<std::collections::HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl State {
    pub fn new(cfg: ProxyConfig) -> Result<Arc<Self>, String> {
        let allow = cfg.allow_networks()?;
        let deny = cfg.deny_networks()?;
        let ca = load_ca(cfg.ca_source.as_source());

        let redirect = match (&cfg.redirect_cert, &cfg.redirect_key) {
            (Some(cert), Some(key)) => {
                let cert_text = std::fs::read_to_string(cert)
                    .map_err(|e| format!("读不到固定证书 {cert}：{e}"))?;
                let chain: Vec<_> = rustls_pemfile::certs(&mut cert_text.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("固定证书解析失败：{e}"))?;
                if chain.is_empty() {
                    return Err(format!("固定证书 {cert} 里没有证书"));
                }
                let key_pair = crate::cert::load_key_pair(std::path::Path::new(key))?;
                let key = rustls::crypto::ring::sign::any_supported_type(
                    &rustls_pki_types::PrivateKeyDer::Pkcs8(
                        rustls_pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
                    ),
                )
                .map_err(|e| format!("固定证书私钥不可用：{e}"))?;
                Some((chain, key))
            }
            _ => None,
        };

        Ok(Arc::new(Self {
            client_tls: client_tls_config(cfg.verify_upstream),
            cfg,
            ca,
            certs: CertStore::new(),
            redirect,
            allow,
            deny,
            local_admin: Arc::new(crate::mock::LocalAdmin::default()),
            server_cfgs: std::sync::Mutex::new(std::collections::HashMap::new()),
        }))
    }

    /// 为 host 取（或现签）一份服务端证书，并转成 rustls 的 resolver。
    ///
    /// 结果按 host 缓存。这样同一个站点第二次访问时：
    /// 1. 不用再走一遍 `cert_for`（内部有锁 + 可能的 PEM 落盘）；
    /// 2. 更重要的是复用同一个 `ServerConfig`，它里面的会话存储
    ///    （`session_storage`）才能留下来，浏览器才有机会恢复会话。
    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        let key = host.to_ascii_lowercase();
        if let Some(hit) = self.server_cfgs.lock().unwrap().get(&key) {
            return Ok(hit.clone());
        }
        let cert = self
            .certs
            .cert_for(host, self.ca.as_ref(), self.redirect.as_ref())?;
        let certified = cert.into_certified_key();
        // builder 默认就是 TLS 1.2 + 1.3，和 Python 版的 minimum_version 一致
        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_safe_default_protocol_versions()
                .expect("默认协议版本")
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCert(Arc::new(certified))));
        // mock 规范要求 ALPN 只宣告 http/1.1，避免客户端协商 h2 后
        // 发出我们不认识的格式。对普通代理流量也无负面影响（本来就是 HTTP/1.1）。
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(server_cfg);
        self.server_cfgs
            .lock()
            .unwrap()
            .insert(key, cfg.clone());
        Ok(cfg)
    }
}

/// 只服务一张证书的 resolver（证书已经按 SNI 选好了）。
#[derive(Debug)]
struct SingleCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCert {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// 不校验证书的客户端配置（`--verify-upstream` 关闭时用）。
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// 全局 crypto provider。
///
/// 选 ring 而不是默认的 aws-lc-rs：ring 在 Windows 上不需要 NASM/CMake
/// 之类的额外构建工具，开箱即用。代价是它没有后量子算法支持——对一个
/// 内网调试代理来说这不重要，rustls 的弃用提示也就按预期忽略掉。
#[allow(deprecated)]
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn client_tls_config(verify: bool) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(crypto_provider());
    if verify {
        // 读系统根证书；读不到就是空集合，此时 verify 模式下所有上游都会
        // 握手失败，所以给一句明确的提示，而不是让用户对着随机 502 猜。
        let mut roots = rustls::RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        if !loaded.errors.is_empty() {
            log_warn!(
                "读系统根证书时有 {} 个错误，--verify-upstream 可能部分站点握手失败",
                loaded.errors.len()
            );
        }
        if roots.is_empty() {
            log_warn!("系统根证书为空，--verify-upstream 下所有上游都会握手失败");
        }
        return Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("默认协议版本")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
    }
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("默认协议版本")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth(),
    )
}

/// 建到 `<sni>:<target_port>` 的隧道。
///
/// 返回 (流, 需要先发给客户端的残留字节)。
async fn open_tunnel(sni: &str, cfg: &ProxyConfig) -> Result<(TcpStream, Vec<u8>), TunnelError> {
    let target = format!("{sni}:{}", cfg.target_port);
    let Some((up_host, up_port)) = cfg.upstream.clone() else {
        let s = timeout(
            Duration::from_secs_f64(cfg.connect_timeout),
            TcpStream::connect((sni, cfg.target_port)),
        )
        .await
        .map_err(|_| TunnelError(format!("连接 {target} 超时")))?
        .map_err(|e| TunnelError(format!("连接 {target} 失败: {e}")))?;
        crate::net::tune_tcp(&s);
        return Ok((s, Vec::new()));
    };

    let mut s = timeout(
        Duration::from_secs_f64(cfg.connect_timeout),
        TcpStream::connect((up_host.as_str(), up_port)),
    )
    .await
    .map_err(|_| TunnelError("连接上游代理超时".into()))?
    .map_err(|e| TunnelError(format!("连接上游代理 {up_host}:{up_port} 失败: {e}")))?;
    crate::net::tune_tcp(&s);

    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| TunnelError(format!("向上游发 CONNECT 失败: {e}")))?;
    let leftover = timeout(
        Duration::from_secs_f64(cfg.connect_timeout),
        read_connect_reply(&mut s),
    )
    .await
    .map_err(|_| TunnelError("上游代理响应 CONNECT 超时".into()))??;
    Ok((s, leftover))
}

/// 读上游代理对 CONNECT 的响应头，返回 `\r\n\r\n` 之后的残留字节。
async fn read_connect_reply(s: &mut TcpStream) -> Result<Vec<u8>, TunnelError> {
    const LIMIT: usize = 16384;
    let mut buf = Vec::with_capacity(1024);
    loop {
        if let Some(pos) = http::find_sub(&buf, b"\r\n\r\n") {
            let head = &buf[..pos];
            let leftover = buf[pos + 4..].to_vec();
            let line = String::from_utf8_lossy(head)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 2 || !parts[0].to_uppercase().starts_with("HTTP/") {
                return Err(TunnelError(format!("上游代理响应非法: {line}")));
            }
            if parts[1] != "200" {
                return Err(TunnelError(format!("上游代理拒绝隧道: {line}")));
            }
            return Ok(leftover);
        }
        if buf.len() > LIMIT {
            return Err(TunnelError("上游代理响应头过长".into()));
        }
        let mut chunk = [0u8; 4096];
        let n = s
            .read(&mut chunk)
            .await
            .map_err(|e| TunnelError(format!("读上游代理响应失败: {e}")))?;
        if n == 0 {
            return Err(TunnelError("上游代理在响应 CONNECT 前断开".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// 单向转发；读到 EOF 后只做半关闭，不直接 close 对端。
async fn pipe<R, W>(mut reader: R, mut writer: W, idle: Option<Duration>) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = match idle {
            Some(d) => match timeout(d, reader.read(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "隧道静默超时",
                    ))
                }
            },
            None => reader.read(&mut buf).await?,
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        writer.write_all(&buf[..n]).await?;
        writer.flush().await?;
    }
    // 半关闭：让对方知道这边说完了，但不拆掉整条连接
    let _ = writer.shutdown().await;
    Ok(total)
}

/// 连接入口。
async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<State>,
    slots: Arc<Semaphore>,
) {
    let cfg = &state.cfg;
    let peer_s = format!("{}:{}", peer.ip(), peer.port());
    let client_ip = peer.ip().to_string();

    let _permit = match slots.acquire().await {
        Ok(p) => p,
        Err(_) => return,
    };

    if !crate::net::client_allowed(&client_ip, &state.allow, &state.deny) {
        log_warn!("{peer_s}: 客户端网段被拒绝访问，关闭");
        return;
    }

    let started = Instant::now();
    let hello_timeout = Duration::from_secs_f64(cfg.hello_timeout);
    let (initial, sni) = match timeout(hello_timeout, read_client_hello(&mut stream)).await {
        Err(_) => {
            log_warn!(
                "{peer_s}: 等待 ClientHello 超时（{:.0}s），关闭",
                cfg.hello_timeout
            );
            return;
        }
        Ok(Err(HelloError(msg))) => {
            log_warn!("{peer_s}: {msg}");
            return;
        }
        Ok(Ok(v)) => v,
    };

    // 跳板页优先：这个域名不连任何东西，纯本地 TLS 终止 + 回一页 HTML。
    // 必须在 origin 解析之前判断——跳板页的意义正是「源站/服务端全关时也能打开」。
    if let Some(sni_text) = sni.as_deref() {
        if origin::serves_landing(sni_text, cfg) {
            log_info!("{peer_s}: {sni_text} 走跳板页（本地回 HTML，不连源站）");
            let o = Origin::new(sni_text, 443, "/", true);
            serve_origin(&state, stream, sni_text, &o, initial, &peer_s, &client_ip).await;
            return;
        }
    }

    let local_ip = stream.local_addr().ok().map(|a| a.ip().to_string());
    let mut channel_name = String::new();
    let origin: Option<Origin>;

    match sni.as_deref() {
        Some(sni_text) => {
            channel_name = sni_text.to_string();
            origin = match origin::origin_for(sni_text, cfg) {
                Some(o) => Some(o),
                None => {
                    // --mitm：名单外的域名也本地终止，再以 HTTPS 连真实目标。
                    // 只有这样才能改它的响应头（补 CORS）。
                    let o = origin::mitm_origin(sni_text, cfg);
                    if o.is_some() {
                        log_info!("{peer_s}: MITM 模式，{sni_text} 走本地终止");
                    }
                    o
                }
            };
        }
        None => {
            // 客户端没发 SNI（通常是 https://<ip>/ 直连）：按兜底源站反代，
            // 而不是断开——这类请求本身是完全正常的 HTTPS 访问。
            origin = origin::fallback_origin(cfg, local_ip.as_deref());
            if let Some(o) = &origin {
                log_info!(
                    "{peer_s}: 无 SNI，按兜底源站 {} 反代（路径原样转发）",
                    o.host_header()
                );
                channel_name = o.host.clone();
            }
        }
    }

    if let Some(o) = origin {
        serve_origin(
            &state,
            stream,
            &channel_name,
            &o,
            initial,
            &peer_s,
            &client_ip,
        )
        .await;
        return;
    }

    let Some(sni_text) = sni else {
        log_warn!("{peer_s}: 客户端没发 SNI，且兜底源站已禁用，关闭");
        return;
    };

    // 纯透传
    log_info!("{peer_s} -> {sni_text}:{}", cfg.target_port);
    let (mut up, leftover) = match open_tunnel(&sni_text, cfg).await {
        Ok(v) => v,
        Err(TunnelError(msg)) => {
            log_warn!("{peer_s}: {msg}");
            return;
        }
    };

    let idle = if cfg.idle_timeout > 0.0 {
        Some(Duration::from_secs_f64(cfg.idle_timeout))
    } else {
        None
    };

    let result = async {
        if !leftover.is_empty() {
            stream.write_all(&leftover).await?;
        }
        stream.write_all(&initial).await?;
        stream.flush().await?;

        let (mut cr, mut cw) = stream.split();
        let (mut ur, mut uw) = up.split();
        tokio::select! {
            r = pipe(&mut cr, &mut uw, idle) => r.map(|n| ("up", n)),
            r = pipe(&mut ur, &mut cw, idle) => r.map(|n| ("down", n)),
        }
    }
    .await;

    match result {
        Ok((dir, n)) => log_debug!(
            "{peer_s}: 隧道结束 {sni_text} {dir} 共 {n} 字节，用时 {:.1}s",
            started.elapsed().as_secs_f64()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            log_info!("隧道静默超过 {:.0}s，断开", cfg.idle_timeout)
        }
        Err(e) => log_debug!("{peer_s}: 隧道中断 {e}"),
    }
}

/// 本地终止 TLS，把请求反向代理到源站，把源站内容原样回给客户端。
///
/// 响应是**边读边转发**的，不预读整包：SSE / 流式下载如果攒到最后再给，
/// 客户端在整段生成期间一个字节都收不到，界面就是空白。
async fn serve_origin(
    state: &Arc<State>,
    stream: TcpStream,
    sni: &str,
    origin: &Origin,
    initial: Vec<u8>,
    peer_s: &str,
    client_ip: &str,
) {
    let cfg = &state.cfg;
    let mut cors: Vec<String> = Vec::new();

    let server_cfg = match state.server_config(sni) {
        Ok(c) => c,
        Err(e) => {
            log_error!("{peer_s}: 为 {sni} 准备证书失败：{e}");
            return;
        }
    };

    let mut channel = match TlsChannel::server(server_cfg, initial, stream) {
        Ok(c) => c,
        Err(e) => {
            log_error!("{peer_s}: TLS 通道创建失败：{e}");
            return;
        }
    };

    if let Err(e) = timeout(
        Duration::from_secs_f64(cfg.hello_timeout),
        channel.handshake(),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "握手超时",
        ))
    }) {
        log_debug!("{peer_s}: 与客户端的 TLS 握手失败：{e}");
        return;
    }
    log_debug!("{peer_s}: 已为 {sni} 完成本地 TLS 终止");

    // ── keep-alive：一条 TLS 连接上循环处理多个请求 ────────────────
    // `buf` 跨轮次保留未消费字节（下一次请求的头可能已经和上一次的
    // body 一起到达）。单连接最多处理 MAX 个请求，防恶意无限复用。
    const MAX_REQUESTS_PER_CONN: usize = 1000;
    let mut buf: Vec<u8> = Vec::with_capacity(2048);

    for _ in 0..MAX_REQUESTS_PER_CONN {
        // 读请求头（buf 里不够才去 socket 读）
        loop {
            if http::find_sub(&buf, b"\r\n\r\n").is_some() {
                break;
            }
            if buf.len() > http::MAX_HTTP_HEAD {
                log_warn!("{peer_s}: 请求头过长，放弃");
                let _ = channel
                    .write(&http::error_response(
                        431,
                        "Request Header Fields Too Large",
                        &cors,
                    ))
                    .await;
                channel.shutdown().await;
                return;
            }
            match channel.read(4096).await {
                Ok(v) if v.is_empty() => {
                    log_debug!("{peer_s}: TLS 连接在发请求前关闭");
                    channel.shutdown().await;
                    return;
                }
                Ok(v) => buf.extend_from_slice(&v),
                Err(e) => {
                    log_debug!("{peer_s}: 读请求失败：{e}");
                    return;
                }
            }
        }

        let head_end = http::find_sub(&buf, b"\r\n\r\n").unwrap() + 4;
        let request_head = buf[..head_end].to_vec();
        // tail 在本轮内被消费；消费不完的（body 之后的数据）留给下一轮
        let tail = buf[head_end..].to_vec();

        cors = http::cors_headers(&request_head, cfg);
        let (method, target) = http::parse_request_head(&request_head);

        // 客户端要不要复用连接：HTTP/1.1 默认复用，带 close 或 1.0 则关闭。
        let req_close = {
            let c = http::header(&request_head, "connection").to_ascii_lowercase();
            let v10 = request_head.starts_with(b"HTTP/1.0");
            c.split(',').any(|t| t.trim() == "close") || v10
        };
        let close = req_close; // 回给客户端的响应据此决定 Connection 头

        // 请求合法性校验（对齐 Kotlin 参考实现 MitmServer.kt:249-255）：
        // 多个 Host 头、target 不以 '/' 开头或含控制字符/`#`，都回 400。
        let host_count = http::header_count(&request_head, "host");
        if host_count > 1 {
            let bytes = crate::mock::bad_request(close);
            let _ = channel.write(&bytes).await;
            log_warn!("{peer_s}: 请求带 {host_count} 个 Host 头，回 400");
            break;
        }
        if !target.starts_with('/')
            || target
                .chars()
                .any(|c| (c as u32) <= 32 || (c as u32) == 127 || c == '#')
        {
            let bytes = crate::mock::bad_request(close);
            let _ = channel.write(&bytes).await;
            log_warn!("{peer_s}: 请求 target 非法（{target}），回 400");
            break;
        }

        // Upgrade：在路由之前判 502（规范第 8 节）
        if !http::header(&request_head, "upgrade").is_empty() {
            let bytes = crate::mock::upgrade_error(close);
            let _ = channel.write(&bytes).await;
            log_info!("{peer_s}: {sni} Upgrade -> 502");
            // 本地应答也必须先把请求体从流里读掉，否则残留的 body 会被
            // 下一轮当成新请求的开头解析。
            let rest = drain_body(&mut channel, &request_head, &tail).await;
            buf = rest;
            if close {
                break;
            }
            continue;
        }

        if let Some(preflight) = http::preflight_response(&request_head, cfg) {
            let _ = channel.write(&preflight).await;
            log_info!("{peer_s}: {sni} 预检请求本地应答（{target}）");
            let rest = drain_body(&mut channel, &request_head, &tail).await;
            buf = rest;
            if close {
                break;
            }
            continue;
        }

        // ── mock 端点分派（规范 mock.md） ──────────────────────────
        // host 按 SNI → Host 头 回退（对齐 MitmServer.kt:251）。
        // 我们这条路径永远是 TLS 终止后的请求，SNI 一定有值；Host 头只在
        // 罕见情况（无 SNI 的兜底源站）用。path 剥离查询串。
        // 命中 Mock/Reject/Status 时不连源站，直接回伪造应答。
        let mock_host = if sni.is_empty() {
            http::header(&request_head, "host")
        } else {
            sni.to_string()
        };
        let action = crate::mock::match_route(&mock_host, &target, cfg, &state.local_admin);
        if action != crate::mock::Action::Passthrough {
            let path = crate::mock::path_of(&target);
            // 先把请求体从流里读掉，再回伪造应答。
            //
            // 这一步不能省：mock 端点里有 POST/PUT（比如 #4 uploadViolationV4
            // 携带 JSON body）。不消费 body 就把 tail 丢回循环，残留的 body
            // 会被当成下一个请求的请求行去解析，连接随即写进垃圾响应或断开。
            let rest = drain_body(&mut channel, &request_head, &tail).await;
            // checkCodeV3 是本机管理模式的关闭信号：副作用（关窗）必须先于
            // 应答——即使写回失败，窗口也已经关了（规范 5.2）。
            if matches!(action, crate::mock::Action::CheckCode(_)) {
                state.local_admin.on_check_served();
            }
            if let Some(reply) = crate::mock::action_reply(action, &method) {
                let bytes = crate::mock::render(reply, &method, close);
                let _ = channel.write(&bytes).await;
                log_info!(
                    "https {method} {sni} {path} -> {}",
                    crate::mock::action_name(action)
                );
            }
            buf = rest;
            if close {
                break;
            }
            continue;
        }

        // 跳板页：这个域名的所有路径都由代理自己回一页 HTML（不连源站）。
        if origin::serves_landing(sni, cfg) {
            serve_landing(&mut channel, sni, &target, cfg, &cors, peer_s).await;
            break; // 跳板页回应带 Connection: close
        }

        // 按「SNI + 路径」的路由规则：命中就回 302 把客户端指过去
        let path = http::path_of(&target);
        if let Some(routed) = origin::resolve_route(sni, &path, cfg) {
            let location = routed.location();
            log_info!("{peer_s}: {sni}{path} 命中路由规则 -> 302 {location}");
            let _ = channel
                .write(&http::redirect_response(&location, 302, &cors))
                .await;
            break;
        }

        // ── 透传源站 ──────────────────────────────────────────────
        let out_path = origin::origin_target(origin, &target, false);
        // read_request_body 返回 (body, tail_consumed)：后者是 tail 里
        // 被本次 body 用掉的字节数，剩下的留给下一轮请求（keep-alive）。
        let (body_in, tail_consumed) =
            match read_request_body(&mut channel, &request_head, &tail).await {
                Ok(b) => b,
                Err(e) => {
                    log_warn!("{peer_s}: {e}");
                    let _ = channel
                        .write(&http::error_response(502, "Bad Gateway", &cors))
                        .await;
                    return;
                }
            };
        let tail_remaining = tail[tail_consumed.min(tail.len())..].to_vec();

        let request = http::build_origin_request(
            &method,
            &out_path,
            &origin.host_header(),
            &request_head,
            &body_in,
            if cfg.forward_client_ip { client_ip } else { "" },
        );
        log_info!(
            "{peer_s}: {sni}{out_path} -> {}（请求体 {} 字节）",
            origin.host_header(),
            body_in.len()
        );

        let mut recorder = Recorder::maybe(cfg, sni, &out_path, &method, &request_head, &body_in);

        let upstream = match open_origin(origin, cfg, &state.client_tls).await {
            Ok(v) => v,
            Err(e) => {
                log_warn!("{peer_s}: 连不上源站 {}（{e}）", origin.host_header());
                let _ = channel
                    .write(&http::error_response(502, "Bad Gateway", &cors))
                    .await;
                return;
            }
        };

        let relay_result = relay(
            &mut channel,
            upstream,
            &request,
            origin,
            cfg,
            &cors,
            &method,
            close,
            peer_s,
            &mut recorder,
        )
        .await;

        let sent = match relay_result {
            Ok(sent) => {
                log_debug!("{peer_s}: 源站 {} 共回 {sent} 字节", origin.host_header());
                sent
            }
            Err(e) => {
                if e.is_client_gone() {
                    log_debug!("{peer_s}: 客户端已断开（{}），放弃本次响应", e);
                } else {
                    log_warn!("{peer_s}: 源站 {} 出错：{e}", origin.host_header());
                }
                if e.head_sent {
                    if e.chunked {
                        let _ = channel.write(http::chunk_end()).await;
                        log_debug!("{peer_s}: 响应头已发出，补分块结束块后断开");
                    } else {
                        log_debug!("{peer_s}: 响应头已发出，直接断开");
                    }
                } else {
                    let _ = channel
                        .write(&http::error_response(502, "Bad Gateway", &cors))
                        .await;
                }
                return; // 出错就关闭整条连接
            }
        };
        if let Some(r) = recorder.take() {
            r.close(sent as usize);
        }

        buf = tail_remaining;
        if close {
            break;
        }
    }

    channel.shutdown().await;
}

/// 源站连接：可能是明文，也可能套了一层 TLS。
///
/// `pending` 用来暂存「读头时顺带读到的正文」：源站常把响应头和正文
/// 放在同一个 TCP 段里发过来，只截到 `\r\n\r\n` 就把后面的字节丢了的话，
/// 客户端会拿到一个 Content-Length 不为 0、正文却为空的响应。
struct Upstream {
    kind: UpstreamKind,
    pending: Vec<u8>,
}

enum UpstreamKind {
    Plain(TcpStream),
    Tls(Box<TlsChannel<TcpStream>>),
}

impl Upstream {
    fn plain(s: TcpStream) -> Self {
        Self {
            kind: UpstreamKind::Plain(s),
            pending: Vec::new(),
        }
    }

    fn tls(t: TlsChannel<TcpStream>) -> Self {
        Self {
            kind: UpstreamKind::Tls(Box::new(t)),
            pending: Vec::new(),
        }
    }

    async fn read(&mut self, max: usize) -> std::io::Result<Vec<u8>> {
        if !self.pending.is_empty() {
            let n = max.min(self.pending.len());
            return Ok(self.pending.drain(..n).collect());
        }
        match &mut self.kind {
            UpstreamKind::Plain(s) => {
                let mut buf = vec![0u8; max];
                let n = s.read(&mut buf).await?;
                buf.truncate(n);
                Ok(buf)
            }
            UpstreamKind::Tls(t) => t.read(max).await,
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match &mut self.kind {
            UpstreamKind::Plain(s) => s.write_all(data).await,
            UpstreamKind::Tls(t) => t.write(data).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.kind {
            UpstreamKind::Plain(s) => s.flush().await,
            UpstreamKind::Tls(_) => Ok(()),
        }
    }
}

/// 连到源站并返回已就绪到可以发 HTTP 的连接。
///
/// 和透传路径一样，配了 `--upstream` 就先 CONNECT 过去再谈 TLS。
/// 这一步不能省：本机若没有直连外网的能力，绕过上游代理必然连不上。
///
/// `origin.tls` 为真时（MITM 连真实目标）在隧道里再套一层 TLS，证书校验
/// 由 `verify_upstream` 决定——默认关，否则大量自签/内网站点会把代理变成随机 502。
async fn open_origin(
    origin: &Origin,
    cfg: &ProxyConfig,
    client_tls: &Arc<rustls::ClientConfig>,
) -> Result<Upstream, String> {
    let timeout_dur = Duration::from_secs_f64(cfg.origin_timeout);
    let target = format!("{}:{}", origin.host, origin.port);

    let (stream, leftover) = if let Some((up_host, up_port)) = cfg.upstream.clone() {
        let mut s = timeout(timeout_dur, TcpStream::connect((up_host.as_str(), up_port)))
            .await
            .map_err(|_| "连接上游代理超时".to_string())?
            .map_err(|e| format!("连接上游代理失败: {e}"))?;
        crate::net::tune_tcp(&s);
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("发 CONNECT 失败: {e}"))?;
        let leftover = timeout(timeout_dur, read_connect_reply(&mut s))
            .await
            .map_err(|_| "上游代理响应 CONNECT 超时".to_string())?
            .map_err(|e| e.0)?;
        (s, leftover)
    } else {
        let s = timeout(
            timeout_dur,
            TcpStream::connect((origin.host.as_str(), origin.port)),
        )
        .await
        .map_err(|_| format!("连接 {target} 超时"))?
        .map_err(|e| format!("连接 {target} 失败: {e}"))?;
        crate::net::tune_tcp(&s);
        (s, Vec::new())
    };

    if !origin.tls {
        return Ok(Upstream::plain(stream));
    }

    let name = rustls_pki_types::ServerName::try_from(origin.host.clone())
        .map_err(|e| format!("源站域名非法: {e}"))?;
    let mut chan = TlsChannel::client(client_tls.clone(), name, leftover, stream)
        .map_err(|e| format!("创建 TLS 通道失败: {e}"))?;
    timeout(timeout_dur, chan.handshake())
        .await
        .map_err(|_| format!("与源站 {target} 的 TLS 握手超时"))?
        .map_err(|e| format!("与源站 {target} 的 TLS 握手失败：{e}"))?;
    Ok(Upstream::tls(chan))
}

/// `relay` 的失败原因，带「响应头是否已经发出」这个关键信息。
///
/// 这个区分不能省：响应头一旦发出去，客户端就已经按头里的
/// `Transfer-Encoding: chunked`（或 `Content-Length`）开始解析正文了。
/// 这时再往同一个流里写一个完整的 `HTTP/1.1 502` 响应，那些字节会被
/// 当成正文/分块数据的一部分，浏览器直接报：
///
/// ```text
/// ERR_INVALID_CHUNKED_ENCODING
/// ```
///
/// 所以只有头还没发出去时才能补 502；已经发了就只能断开连接。
struct RelayError {
    message: String,
    /// true = 响应头（可能还有部分正文）已经写给客户端了
    head_sent: bool,
    /// 发给客户端的响应是不是 chunked。
    ///
    /// 这个字段很关键：分块响应**必须**以 `0\r\n\r\n` 收尾。中途失败时
    /// 如果只是断开连接，浏览器会看到一条没有结束块的分块流，直接报
    /// `ERR_INVALID_CHUNKED_ENCODING`（SSE 空闲超时最容易踩到）。
    /// 所以 head_sent + chunked 时，调用方要先补一个结束块再关。
    chunked: bool,
}

impl RelayError {
    /// 还没发响应头，可以安全地补一个错误响应。
    fn before_head(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            head_sent: false,
            chunked: false,
        }
    }

    /// 响应头已发出，只能断开；chunked 响应要额外补结束块。
    fn after_head(msg: impl Into<String>, chunked: bool) -> Self {
        Self {
            message: msg.into(),
            head_sent: true,
            chunked,
        }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl RelayError {
    /// 是不是「客户端自己断开了」——通常是浏览器滚页取消图片下载。
    ///
    /// Windows 上这类错误码：
    ///   10053 WSAECONNABORTED  软件中止了已建立的连接
    ///   10054 WSAECONNRESET     远程主机强迫关闭了连接
    ///   10058 WSAESHUTDOWN      套接字已关闭
    /// 以及 Rust 侧的 BrokenPipe / ConnectionReset。
    ///
    /// 这不是代理故障，刷成 WARNING 会淹没真正的错误，降到 DEBUG。
    fn is_client_gone(&self) -> bool {
        if self.message.contains("10053")
            || self.message.contains("10054")
            || self.message.contains("10058")
            || self.message.contains("Broken pipe")
            || self.message.contains("Connection reset")
        {
            return true;
        }
        // 回正文失败本身就是「往客户端写失败」，都是客户端没了
        self.message.starts_with("回正文失败")
    }
}

/// 把请求发给源站，边读边把响应转回客户端。
#[allow(clippy::too_many_arguments)]
async fn relay(
    channel: &mut TlsChannel<TcpStream>,
    mut upstream: Upstream,
    request: &[u8],
    origin: &Origin,
    cfg: &ProxyConfig,
    cors: &[String],
    method: &str,
    close: bool,
    _peer_s: &str,
    recorder: &mut Option<Recorder>,
) -> Result<u64, RelayError> {
    upstream
        .write_all(request)
        .await
        .map_err(|e| RelayError::before_head(format!("发请求失败: {e}")))?;
    upstream
        .flush()
        .await
        .map_err(|e| RelayError::before_head(e.to_string()))?;

    // 首包（响应头）用 origin_timeout：真连不上就该在这个时间内暴露
    let head = timeout(
        Duration::from_secs_f64(cfg.origin_timeout),
        read_head(&mut upstream),
    )
    .await
    .map_err(|_| RelayError::before_head(format!("源站 {} 首包超时", origin.host_header())))?
    .map_err(|e| RelayError::before_head(format!("读源站响应头失败: {e}")))?;

    let status = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    // 头先发出去：客户端立刻能看到 200 + text/event-stream，
    // 之后每收到一段正文就立刻转发（SSE 的打字机效果靠这一步）
    let head_out = http::rewrite_origin_head(&head, None, cors, cfg.cors, close);
    channel
        .write(&head_out)
        .await
        .map_err(|e| RelayError::before_head(format!("回响应头失败: {e}")))?;
    if let Some(r) = recorder.as_mut() {
        r.write_response_head(&head);
    }

    if method == "HEAD" {
        return Ok(0);
    }
    if !http::status_allows_body(&status) {
        return Ok(0);
    }

    // 头里声明了 Content-Length 就按原样发裸字节；只有长度未知
    // （chunked / 读到 EOF）才套分块。两者不能混。
    let chunked = http::body_length(&head).is_none();
    let idle = if cfg.sse_idle_timeout > 0.0 {
        Some(Duration::from_secs_f64(cfg.sse_idle_timeout))
    } else {
        None
    };
    let te_chunked = http::header(&head, "transfer-encoding")
        .to_ascii_lowercase()
        .contains("chunked");
    let want_len = http::body_length(&head);
    let mut decoder = http::ChunkedReader::new();
    let mut sent = 0u64;

    loop {
        let read_result = match idle {
            Some(d) => match timeout(d, upstream.read(65536)).await {
                Ok(r) => r,
                Err(_) => return Err(RelayError::after_head("源站正文空闲超时", chunked)),
            },
            None => upstream.read(65536).await,
        };
        let data = match read_result {
            Ok(v) => v,
            Err(e) => return Err(RelayError::after_head(format!("读源站正文失败: {e}"), chunked)),
        };
        if data.is_empty() {
            break;
        }

        let piece = if te_chunked {
            let out = decoder.feed(&data);
            if decoder.done && out.is_empty() {
                break;
            }
            out
        } else {
            data
        };
        if piece.is_empty() {
            if decoder.done {
                break;
            }
            continue;
        }

        let out = if chunked {
            http::chunk_frame(&piece)
        } else {
            piece.clone()
        };
        channel
            .write(&out)
            .await
            .map_err(|e| RelayError::after_head(format!("回正文失败: {e}"), chunked))?;
        sent += piece.len() as u64;
        if sent > http::MAX_STREAM_BODY as u64 {
            return Err(RelayError::after_head("流式响应超过 64 MiB", chunked));
        }
        if let Some(r) = recorder.as_mut() {
            r.write_body(&piece);
        }

        // 有 Content-Length 时读满就停，不等 EOF（源站可能 keep-alive）
        if let Some(want) = want_len {
            if sent >= want as u64 {
                break;
            }
        }
        if te_chunked && decoder.done {
            break;
        }
    }

    if chunked {
        channel
            .write(http::chunk_end())
            .await
            .map_err(|e| RelayError::after_head(format!("回分块结束失败: {e}"), chunked))?;
    }
    Ok(sent)
}

/// 读到 `\r\n\r\n` 为止（含）。
///
/// 头之后多读到的字节（通常就是正文开头）会存进 `up.pending`，
/// 不能丢：丢了客户端会拿到「Content-Length: 21 但正文 0 字节」。
async fn read_head(up: &mut Upstream) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    loop {
        if let Some(pos) = http::find_sub(&buf, b"\r\n\r\n") {
            let end = pos + 4;
            if end < buf.len() {
                up.pending.extend_from_slice(&buf[end..]);
                buf.truncate(end);
            }
            return Ok(buf);
        }
        if buf.len() > http::MAX_HTTP_HEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "响应头过长",
            ));
        }
        let data = up.read(4096).await?;
        if data.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "源站在响应头前关闭",
            ));
        }
        buf.extend_from_slice(&data);
    }
}

/// 把请求体从流里读掉并丢弃，只返回「下一轮要用的剩余字节」。
///
/// 本地应答的路径（mock / 预检 / Upgrade 502）不看请求体内容，但**必须
/// 把它从流里消费掉**。否则 keep-alive 循环会把残留的 body 当成下一个
/// 请求的请求行去解析——典型症状是连接莫名断开，或者客户端收到一段
/// 拼着 body 字节的垃圾响应。
///
/// 返回值的语义和 `read_request_body` 的 `tail_consumed` 一致：
/// `tail` 里属于本次 body 的部分被砍掉，剩下的原样交回。
async fn drain_body(
    channel: &mut TlsChannel<TcpStream>,
    head: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    match read_request_body(channel, head, tail).await {
        Ok((_body, consumed)) => tail[consumed.min(tail.len())..].to_vec(),
        // 读 body 出错（超限、连接断）时，这条连接已经不可信了。
        // 返回空 buf 让循环在下一轮读时自然发现 EOF 并退出。
        Err(_) => Vec::new(),
    }
}

/// 读请求体，返回 `(body, tail_consumed)`。
///
/// `tail_consumed` 是 `tail` 里被本次 body 用掉的字节数。keep-alive 下
/// 同一个 socket 会有多个请求，tail 里可能连着下一个请求的开头——
/// 必须告诉调用方消费到哪里，剩下的才能留给下一轮。
async fn read_request_body(
    channel: &mut TlsChannel<TcpStream>,
    head: &[u8],
    tail: &[u8],
) -> Result<(Vec<u8>, usize), String> {
    if http::header(head, "transfer-encoding")
        .to_ascii_lowercase()
        .contains("chunked")
    {
        // chunked 的 tail 消费量难以精确界定（分块边界可能在 tail 中间），
        // keep-alive + chunked 请求体是极罕见组合；这里保守地消费整个 tail，
        // 宁可让下一个请求从 socket 重新读（万一是 pipelining，交给上层处理）。
        let mut decoder = http::ChunkedReader::new();
        let mut body = decoder.feed(tail);
        let consumed = tail.len();
        while !decoder.done {
            let chunk = channel.read(65536).await.map_err(|e| e.to_string())?;
            if chunk.is_empty() {
                break;
            }
            body.extend_from_slice(&decoder.feed(&chunk));
            if body.len() > http::MAX_REQUEST_BODY {
                return Err("请求体超过 8 MiB".into());
            }
        }
        return Ok((body, consumed));
    }

    let raw_len = http::header(head, "content-length");
    let Ok(want) = raw_len.trim().parse::<usize>() else {
        return Ok((Vec::new(), 0)); // 没声明长度：没有请求体
    };
    if want == 0 {
        return Ok((Vec::new(), 0));
    }
    if want > http::MAX_REQUEST_BODY {
        return Err("请求体超过 8 MiB".into());
    }
    let from_tail = want.min(tail.len());
    let mut body = tail[..from_tail].to_vec();
    while body.len() < want {
        let take = (want - body.len()).min(65536);
        let chunk = channel.read(take).await.map_err(|e| e.to_string())?;
        if chunk.is_empty() {
            break; // 客户端提前关了：转发已收到的部分
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, from_tail))
}

/// 回跳板页 / SW 脚本，不碰网络。
async fn serve_landing(
    channel: &mut TlsChannel<TcpStream>,
    sni: &str,
    target: &str,
    cfg: &ProxyConfig,
    cors: &[String],
    peer_s: &str,
) {
    let path = http::path_of(target);
    let bare = path.split('?').next().unwrap_or(&path);

    if bare == origin::LANDING_SW_PATH {
        let body = origin::landing_worker();
        let mut extra = cors.to_vec();
        // 允许它接管整站（脚本在根路径，默认 scope 已经是 /，
        // 这个头是为了显式声明，避免某些浏览器按脚本所在目录收紧）
        extra.push("Service-Worker-Allowed: /".into());
        let _ = channel
            .write(&http::bytes_response(
                200,
                "OK",
                &body,
                "text/javascript; charset=utf-8",
                &extra,
            ))
            .await;
        log_info!("{peer_s}: {sni}{path} 回跳板 SW（{} 字节）", body.len());
        return;
    }

    let body = origin::landing_page(sni, cfg);
    let _ = channel
        .write(&http::bytes_response(
            200,
            "OK",
            &body,
            "text/html; charset=utf-8",
            cors,
        ))
        .await;
    log_info!("{peer_s}: {sni}{path} 回跳板页（{} 字节）", body.len());
}

/// 启动监听。
pub async fn serve(state: Arc<State>) -> std::io::Result<()> {
    let cfg = &state.cfg;
    let listener = TcpListener::bind((cfg.listen_host.as_str(), cfg.listen_port)).await?;

    match &cfg.upstream {
        None => log_warn!("上游代理未启用：直连目标域名。若 DNS 把域名指到本机，会自己连自己。"),
        Some((h, p)) => log_info!("上游代理: {h}:{p}"),
    }
    log_info!(
        "SNI 代理监听 {}:{}（目标端口 {}，并发上限 {}）",
        cfg.listen_host,
        cfg.listen_port,
        cfg.target_port,
        cfg.max_connections
    );

    let slots = Arc::new(Semaphore::new(cfg.max_connections));
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::net::tune_tcp(&stream);
        let state = state.clone();
        let slots = slots.clone();
        tokio::spawn(async move {
            handle_client(stream, peer, state, slots).await;
        });
    }
}

/// 本机管理控制端口：只绑回环，提供两个端点（规范 6.3）。
///
/// - `POST /activate` 或 `GET /activate` → 打开 5 分钟窗口（重复调用重置计时），回 200
/// - `GET /status` → 回 JSON，含 `active` 与 `remaining_secs`
///
/// `/activate` 同时接受 GET 是刻意的：方便在浏览器地址栏直接敲一下。
/// 代价是别的网页可以用 `<img src="http://127.0.0.1:18445/activate">`
/// 触发它（浏览器会真的发请求，CORS 只挡住读响应）。只绑回环时影响很小，
/// 但如果你把它转发到外网，请只用 POST。
///
/// 这是纯 HTTP/1.1 明文服务，不走 TLS，也没有认证——因为它只绑 127.0.0.1，
/// 本机任何进程本来就能读代理的内存，不构成额外攻击面。要远程触发请自己
/// 用 SSH 端口转发，不要把它绑到 0.0.0.0。
pub async fn serve_admin(port: u16, admin: Arc<crate::mock::LocalAdmin>) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    log_info!("本机管理控制端口 127.0.0.1:{port}（GET|POST /activate，GET /status）");
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let admin = admin.clone();
        let peer_s = format!("{}:{}", peer.ip(), peer.port());
        tokio::spawn(async move {
            // 读请求头（控制请求很短，一次读就够了；不够就再读一次）
            let mut buf = vec![0u8; 4096];
            let mut used = 0usize;
            let head_end = loop {
                if let Some(p) = http::find_sub(&buf[..used], b"\r\n\r\n") {
                    break p + 4;
                }
                if used >= buf.len() {
                    break 0;
                }
                match stream.read(&mut buf[used..]).await {
                    Ok(0) | Err(_) => break 0,
                    Ok(n) => used += n,
                }
            };
            if head_end == 0 {
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                return;
            }
            let head = &buf[..head_end];
            let (method, target) = http::parse_request_head(head);
            let path = target.split('?').next().unwrap_or(&target);

            // 额外响应头（405 的 Allow）。只有 405 用到，别的留空。
            let mut extra_head = String::new();
            let (status, body, ctype): (&str, Vec<u8>, &str) =
                match (method.as_str(), path) {
                    ("GET" | "POST", "/activate") => {
                        admin.activate();
                        log_info!("{peer_s}: 本机管理窗口已激活（5 分钟）");
                        ("200 OK", br#"{"activated":true}"#.to_vec(), crate::mock::ACTIVATE_CT)
                    }
                    ("GET", "/status") => {
                        let remaining = admin.remaining_secs();
                        let active = admin.is_active();
                        log_debug!("{peer_s}: 查询本机管理窗口状态（active={active}, remaining={remaining}）");
                        let body = format!(
                            "{{\"active\":{},\"remaining_secs\":{}}}",
                            active, remaining
                        )
                        .into_bytes();
                        ("200 OK", body, crate::mock::ACTIVATE_CT)
                    }
                    // 路径对、方法不对：405 而不是 404，并告诉对方能用什么方法
                    (_, "/activate") => {
                        extra_head.push_str("Allow: GET, POST\r\n");
                        (
                            "405 Method Not Allowed",
                            b"Method Not Allowed".to_vec(),
                            "text/plain; charset=utf-8",
                        )
                    }
                    (_, "/status") => {
                        extra_head.push_str("Allow: GET\r\n");
                        (
                            "405 Method Not Allowed",
                            b"Method Not Allowed".to_vec(),
                            "text/plain; charset=utf-8",
                        )
                    }
                    _ => (
                        "404 Not Found",
                        b"Not Found".to_vec(),
                        "text/plain; charset=utf-8",
                    ),
                };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra_head}Connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        });
    }
}

/// 让 `IpAddr` 能直接当 host 用。
pub fn ip_text(ip: IpAddr) -> String {
    ip.to_string()
}
