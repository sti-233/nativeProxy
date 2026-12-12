//! MITM 路径的端到端验证：代理在本地终止 TLS，再以 **HTTPS** 连真实目标。
//!
//! 这条路径和明文源站那条完全不同——它要走 `Upstream::Tls`，
//! 也就是在 CONNECT 隧道里再套一层 rustls 客户端。之前所有 e2e 测试
//! 用的都是 http:// 源站，这层没被验证过，所以单独补上。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use native_proxy::config::ProxyConfig;
use native_proxy::server::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 起一个 **HTTPS** 源站（自签证书），返回地址。
async fn start_https_origin() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_cfg = Arc::new(self_signed_config());

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let cfg = server_cfg.clone();
            tokio::spawn(async move {
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match tls.read(&mut chunk).await {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if native_proxy::http::find_sub(&buf, b"\r\n\r\n").is_some() {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();

                // 大响应体：远超单个 TLS 记录（16 KB）和 rustls deframer
                // 缓冲（约 18 KB）。以前 feed_pending 连续 read_tls 却只在
                // 最后 process 一次，这里就会报 message buffer full。
                if path.starts_with("/big") {
                    let body = vec![b'x'; 256 * 1024];
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                         Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    // 分几段写，逼出「一条记录跨多次 fill」的情形
                    for part in body.chunks(7000) {
                        if tls.write_all(part).await.is_err() {
                            return;
                        }
                        let _ = tls.flush().await;
                    }
                    let _ = tls.flush().await;
                    return;
                }

                // 发完响应头和一小段正文就卡住：用来验证代理在「响应头
                // 已经发出」之后出错时，不会把 502 塞进分块正文里。
                if path.starts_with("/stall") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                              Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                        )
                        .await;
                    let _ = tls.flush().await;
                    // 卡住不关，让代理侧的空闲超时先触发
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }

                let body = format!("TLS-ORIGIN-OK path={path}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     X-Origin-Scheme: https\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });
    addr
}

/// 自签的服务器配置（源站侧，测试专用）。
fn self_signed_config() -> rustls::ServerConfig {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    let cert = params.self_signed(&key).unwrap();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
    );
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap()
}

async fn start_proxy(mut cfg: ProxyConfig) -> SocketAddr {
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.listen_host = "127.0.0.1".into();
    cfg.listen_port = addr.port();
    cfg.upstream = None;
    cfg.origin_timeout = 5.0;
    let state = State::new(cfg).unwrap();
    tokio::spawn(async move {
        let _ = native_proxy::server::serve(state).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    addr
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls_pki_types::CertificateDer<'_>,
        _i: &[rustls_pki_types::CertificateDer<'_>],
        _n: &rustls_pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth(),
    )
}

async fn request(proxy: SocketAddr, sni: &str, raw: &str) -> String {
    let tcp = TcpStream::connect(proxy).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config());
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(raw.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => break,
        }
        if out.len() > 1 << 20 {
            break;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[tokio::test]
async fn mitm_reaches_https_origin() {
    let origin = start_https_origin().await;

    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    // https:// 源站 -> origin.tls = true -> 走 Upstream::Tls
    cfg.origins.insert(
        "mitm.test".into(),
        format!("https://localhost:{}/", origin.port()),
    );
    // 源站是自签的，默认不校验；这里显式确认默认值就是 false
    assert!(!cfg.verify_upstream);
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "mitm.test",
        "GET /secure HTTP/1.1\r\nHost: mitm.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(
        resp.contains("TLS-ORIGIN-OK path=/secure"),
        "应真的连上了 HTTPS 源站：{resp}"
    );
    assert!(
        resp.contains("X-Origin-Scheme: https"),
        "源站响应头应保留：{resp}"
    );
}

#[tokio::test]
async fn mitm_preserves_status_and_body() {
    let origin = start_https_origin().await;

    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.origins.insert(
        "mitm2.test".into(),
        format!("https://localhost:{}/", origin.port()),
    );
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "mitm2.test",
        "POST /data HTTP/1.1\r\nHost: mitm2.test\r\nContent-Length: 3\r\n\
         Connection: close\r\n\r\nabc",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("TLS-ORIGIN-OK path=/data"), "{resp}");
}

#[tokio::test]
async fn mitm_unreachable_origin_gives_502() {
    // 指向一个没人监听的端口：应当快速回 502，而不是挂住
    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.origin_timeout = 1.0;
    cfg.origins
        .insert("dead.test".into(), "https://127.0.0.1:1/".into());
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "dead.test",
        "GET /x HTTP/1.1\r\nHost: dead.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 502"),
        "连不上源站应回 502：{resp}"
    );
}

/// 回归：大响应体不能触发 rustls 的 `message buffer full`。
///
/// 曾经的 bug 在 `TlsChannel::feed_pending`：它在 while 循环里连续调
/// `read_tls`，却只在循环结束后调一次 `process_new_packets`。rustls 的
/// deframer 缓冲上限约 18 KB，只有 `process_new_packets` 会清空它，所以
/// 只要源站一次发来超过这个量的密文（下载大文件、视频流都会），缓冲就
/// 溢出，报 `message buffer full`，连接随机断开。
///
/// 这条测试让源站分多段发 256 KB，正好覆盖「一条 TLS 记录跨多次 fill」。
#[tokio::test]
async fn mitm_large_body_does_not_overflow_tls_buffer() {
    let origin = start_https_origin().await;

    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.origin_timeout = 5.0;
    cfg.sse_idle_timeout = 5.0;
    cfg.origins.insert(
        "big.test".into(),
        format!("https://localhost:{}/", origin.port()),
    );
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "big.test",
        "GET /big HTTP/1.1\r\nHost: big.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{}", &resp[..200.min(resp.len())]);
    // 正文必须完整：256 KB 的 'x'
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    assert_eq!(
        body.len(),
        256 * 1024,
        "正文被截断了：只收到 {} 字节（message buffer full 会导致中途断流）",
        body.len()
    );
    assert!(body.bytes().all(|b| b == b'x'), "正文内容被污染");
}

/// 回归：响应头已经发给客户端之后出错，不能再往流里写 502。
///
/// 曾经的 bug：`relay` 返回 `Result<u64, String>`，调用方不看「响应头是否
/// 已发出」，一律补一个 `HTTP/1.1 502`。可客户端此时已经按头里的
/// `Transfer-Encoding: chunked` 在解析正文了，那段明文头会被当成分块数据，
/// 浏览器直接报 `ERR_INVALID_CHUNKED_ENCODING`。
///
/// 正确行为：头已发出就只断开，客户端看到的是「传输中断」，而不是一坨
/// 污染了解析器的垃圾字节。
#[tokio::test]
async fn mitm_midstream_failure_does_not_inject_502_into_chunked_body() {
    let origin = start_https_origin().await;

    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.origin_timeout = 5.0;
    // 调小空闲超时，让 /stall 的源站在测试时限内被判定为超时
    cfg.sse_idle_timeout = 0.5;
    cfg.origins.insert(
        "stall.test".into(),
        format!("https://localhost:{}/", origin.port()),
    );
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "stall.test",
        "GET /stall HTTP/1.1\r\nHost: stall.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    // 已经收到的分块正文还在
    assert!(resp.contains("hello"), "首批正文应已转发：{resp}");
    // 关键断言：流里不能出现第二个 HTTP 响应头
    assert!(
        !resp.contains("502"),
        "响应头已发出后不该再塞 502（会让浏览器报 ERR_INVALID_CHUNKED_ENCODING）：{resp}"
    );
    assert_eq!(
        resp.matches("HTTP/1.1").count(),
        1,
        "整个流里只应有开头那一个状态行：{resp}"
    );
    // 关键：发给客户端的是 chunked，中途超时断开时必须补合法结束块，
    // 否则浏览器分块解析器读到 EOF 仍没闭合，报 ERR_INVALID_CHUNKED_ENCODING。
    // 源站先发了 `5\r\nhello\r\n`，我们应补上 `0\r\n\r\n` 收尾。
    // 注意不能用 trim_end()：它会把结尾的 \r\n 也吃掉。
    assert!(
        resp.ends_with("0\r\n\r\n"),
        "chunked 响应中途失败应补结束块 0\\r\\n\\r\\n：{resp:?}"
    );
}
