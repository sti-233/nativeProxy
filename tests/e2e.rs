//! 端到端联调：真的起一个源站 + 一个代理，用 TLS 客户端打进去。
//!
//! 覆盖的是「本地终止 TLS -> 改写请求 -> 拿源站响应 -> 补 CORS -> 回给客户端」
//! 这条完整链路，以及跳板页 / 302 路由 / 预检应答这几个本地分支。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use native_proxy::config::ProxyConfig;
use native_proxy::server::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 起一个最小的 HTTP 源站，返回它的地址。
async fn start_origin() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk).await {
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
                let resp = origin_response(&path);
                let _ = stream.write_all(&resp).await;
                let _ = stream.flush().await;
            });
        }
    });
    addr
}

fn origin_response(path: &str) -> Vec<u8> {
    if path.starts_with("/avatar") {
        let body = b"AVATAR";
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/webp\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        return out;
    }
    if path.starts_with("/chunked") {
        let mut out =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        out.extend_from_slice(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        return out;
    }
    if path.starts_with("/404") {
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nnop".to_vec();
    }
    let body = format!("ORIGIN-OK path={path}");
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nX-Origin: e2e\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// 起一个代理，返回它的地址。
async fn start_proxy(mut cfg: ProxyConfig) -> SocketAddr {
    // 先占一个端口拿到号，再放掉交给代理监听（测试里这点竞争无所谓）
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    cfg.listen_host = "127.0.0.1".into();
    cfg.listen_port = addr.port();
    cfg.upstream = None; // 直连，测试里不走上游代理
    cfg.hello_timeout = 5.0;
    cfg.origin_timeout = 5.0;
    cfg.sse_idle_timeout = 5.0;

    let state = State::new(cfg).unwrap();
    tokio::spawn(async move {
        let _ = native_proxy::server::serve(state).await;
    });
    // 等监听起来
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    addr
}

/// 不校验证书的客户端（测试专用）。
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

/// 用 TLS 连代理，发一个请求，返回原始响应字节。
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

fn base_cfg(origin: SocketAddr) -> ProxyConfig {
    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.origins
        .insert("e2e.test".into(), format!("http://{origin}/"));
    cfg
}

#[tokio::test]
async fn proxies_request_and_adds_cors() {
    let origin = start_origin().await;
    let proxy = start_proxy(base_cfg(origin)).await;

    let resp = request(
        proxy,
        "e2e.test",
        "GET /hello HTTP/1.1\r\nHost: e2e.test\r\nOrigin: https://app.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("ORIGIN-OK path=/hello"), "{resp}");
    assert!(resp.contains("X-Origin: e2e"), "应保留源站响应头：{resp}");
    assert!(
        resp.contains("Access-Control-Allow-Origin: https://app.test"),
        "应补 CORS：{resp}"
    );
    assert!(
        resp.contains("Access-Control-Allow-Credentials: true"),
        "{resp}"
    );
    assert!(resp.contains("Cache-Control: no-store"), "{resp}");
}

#[tokio::test]
async fn keeps_origin_status_code() {
    let origin = start_origin().await;
    let proxy = start_proxy(base_cfg(origin)).await;
    let resp = request(
        proxy,
        "e2e.test",
        "GET /404 HTTP/1.1\r\nHost: e2e.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 404 Not Found"),
        "404 不能被改成 200：{resp}"
    );
}

#[tokio::test]
async fn dechunks_and_reframes() {
    let origin = start_origin().await;
    let proxy = start_proxy(base_cfg(origin)).await;
    let resp = request(
        proxy,
        "e2e.test",
        "GET /chunked HTTP/1.1\r\nHost: e2e.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    // 源站是 chunked、长度未知 -> 代理重新分块，正文要还原成 hello world
    assert!(resp.contains("Transfer-Encoding: chunked"), "{resp}");
    assert!(resp.contains("hello world"), "分块应被还原：{resp}");
    assert!(
        !resp.contains("5\r\nhello"),
        "不该把源站的分块原样透出：{resp}"
    );
}

#[tokio::test]
async fn preflight_is_answered_locally() {
    let origin = start_origin().await;
    let proxy = start_proxy(base_cfg(origin)).await;
    let resp = request(
        proxy,
        "e2e.test",
        "OPTIONS /x HTTP/1.1\r\nHost: e2e.test\r\nOrigin: https://app.test\r\n\
         Access-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 204"), "{resp}");
    assert!(resp.contains("Access-Control-Max-Age: 600"), "{resp}");
    assert!(!resp.contains("ORIGIN-OK"), "预检不该打到源站：{resp}");
}

#[tokio::test]
async fn route_hit_returns_302() {
    let origin = start_origin().await;
    let mut cfg = base_cfg(origin);
    cfg.routes = vec![(
        "img.test".into(),
        "=/p.webp".into(),
        "http://10.0.0.9/avatar".into(),
    )];
    let proxy = start_proxy(cfg).await;

    let resp = request(
        proxy,
        "img.test",
        "GET /p.webp HTTP/1.1\r\nHost: img.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 302"), "{resp}");
    assert!(resp.contains("Location: http://10.0.0.9/avatar"), "{resp}");
    assert!(!resp.contains("ORIGIN-OK"), "命中路由不该去源站：{resp}");
}

#[tokio::test]
async fn landing_page_and_sw() {
    let origin = start_origin().await;
    let mut cfg = base_cfg(origin);
    cfg.landing
        .insert("spark.test".into(), "https://example.test/page".into());
    let proxy = start_proxy(cfg).await;

    let page = request(
        proxy,
        "spark.test",
        "GET /whatever HTTP/1.1\r\nHost: spark.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(
        page.contains("https://example.test/page"),
        "应带跳转目标：{page}"
    );
    assert!(!page.contains("ORIGIN-OK"), "跳板页不该连源站：{page}");

    let sw = request(
        proxy,
        "spark.test",
        "GET /__spark-sw.js HTTP/1.1\r\nHost: spark.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(sw.contains("text/javascript"), "{sw}");
    assert!(sw.contains("Service-Worker-Allowed: /"), "{sw}");
    assert!(sw.contains("addEventListener('install'"), "{sw}");
}

#[tokio::test]
async fn no_sni_falls_back_to_local_ip() {
    // 客户端不带 SNI 直接连 IP：兜底源站用「客户端连进来的那个本地 IP」。
    // 这里源站就在 127.0.0.1，所以兜底 auto 会指到 127.0.0.1:80，
    // 测试里把兜底改成显式源站，验证这条链路本身通。
    let origin = start_origin().await;
    let mut cfg = base_cfg(origin);
    cfg.fallback_origin = format!("{origin}");
    let proxy = start_proxy(cfg).await;

    // IP 作为 SNI 会带 IP SAN 的证书，TLS 层能过
    let resp = request(
        proxy,
        "127.0.0.1",
        "GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("ORIGIN-OK path=/ip"), "{resp}");
}

#[tokio::test]
async fn post_body_is_forwarded() {
    let origin = start_origin().await;
    let proxy = start_proxy(base_cfg(origin)).await;
    // 源站会把请求路径回显，这里只验证带 body 的请求不会挂住
    let resp = request(
        proxy,
        "e2e.test",
        "POST /submit HTTP/1.1\r\nHost: e2e.test\r\nContent-Length: 5\r\n\
         Connection: close\r\n\r\nhello",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("ORIGIN-OK path=/submit"), "{resp}");
}
