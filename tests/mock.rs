//! 本地伪造端点的端到端验证（对齐 tekit docs/mock.md 规范第 11 节）。
//!
//! 这些端点在本地应答、不连源站，所以测试**不需要**起 HTTPS 源站：
//! 只要 TLS 握手能完成（客户端 NoVerify），mock 分派就会命中。
//! 逐字节一致性由 src/mock.rs 的单元测试覆盖；这里验证的是
//! 经真实代理 + TLS 通道后的完整响应。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use native_proxy::config::ProxyConfig;
use native_proxy::mock;
use native_proxy::server::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

/// 起一个代理，返回地址。不需要源站：mock 端点本地应答。
async fn start_proxy(mut cfg: ProxyConfig) -> SocketAddr {
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.listen_host = "127.0.0.1".into();
    cfg.listen_port = addr.port();
    cfg.upstream = None;
    cfg.hello_timeout = 5.0;
    cfg.origin_timeout = 2.0;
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

fn base_cfg() -> ProxyConfig {
    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg
}

/// 起一个带本机管理控制端口的代理，返回 (代理地址, 管理端口)。
async fn start_proxy_with_admin(mut cfg: ProxyConfig) -> (SocketAddr, u16) {
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let probe2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let admin_port = probe2.local_addr().unwrap().port();
    drop(probe2);

    cfg.listen_host = "127.0.0.1".into();
    cfg.listen_port = addr.port();
    cfg.upstream = None;
    cfg.hello_timeout = 5.0;
    cfg.origin_timeout = 2.0;
    cfg.admin_port = Some(admin_port);
    let state = State::new(cfg).unwrap();
    let admin = state.local_admin.clone();
    tokio::spawn(async move {
        let _ = native_proxy::server::serve(state).await;
    });
    tokio::spawn(async move {
        let _ = native_proxy::server::serve_admin(admin_port, admin).await;
    });
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok()
            && TcpStream::connect(("127.0.0.1", admin_port)).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, admin_port)
}

/// 访问管理控制端口，返回响应体字符串。
async fn admin_request(port: u16, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 发一个请求，读到 EOF（要求请求带 Connection: close），返回原始字节。
async fn request(proxy: SocketAddr, sni: &str, raw: &str) -> Vec<u8> {
    let tcp = TcpStream::connect(proxy).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config());
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(raw.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
        if out.len() > 1 << 20 {
            break;
        }
    }
    out
}

fn body_of(resp: &[u8]) -> &[u8] {
    let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    &resp[pos..]
}

// ── 规范 11.2：应答字节 ─────────────────────────────────────────────

#[tokio::test]
async fn status_get_returns_device_status() {
    let proxy = start_proxy(base_cfg()).await;
    let resp = request(
        proxy,
        "api.changyan.com",
        "GET /edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status HTTP/1.1\r\n\
         Host: api.changyan.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(text.contains("Content-Type: application/json;charset=utf-8\r\n"), "{text}");
    assert_eq!(body_of(&resp), br#"{"network":"tekit","role":"device","version":1}"#);
}

#[tokio::test]
async fn status_non_get_returns_405() {
    let proxy = start_proxy(base_cfg()).await;
    for method in ["POST", "HEAD"] {
        let resp = request(
            proxy,
            "api.changyan.com",
            &format!(
                "{method} /edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status HTTP/1.1\r\n\
                 Host: api.changyan.com\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"), "{method}: {text}");
        assert!(text.contains("Content-Length: 18\r\n"), "{method}: {text}");
        if method == "HEAD" {
            // HEAD 不写 body，但 Content-Length 仍是 18（规范 11.4）
            assert!(body_of(&resp).is_empty(), "HEAD 不应有 body：{text}");
        } else {
            assert_eq!(body_of(&resp), b"Method Not Allowed", "{method}");
        }
    }
}

#[tokio::test]
async fn reject_v7_returns_403() {
    let proxy = start_proxy(base_cfg()).await;
    // GET 也 reject（Reject 不检查方法）
    for method in ["GET", "POST"] {
        let resp = request(
            proxy,
            "api.changyan.com",
            &format!(
                "{method} /mdm/dev/queryApplicationByConditionV7?app=1 HTTP/1.1\r\n\
                 Host: api.changyan.com\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{method}: {text}");
        assert_eq!(body_of(&resp), b"Forbidden");
    }
}

#[tokio::test]
async fn telemetry_constants() {
    let proxy = start_proxy(base_cfg()).await;
    // #3 insertViolationRecord / #4 uploadViolationV4 → MDM_OK
    for path in ["/mdm/dev/insertViolationRecord", "/mdm/uploadViolationV4"] {
        let resp = request(
            proxy,
            "api.changyan.com",
            &format!(
                "POST {path} HTTP/1.1\r\nHost: api.changyan.com\r\n\
                 Content-Type: application/json\r\nContent-Length: 2\r\n\
                 Connection: close\r\n\r\n{{}}"
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {text}");
        assert!(text.contains("Content-Type: application/json; charset=utf-8\r\n"), "{path}: {text}");
        assert_eq!(
            body_of(&resp),
            br#"{"message":"","class":"com.iflytek.edu.mdm.model.ResultModel","status":"200"}"#
        );
    }
    // #14 dcp → BIGDATA_OK
    let resp = request(
        proxy,
        "dcp.changyan.com",
        "POST /dcp-upload/upload HTTP/1.1\r\nHost: dcp.changyan.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(body_of(&resp), br#"{"code":200,"message":"","data":""}"#);
}

#[tokio::test]
async fn local_policy_assets() {
    let proxy = start_proxy(base_cfg()).await;
    let cases: &[(&str, &[u8])] = &[
        ("/mdm/teaManage/getTeaManageData", include_bytes!("../mock/teamanage.json")),
        ("/mdm/getUserStrategyListV4", include_bytes!("../mock/user.json")),
        ("/mdm/getDevStrategyListV4", include_bytes!("../mock/dev.json")),
        ("/mdm/site/getLatestWOBSiteListV6", include_bytes!("../mock/wob.json")),
        ("/mdm/site/getAppSiteV1", include_bytes!("../mock/appsite.json")),
    ];
    for (path, expected) in cases {
        let resp = request(
            proxy,
            "API.CHANGYAN.COM", // host 大小写不敏感
            &format!(
                "GET {path} HTTP/1.1\r\nHost: api.changyan.com\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {text}");
        // 素材用不带空格的内容类型
        assert!(text.contains("Content-Type: application/json;charset=utf-8\r\n"), "{path}: {text}");
        assert_eq!(body_of(&resp), *expected, "{path} 字节不一致");
    }
}

// ── 规范 11.3：开关 ────────────────────────────────────────────────

#[tokio::test]
async fn telemetry_toggle_passes_through() {
    let mut cfg = base_cfg();
    cfg.mock.block_telemetry = false;
    let proxy = start_proxy(cfg).await;
    // 关掉 telemetry：#3/#4/#14 不再本地应答。
    // 它们会尝试连源站（连不上），返回 502 —— 总之不是 MDM_OK。
    let resp = request(
        proxy,
        "api.changyan.com",
        "POST /mdm/dev/insertViolationRecord HTTP/1.1\r\n\
         Host: api.changyan.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_ne!(body_of(&resp), br#"{"message":"","class":"com.iflytek.edu.mdm.model.ResultModel","status":"200"}"#);
    // #5 reject 不受影响
    let resp = request(
        proxy,
        "api.changyan.com",
        "GET /mdm/dev/queryApplicationByConditionV7 HTTP/1.1\r\n\
         Host: api.changyan.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(body_of(&resp), b"Forbidden");
}

// ── 规范 11.4：边界 ────────────────────────────────────────────────

#[tokio::test]
async fn bad_requests_return_400() {
    let proxy = start_proxy(base_cfg()).await;

    // 多个 Host 头 → 400
    let resp = request(
        proxy,
        "api.changyan.com",
        "GET /mdm/dev/queryApplicationByConditionV7 HTTP/1.1\r\n\
         Host: api.changyan.com\r\nHost: evil.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "多 Host 应回 400：{text}");
    assert_eq!(body_of(&resp), b"Bad Request");

    // target 不以 '/' 开头 → 400
    let resp = request(
        proxy,
        "api.changyan.com",
        "GET mdm/status HTTP/1.1\r\nHost: api.changyan.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "非法 target 应回 400：{text}");
}

#[tokio::test]
async fn upgrade_returns_502_before_route() {
    let proxy = start_proxy(base_cfg()).await;
    // 即使打的是 mock 端点，带 Upgrade 也先回 502
    let resp = request(
        proxy,
        "api.changyan.com",
        "GET /edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status HTTP/1.1\r\n\
         Host: api.changyan.com\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
    assert_eq!(body_of(&resp), b"Bad Gateway: Upgrade is not supported");
}

// ── 回归：mock 端点带请求体时，body 不能被当成下一个请求 ────────────

/// mock 端点（#4 uploadViolationV4）是 POST 带 JSON body 的。
/// 如果 mock 分支回完应答不消费请求体，残留的 body 会被 keep-alive 循环
/// 当成下一个请求的开头去解析，导致连接被写进垃圾响应 / 直接断开。
#[tokio::test]
async fn mock_post_with_body_then_next_request_on_same_connection() {
    let proxy = start_proxy(base_cfg()).await;
    let tcp = TcpStream::connect(proxy).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("api.changyan.com".to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config());
    let mut tls = connector.connect(name, tcp).await.unwrap();

    let body = r#"{"violationList":[{"id":1,"reason":"test"}]}"#;
    let req1 = format!(
        "POST /mdm/uploadViolationV4 HTTP/1.1\r\nHost: api.changyan.com\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    // 紧跟着在同一连接上发第二个请求
    let req2 = "GET /edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status HTTP/1.1\r\n\
                Host: api.changyan.com\r\nConnection: close\r\n\r\n";

    tls.write_all(req1.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    tls.write_all(req2.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while out
        .windows(12)
        .filter(|w| *w == b"HTTP/1.1 200" || *w == b"HTTP/1.1 400")
        .count()
        < 2
    {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, tls.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&out);
    // 第一个响应：mock 的 MDM_OK
    assert!(text.contains("ResultModel"), "第一个 mock 应答应在：{text}");
    // 第二个响应：status 的 DEVICE_STATUS（证明 body 没被误当请求）
    assert!(
        text.contains("role\":\"device\""),
        "第二个请求应正常应答（说明 body 已被消费）：{text}"
    );
    // 不该出现把 body 当请求行解析后产生的 400
    assert!(
        !text.contains("400 Bad Request"),
        "body 被误当成下一个请求了：{text}"
    );
}

// ── keep-alive：同一 TLS 连接处理多个请求 ──────────────────────────

#[tokio::test]
async fn keep_alive_multiple_requests_one_connection() {
    let proxy = start_proxy(base_cfg()).await;
    let tcp = TcpStream::connect(proxy).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("api.changyan.com".to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_config());
    let mut tls = connector.connect(name, tcp).await.unwrap();

    let req1 = "GET /edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status HTTP/1.1\r\n\
                Host: api.changyan.com\r\n\r\n";
    let req2 = "GET /mdm/dev/queryApplicationByConditionV7 HTTP/1.1\r\n\
                Host: api.changyan.com\r\n\r\n";

    // 两个请求都不带 Connection: close，应在同一连接上依次应答
    tls.write_all(req1.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    tls.write_all(req2.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    // 等到两个响应都到（以出现两个状态行为准）
    while out.windows(12).filter(|w| *w == b"HTTP/1.1 200" || *w == b"HTTP/1.1 403").count() < 2 {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, tls.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("HTTP/1.1 200 OK"), "第一个请求应回 200：{text}");
    assert!(text.contains("HTTP/1.1 403 Forbidden"), "第二个请求应回 403：{text}");
    assert!(text.contains("role\":\"device\""), "第一个响应体应在：{text}");
    assert!(text.contains("Forbidden"), "第二个响应体应在：{text}");
}

#[tokio::test]
async fn mock_module_exposes_expected_constants() {
    assert_eq!(mock::path_of("/a/b?x=1"), "/a/b");
    assert_eq!(mock::path_of("/a/b"), "/a/b");
    assert_eq!(mock::action_name(mock::Action::Reject), "reject");
}

// ── LOCAL_ADMIN：控制端口开窗 → #1/#2 命中 → checkCode 关窗 ──────────

#[tokio::test]
async fn admin_accepts_get_and_post_and_rejects_wrong_method() {
    let (proxy, admin_port) = start_proxy_with_admin(base_cfg()).await;
    let _ = proxy;

    // GET /activate 也应该开窗（方便浏览器地址栏直接敲）
    let r = admin_request(
        admin_port,
        "GET /activate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "GET /activate 应成功：{r}");
    assert!(r.contains("\"activated\":true"), "{r}");

    // 窗口确实开了
    let st = admin_request(
        admin_port,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(st.contains("\"active\":true"), "{st}");

    // 方法不对 → 405 + Allow，不是 404
    let r = admin_request(
        admin_port,
        "DELETE /activate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 405 Method Not Allowed"), "{r}");
    assert!(r.to_lowercase().contains("allow: get, post"), "{r}");

    let r = admin_request(
        admin_port,
        "POST /status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 405 Method Not Allowed"), "{r}");
    assert!(r.to_lowercase().contains("allow: get"), "{r}");

    // 未知路径仍是 404
    let r = admin_request(
        admin_port,
        "GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");
}

#[tokio::test]
async fn local_admin_full_flow() {
    let (proxy, admin_port) = start_proxy_with_admin(base_cfg()).await;

    // 初始：窗口关闭，#1 sendMessageV3 不匹配 → passthrough（连不上源站→502）
    let resp = request(
        proxy,
        "api.changyan.com",
        "POST /mdm/sendMessageV3 HTTP/1.1\r\nHost: api.changyan.com\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        !String::from_utf8_lossy(&resp).contains("ResultModel"),
        "未激活时 #1 不应伪造应答：{}",
        String::from_utf8_lossy(&resp)
    );

    // 查状态：active=false
    let st = admin_request(
        admin_port,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(st.contains("\"active\":false"), "{st}");

    // POST /activate 开窗
    let act = admin_request(
        admin_port,
        "POST /activate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n",
    )
    .await;
    assert!(act.starts_with("HTTP/1.1 200 OK"), "{act}");
    assert!(act.contains("\"activated\":true"), "{act}");

    // 查状态：active=true，剩余接近 300
    let st = admin_request(
        admin_port,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(st.contains("\"active\":true"), "{st}");
    // 刚激活，剩余应在 298..=300 之间（测试执行会花掉零点几秒）
    let remain = st
        .split("\"remaining_secs\":")
        .nth(1)
        .and_then(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u64>().ok())
        .unwrap_or(0);
    assert!((298..=300).contains(&remain), "剩余秒数异常：{st}");

    // 激活后：#1 → MDM_OK
    let resp = request(
        proxy,
        "api.changyan.com",
        "POST /mdm/sendMessageV3 HTTP/1.1\r\nHost: api.changyan.com\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        body_of(&resp),
        br#"{"message":"","class":"com.iflytek.edu.mdm.model.ResultModel","status":"200"}"#
    );

    // #2 checkCodeV3 → MDM_OK，且副作用关窗
    let resp = request(
        proxy,
        "api.changyan.com",
        "POST /mdm/checkCodeV3 HTTP/1.1\r\nHost: api.changyan.com\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        body_of(&resp),
        br#"{"message":"","class":"com.iflytek.edu.mdm.model.ResultModel","status":"200"}"#
    );

    // 关窗后查状态：active=false
    let st = admin_request(
        admin_port,
        "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(st.contains("\"active\":false"), "checkCode 应关窗：{st}");

    // 关窗后 #1 又变 passthrough
    let resp = request(
        proxy,
        "api.changyan.com",
        "POST /mdm/sendMessageV3 HTTP/1.1\r\nHost: api.changyan.com\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        !String::from_utf8_lossy(&resp).contains("ResultModel"),
        "关窗后 #1 不应再伪造应答"
    );
}
