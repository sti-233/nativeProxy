//! 透传路径与 DNS 服务的端到端验证。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use native_proxy::config::{DnsConfig, ProxyConfig};
use native_proxy::server::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 起一个「假的上游 TLS 服务器」：收到什么就回什么，用来验证透传不丢字节。
async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) => return,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });
    addr
}

async fn start_proxy(mut cfg: ProxyConfig) -> SocketAddr {
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.listen_host = "127.0.0.1".into();
    cfg.listen_port = addr.port();
    cfg.upstream = None;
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

/// 造一条真实的 ClientHello（用 rustls 的客户端，写到内存里再取出来）。
///
/// 注意只能调一次 `write_tls`：ClientHello 写完就从待发队列里拿走了，
/// 先往临时 Vec 写一次再把结果丢掉，第二次就什么都拿不到。
#[allow(deprecated)]
fn client_hello_bytes(sni: &str) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth(),
    );
    let name = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(cfg, name).unwrap();
    assert!(conn.wants_write(), "新建的连接应当有待发的 ClientHello");
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    assert!(!out.is_empty(), "ClientHello 不能为空");
    out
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

#[tokio::test]
async fn passthrough_forwards_bytes_both_ways() {
    let echo = start_echo().await;

    let mut cfg = ProxyConfig::default();
    cfg.origins.clear();
    cfg.landing.clear();
    cfg.routes.clear();
    cfg.deny_clients.clear();
    cfg.mitm = false; // 关掉 MITM：名单外的域名走纯透传
    cfg.target_port = echo.port();
    let proxy = start_proxy(cfg).await;

    // 透传模式下代理按 SNI 去连 <sni>:<target_port>，所以 SNI 必须是能解析的
    // 名字。这里用 localhost —— 它一定能解析，且 echo 就在本机。
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let hello = client_hello_bytes("localhost");
    s.write_all(&hello).await.unwrap();

    // 代理把 hello 原样转给 echo，echo 原样回显。
    // 握手没完成也无所谓：这里验证的是「字节被完整搬运」。
    let mut got = vec![0u8; hello.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("读回显超时")
        .expect("读回显失败");
    assert_eq!(got, hello, "透传必须逐字节一致");

    // 再验证反方向：发一段新数据也能回来
    s.write_all(b"AFTER-HELLO").await.unwrap();
    let mut back = vec![0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut back))
        .await
        .expect("读回显超时")
        .expect("读回显失败");
    assert_eq!(&back, b"AFTER-HELLO");
}

// --------------------------------------------------------------------------
// DNS
// --------------------------------------------------------------------------

fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|s| !s.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

async fn start_dns() -> SocketAddr {
    // 先拿一个 UDP 空闲端口，再交给 DNS 服务（UDP+TCP 用同一个号）。
    //
    // 这里有个竞态：probe 一 drop，端口就回到系统池里，并行的测试
    // （同一进程里 tokio::test 默认多线程跑）或别的进程可能立刻抢走它。
    // 抢走了 serve() 就 bind 失败，而下面 `let _ = serve(...)` 会把错误
    // 吞掉，测试只会卡在「等 DNS 应答超时」，看不出真正原因。
    //
    // 所以重试几次，直到 TCP 那一侧真的能连上为止。
    for _ in 0..20 {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let cfg = DnsConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: addr.port(),
            target_ip: "192.168.100.17".into(),
            ttl: 300,
            allowed: Vec::new(),
            answer_aaaa: false,
        };
        let port = addr.port();
        tokio::spawn(async move {
            let _ = native_proxy::dns::serve(cfg).await;
        });
        // 等到真的能连上 TCP 那一侧，再返回
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return addr;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    panic!("20 次都没能起 DNS 服务，端口一直被抢");
}

#[tokio::test]
async fn dns_udp_answers_a_record() {
    let addr = start_dns().await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dns_query("example.test", 1);
    sock.send_to(&q, addr).await.unwrap();

    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("DNS 应答超时")
        .unwrap();
    let reply = &buf[..n];

    assert_eq!(&reply[0..2], &[0xab, 0xcd], "ID 要原样回");
    assert_eq!(reply[2] & 0x80, 0x80, "QR 位");
    assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "应有一条答案");
    assert_eq!(&reply[n - 4..], &[192, 168, 100, 17], "A 记录指向目标 IP");
}

#[tokio::test]
async fn dns_tcp_answers_with_length_prefix() {
    let addr = start_dns().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let q = dns_query("tcp.test", 1);
    s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
    s.write_all(&q).await.unwrap();

    let mut len = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut len))
        .await
        .expect("TCP 长度前缀超时")
        .unwrap();
    let n = u16::from_be_bytes(len) as usize;
    let mut body = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut body))
        .await
        .expect("TCP 正文超时")
        .unwrap();
    assert_eq!(&body[0..2], &[0xab, 0xcd]);
    assert_eq!(&body[n - 4..], &[192, 168, 100, 17]);
}

#[tokio::test]
async fn dns_aaaa_gets_empty_answer() {
    let addr = start_dns().await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dns_query("v6.test", 28);
    sock.send_to(&q, addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("DNS 应答超时")
        .unwrap();
    let reply = &buf[..n];
    assert_eq!(
        u16::from_be_bytes([reply[6], reply[7]]),
        0,
        "AAAA 不该有答案"
    );
    assert_eq!(reply[3] & 0x0f, 0, "应为 NOERROR");
}
