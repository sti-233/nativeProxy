//! 用真实 CA 签出的证书做密码学验证：叶子的签名能不能用 CA 公钥验过。
//!
//! 为什么不用 rustls/webpki 做这个判断：`cert/em-ov-tls-ca-g3c.crt` 是一张
//! **中间** CA 证书（issuer 是 AAA Certificate Services），而 webpki 只把
//! 信任锚当成链的终点去匹配 issuer，把中间证书直接当锚喂进去会得到
//! `CertDistrusted`。那是信任锚模型的限制，跟「这张叶子是不是这个 CA 签的」
//! 是两件事——后者才是这里要证的东西，所以直接做签名验证。
//!
//! 这个测试依赖仓库根目录的 `cert/`（真实 CA），没有就跳过。

use std::fs;

use native_proxy::cert::{load_ca, make_ca_signed};

/// 找出 cert/ 目录：先看 crate 根，再看上一级（真实 CA 在仓库根 D:\Desktop\proxy\cert）。
fn ca_paths() -> Option<(String, String)> {
    for base in ["", "../"] {
        let cert = format!("{base}cert/em-ov-tls-ca-g3c.crt");
        let key = format!("{base}cert/EM_OV_TLS_CA_-_G3C.key");
        if std::path::Path::new(&cert).exists() && std::path::Path::new(&key).exists() {
            return Some((cert, key));
        }
    }
    None
}

/// 用签发者的公钥验证被签证书的签名。
fn signed_by(child_der: &[u8], issuer_der: &[u8]) -> Result<(), String> {
    let (_, child) =
        x509_parser::parse_x509_certificate(child_der).map_err(|e| format!("解析叶子失败：{e}"))?;
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der)
        .map_err(|e| format!("解析 CA 失败：{e}"))?;
    child
        .verify_signature(Some(issuer.public_key()))
        .map_err(|e| format!("签名验证失败：{e}"))
}

#[test]
fn real_ca_signs_valid_leaf_for_domain() {
    let Some((cert_path, key_path)) = ca_paths() else {
        eprintln!("跳过：没有 cert/ 目录");
        return;
    };
    let ca = load_ca(native_proxy::cert::CaSource::Files {
        cert: &cert_path,
        key: &key_path,
    })
    .expect("应能加载真实 CA");
    let ca_der = fs::read(&cert_path).unwrap();
    let ca_der = native_proxy::cert::pem_der(&String::from_utf8_lossy(&ca_der), "CERTIFICATE")
        .expect("CA 证书应能解出 DER");

    let (leaf, intermediate, key_der) = make_ca_signed("chain.test", &ca).expect("应能签发");

    assert_eq!(
        intermediate.as_ref(),
        ca_der.as_slice(),
        "中间证书必须原样附在链上"
    );
    signed_by(leaf.as_ref(), &ca_der).expect("叶子签名必须能用 CA 公钥验过");
    assert!(!key_der.is_empty(), "私钥不能为空");
}

#[test]
fn real_ca_signs_valid_leaf_for_ip() {
    let Some((cert_path, key_path)) = ca_paths() else {
        eprintln!("跳过：没有 cert/ 目录");
        return;
    };
    let ca = load_ca(native_proxy::cert::CaSource::Files {
        cert: &cert_path,
        key: &key_path,
    })
    .expect("应能加载真实 CA");
    let ca_der = native_proxy::cert::pem_der(
        &String::from_utf8_lossy(&fs::read(&cert_path).unwrap()),
        "CERTIFICATE",
    )
    .unwrap();

    let (leaf, _, _) = make_ca_signed("192.168.3.34", &ca).expect("IP 也应能签发");
    signed_by(leaf.as_ref(), &ca_der).expect("IP 叶子的签名必须能验过");
}

#[test]
fn leaf_has_expected_extensions() {
    let Some((cert_path, key_path)) = ca_paths() else {
        eprintln!("跳过：没有 cert/ 目录");
        return;
    };
    let ca = load_ca(native_proxy::cert::CaSource::Files {
        cert: &cert_path,
        key: &key_path,
    })
    .expect("应能加载真实 CA");
    let (leaf, _, _) = make_ca_signed("ext.test", &ca).expect("应能签发");

    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();

    // SAN 必须有，而且要对得上
    let san = cert
        .extensions()
        .iter()
        .find(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
        .expect("叶子必须有 SAN");
    let parsed = san.parsed_extension();
    assert!(
        format!("{parsed:?}").contains("ext.test"),
        "SAN 里应有 ext.test：{parsed:?}"
    );

    // 必须有 AKI，否则部分客户端会报「无法验证链」
    assert!(
        cert.extensions()
            .iter()
            .any(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER),
        "叶子必须有 authorityKeyIdentifier"
    );

    // 必须是服务器证书
    assert!(
        cert.extensions()
            .iter()
            .any(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE),
        "叶子必须有 extendedKeyUsage"
    );

    // 叶子不该是 CA
    let basic = cert
        .extensions()
        .iter()
        .find(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS);
    if let Some(bc) = basic {
        assert!(
            !format!("{:?}", bc.parsed_extension()).contains("ca: true"),
            "叶子不该标成 CA"
        );
    }
}

#[test]
fn leaf_validity_fits_within_ca() {
    let Some((cert_path, key_path)) = ca_paths() else {
        eprintln!("跳过：没有 cert/ 目录");
        return;
    };
    let ca = load_ca(native_proxy::cert::CaSource::Files {
        cert: &cert_path,
        key: &key_path,
    })
    .expect("应能加载真实 CA");
    let (leaf, _, _) = make_ca_signed("time.test", &ca).expect("应能签发");

    let (_, leaf) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
    let ca_der = fs::read(&cert_path).unwrap();
    let ca_text = String::from_utf8_lossy(&ca_der).to_string();
    let ca_der_bytes = native_proxy::cert::pem_der(&ca_text, "CERTIFICATE").unwrap();
    let (_, ca_cert) = x509_parser::parse_x509_certificate(&ca_der_bytes).unwrap();

    assert!(
        leaf.validity().not_after <= ca_cert.validity().not_after,
        "叶子不能比 CA 活得久：leaf {:?} vs ca {:?}",
        leaf.validity().not_after,
        ca_cert.validity().not_after
    );
    assert!(
        leaf.validity().not_before >= ca_cert.validity().not_before,
        "叶子不能在 CA 生效前就生效"
    );
}
