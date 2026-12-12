//! 构建脚本：把 `cert/` 下的 CA 编进二进制（仅在启用 `embed-ca` 特性时）。
//!
//! 默认不启用。启用后会把证书和私钥 PEM 原样写成 Rust 常量，
//! 再 include 到 `src/cert.rs` 里，这样运行时不需要任何外部文件。
//!
//! 查找顺序：`$NATIVEPROXY_CA_CERT` / `$NATIVEPROXY_CA_KEY` 环境变量，
//! 其次 crate 根和上一级目录的 `cert/`。

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=NATIVEPROXY_CA_CERT");
    println!("cargo:rerun-if-env-changed=NATIVEPROXY_CA_KEY");

    if std::env::var_os("CARGO_FEATURE_EMBED_CA").is_none() {
        return;
    }

    let cert = find("NATIVEPROXY_CA_CERT", "cert/em-ov-tls-ca-g3c.crt");
    let key = find("NATIVEPROXY_CA_KEY", "cert/EM_OV_TLS_CA_-_G3C.key");

    let (cert_path, key_path) = match (cert, key) {
        (Some(c), Some(k)) => (c, k),
        _ => {
            // 找不到就直接失败：用户明确要求内嵌，静默退回自签会让人以为成功了
            panic!(
                "启用了 embed-ca 但找不到 CA 文件。\
                 请把 cert/ 放到 crate 根或上一级目录，\
                 或用 NATIVEPROXY_CA_CERT / NATIVEPROXY_CA_KEY 指定路径。"
            );
        }
    };

    println!("cargo:rerun-if-changed={}", cert_path.display());
    println!("cargo:rerun-if-changed={}", key_path.display());

    let cert_pem = std::fs::read_to_string(&cert_path)
        .unwrap_or_else(|e| panic!("读不到 {}：{e}", cert_path.display()));
    let key_pem = std::fs::read_to_string(&key_path)
        .unwrap_or_else(|e| panic!("读不到 {}：{e}", key_path.display()));

    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let dest = Path::new(&out).join("embedded_ca.rs");
    let body = format!(
        "const EMBEDDED_CA_CERT: &str = {:?};\n\
         const EMBEDDED_CA_KEY: &str = {:?};\n",
        cert_pem, key_pem
    );
    std::fs::write(&dest, body).unwrap_or_else(|e| panic!("写 {} 失败：{e}", dest.display()));

    println!(
        "cargo:warning=CA 已内嵌进二进制（{} + {}）",
        cert_path.display(),
        key_path.display()
    );
}

fn find(env_var: &str, rel: &str) -> Option<PathBuf> {
    if let Some(v) = std::env::var_os(env_var) {
        let p = PathBuf::from(v);
        if p.exists() {
            return Some(p);
        }
    }
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    // 先找 crate 内的 cert/（nativeProxy\cert），再找上一级（仓库根的 cert/）
    for base in [
        PathBuf::from(&manifest),
        PathBuf::from(&manifest).join(".."),
    ] {
        let candidate = base.join(rel);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}
