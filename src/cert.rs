//! 按 SNI 现签叶子证书。
//!
//! 默认用 `cert/` 下那套**真实 CA**（Sectigo AAA -> EM OV TLS CA - G3C）签叶子，
//! 客户端本来就信任这条链，不需要往设备里装自建根。
//!
//! 两个实现细节值得记着：
//! * 私钥是 SEC1 "EC PRIVATE KEY"（RFC 5915），而 rcgen 的 ring 后端只吃 PKCS#8，
//!   所以要自己包一层；曲线还得从原文里读——这把是 **P-384**，不是 P-256。
//! * 叶子证书必须带上中间证书一起发给客户端，否则链补不到根。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::{log_debug, log_error, log_warn};

/// 叶子证书有效期（天）。CA 快到期时会被压短。
const LEAF_DAYS: i64 = 397;

pub fn default_ca_cert_path() -> String {
    resolve_data_file("cert/em-ov-tls-ca-g3c.crt")
}

pub fn default_ca_key_path() -> String {
    resolve_data_file("cert/EM_OV_TLS_CA_-_G3C.key")
}

/// 找一个随程序分发的数据文件（`cert/` 下的 CA）。
///
/// 优先按**当前工作目录**找，找不到再按可执行文件所在目录找。
/// 为什么不只按 exe 目录：`cargo run` / 直接跑 `target/release/proxy.exe`
/// 时 exe 在 target 下，而 cert/ 在项目根，只按 exe 目录找会扑空。
/// 反过来只按 cwd 找的话，把 exe 拷到别处单独运行又会找不到——
/// 两个都试一遍最省事。
fn resolve_data_file(rel: &str) -> String {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return rel.to_string();
    }
    if rel_path.exists() {
        // 相对路径原样返回：读的时候就是相对 cwd 解析
        return rel.to_string();
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
    {
        let candidate = dir.join(rel);
        if candidate.exists() {
            return candidate.display().to_string();
        }
    }
    // 都不存在也返回相对路径：报错信息里显示的是用户本来期望的位置
    rel.to_string()
}

/// 证书缓存目录：按 host 存一份 PEM，`mkcert --from-cache` 也靠它扫域名。
pub const CERT_DIR: &str = ".certcache";

// --------------------------------------------------------------------------
// PEM / DER 小工具
// --------------------------------------------------------------------------

/// 从 PEM 里取出第一个指定 label 的 DER 块。
pub fn pem_der(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text[start..].find(&end)? + start;
    let body: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64_decode(&body)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut idx = [255u8; 256];
    for (i, c) in T.iter().enumerate() {
        idx[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        if c == b'=' {
            continue;
        }
        let v = idx[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn der_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.push(0x81);
        out.push(n as u8);
    } else {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
}

fn read_tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)?;
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 2 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | *buf.get(pos + 2 + i)? as usize;
        }
        (v, 2 + n)
    };
    Some((tag, pos + hdr, len))
}

/// 从 SEC1 ECPrivateKey 的 [0] 参数里读出曲线 OID（DER 编码）。
fn sec1_curve_oid(sec1: &[u8]) -> Option<Vec<u8>> {
    let (tag, mut pos, len) = read_tlv(sec1, 0)?;
    if tag != 0x30 {
        return None;
    }
    let end = pos + len;
    while pos < end {
        let (t, body, l) = read_tlv(sec1, pos)?;
        if t == 0xA0 {
            let (oid_tag, oid_body, oid_len) = read_tlv(sec1, body)?;
            if oid_tag != 0x06 {
                return None;
            }
            let mut out = Vec::new();
            out.push(0x06);
            der_len(&mut out, oid_len);
            out.extend_from_slice(&sec1[oid_body..oid_body + oid_len]);
            return Some(out);
        }
        pos = body + l;
    }
    None
}

/// 把 SEC1 "EC PRIVATE KEY" 包成 PKCS#8 PrivateKeyInfo。
///
/// rcgen 的 ring 后端只认 PKCS#8，而 cert/ 里那套 CA 私钥是 SEC1。
fn sec1_to_pkcs8(sec1: &[u8]) -> Option<Vec<u8>> {
    const EC_PUBLIC_KEY_OID: [u8; 9] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let curve = sec1_curve_oid(sec1)?;

    let mut alg_body = Vec::new();
    alg_body.extend_from_slice(&EC_PUBLIC_KEY_OID);
    alg_body.extend_from_slice(&curve);
    let mut alg = Vec::new();
    alg.push(0x30);
    der_len(&mut alg, alg_body.len());
    alg.extend_from_slice(&alg_body);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x01, 0x00]); // version 0
    body.extend_from_slice(&alg);
    body.push(0x04); // OCTET STRING
    der_len(&mut body, sec1.len());
    body.extend_from_slice(sec1);

    let mut out = Vec::new();
    out.push(0x30);
    der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    Some(out)
}

/// 按曲线 OID 选签名算法：secp384r1 用 SHA384，其余按 P-256 处理。
fn alg_for_curve(oid: &[u8]) -> &'static rcgen::SignatureAlgorithm {
    // 1.3.132.0.34 = secp384r1
    if oid.ends_with(&[0x2B, 0x81, 0x04, 0x00, 0x22]) {
        &rcgen::PKCS_ECDSA_P384_SHA384
    } else {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// 从 SEC1 ECPrivateKey 里取出私钥标量的有效比特长度。
///
/// SEC1 结构是 `SEQUENCE { version INTEGER, privateKey OCTET STRING, ... }`，
/// 第二个元素就是标量本身。
fn sec1_scalar_bits(sec1: &[u8]) -> Option<usize> {
    let (tag, pos, len) = read_tlv(sec1, 0)?;
    if tag != 0x30 {
        return None;
    }
    let end = pos + len;

    // version INTEGER
    let (vt, vbody, vlen) = read_tlv(sec1, pos)?;
    if vt != 0x02 {
        return None;
    }
    let pos = vbody + vlen;
    if pos >= end {
        return None;
    }

    // privateKey OCTET STRING
    let (t, body, l) = read_tlv(sec1, pos)?;
    if t != 0x04 || l == 0 {
        return None;
    }
    let scalar = &sec1[body..body + l];

    // 去掉前导零后数位数
    for (i, b) in scalar.iter().enumerate() {
        if *b != 0 {
            return Some((scalar.len() - i - 1) * 8 + (8 - b.leading_zeros() as usize));
        }
    }
    Some(0)
}

/// 弱私钥的判定阈值。
///
/// 一条正经的 P-256 密钥约 256 比特、P-384 约 384 比特。低于 200 比特的
/// 椭圆曲线私钥已经可以被直接爆破；极端情况下（比如 `d=4`）甚至能由
/// **公开的证书**反推出来——因为公钥就是标量的倍数。
const WEAK_SCALAR_BITS: usize = 200;

/// 检查一把 SEC1 私钥是不是弱到不能用，弱就大声告警。
///
/// 这不是学术洁癖：仓库 `cert/` 里那把 CA 私钥的标量就是 `4`（3 比特），
/// 任何拿到对应 `.crt` 的人都能算出它，进而给任意域名签证书。
/// 用户需要知道这件事，而不是让它悄悄生效。
fn check_weak_key(sec1: &[u8], source: &str) {
    let Some(bits) = sec1_scalar_bits(sec1) else {
        return;
    };
    if bits >= WEAK_SCALAR_BITS {
        return;
    }
    log_warn!(
        "⚠ 私钥强度严重不足：{source} 的私钥标量只有 {bits} 比特（正常应 ≥ {WEAK_SCALAR_BITS}）"
    );
    log_warn!("⚠ 这样的私钥可被直接算出，等效于公开；用它签出的证书任何人都能伪造。");
    log_warn!("⚠ 只应在自己控制的测试环境里使用，绝不要用它保护真实流量。");
}

/// 读一个私钥文件，返回 rcgen 能用的 KeyPair（SEC1 会先包成 PKCS#8）。
pub fn load_key_pair(path: &Path) -> Result<rcgen::KeyPair, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("读不到私钥 {}：{e}", path.display()))?;
    parse_key_pair(&text, &path.display().to_string())
}

/// 从 PEM 文本解析私钥，`source` 只用于错误信息。
fn parse_key_pair(text: &str, source: &str) -> Result<rcgen::KeyPair, String> {
    if let Some(sec1) = pem_der(text, "EC PRIVATE KEY") {
        check_weak_key(&sec1, source);
        let oid = sec1_curve_oid(&sec1).ok_or("SEC1 私钥里没有曲线参数")?;
        let pkcs8 = sec1_to_pkcs8(&sec1).ok_or("SEC1 转 PKCS#8 失败")?;
        return rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8),
            alg_for_curve(&oid),
        )
        .map_err(|e| format!("私钥不可用（{source}）：{e}"));
    }
    let der =
        pem_der(text, "PRIVATE KEY").ok_or_else(|| format!("{source} 里没有 PRIVATE KEY 块"))?;
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .map_err(|e| format!("私钥不可用（{source}）：{e}"))
}

// --------------------------------------------------------------------------
// CA
// --------------------------------------------------------------------------

/// 一套可签发的 CA：证书 DER + 签发器。
pub struct Ca {
    der: CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    /// 证书到期时间，用来压叶子的有效期
    not_after: Option<time::OffsetDateTime>,
}

/// CA 缓存：(缓存键, 加载结果)。
type CaCache = Mutex<Option<(String, Option<Arc<Ca>>)>>;

fn ca_cache() -> &'static CaCache {
    static CELL: OnceLock<CaCache> = OnceLock::new();
    CELL.get_or_init(|| Mutex::new(None))
}

/// 编译期内嵌的 CA 证书 PEM。
///
/// 用 `--features embed-ca` 构建时，`build.rs` 会把 `cert/` 下的两个文件
/// 读进来、生成 `$OUT_DIR/embedded_ca.rs`，这里再 include 进来。
/// 不开启这个特性时，下面两个函数返回 None，行为完全不变（读外部文件）。
///
/// 为什么做成可选特性而不是默认：内嵌私钥会让整个 exe 变成「自带签发能力
/// 的二进制」，杀软和代码扫描器会把这种特征标出来。需要单文件分发时
/// 显式打开即可。
#[cfg(feature = "embed-ca")]
mod embedded {
    // 生成的片段里是两个 `const`，只能放在模块作用域，不能塞进函数体
    include!(concat!(env!("OUT_DIR"), "/embedded_ca.rs"));

    pub fn ca() -> Option<(&'static str, &'static str)> {
        Some((EMBEDDED_CA_CERT, EMBEDDED_CA_KEY))
    }
}

#[cfg(not(feature = "embed-ca"))]
mod embedded {
    pub fn ca() -> Option<(&'static str, &'static str)> {
        None
    }
}

fn embedded_ca() -> Option<(&'static str, &'static str)> {
    embedded::ca()
}

/// 内嵌 CA 是否可用（用于启动时提示）。
pub fn has_embedded_ca() -> bool {
    embedded_ca().is_some()
}

/// CA 从哪来。三态是为了区分「没指定」和「显式关掉」——
/// 两者都用 `None` 表达的话，默认配置就永远走不到内嵌 CA。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaSource<'a> {
    /// 命令行没提 CA：有内嵌就用内嵌，否则用默认路径
    Auto,
    /// 用户显式给了路径
    Files { cert: &'a str, key: &'a str },
    /// 用户显式关掉（`--ca-cert none`）
    Disabled,
}

impl CaSource<'_> {
    fn cache_key(&self) -> String {
        match self {
            CaSource::Auto => "\u{0}auto".to_string(),
            CaSource::Disabled => "\u{0}disabled".to_string(),
            CaSource::Files { cert, key } => {
                format!("{}\u{0}{}", cert.trim(), key.trim())
            }
        }
    }
}

/// 读 CA。返回 None 表示没有可用 CA，调用方退回自签。
///
/// 结果按来源缓存：代理是长驻进程，同一套 CA 反复加载没意义；
/// 但换了来源必须重新读，不能拿旧结果。
pub fn load_ca(source: CaSource<'_>) -> Option<Arc<Ca>> {
    let key = source.cache_key();
    let mut guard = ca_cache().lock().unwrap();
    if let Some((cached_key, cached)) = guard.as_ref() {
        if cached_key == &key {
            return cached.clone();
        }
    }

    let loaded = match source {
        CaSource::Disabled => None,
        CaSource::Auto => load_ca_auto(),
        CaSource::Files { cert, key } => {
            match load_ca_from_files(Path::new(cert), Path::new(key)) {
                Some(ca) => Some(ca),
                None => {
                    // 用户指了路径但读不到。若编译期内嵌了 CA，就用内嵌的，
                    // 而不是直接退回自签——后者会让用户以为自己的配置生效了。
                    if has_embedded_ca() {
                        log_warn!("指定的 CA 不可用，改用编译期内嵌的 CA");
                        load_ca_embedded()
                    } else {
                        None
                    }
                }
            }
        }
    };
    *guard = Some((key, loaded.clone()));
    loaded
}

/// 没指定 CA 时的默认行为：内嵌优先，其次默认路径。
fn load_ca_auto() -> Option<Arc<Ca>> {
    if let Some(ca) = load_ca_embedded() {
        return Some(ca);
    }
    // 没内嵌（或内嵌构建下内嵌不可用）：退回默认路径
    let cert = default_ca_cert_path();
    let key = default_ca_key_path();
    load_ca_from_files(Path::new(&cert), Path::new(&key))
}

fn load_ca_embedded() -> Option<Arc<Ca>> {
    let (cert_pem, key_pem) = embedded_ca()?;
    load_ca_from_text(cert_pem, key_pem, "<内嵌>")
}

fn load_ca_from_files(cert_path: &Path, key_path: &Path) -> Option<Arc<Ca>> {
    let cert_text = match std::fs::read_to_string(cert_path) {
        Ok(t) => t,
        Err(e) => {
            log_warn!("读不到 CA 证书（{}）：{e}", cert_path.display());
            return None;
        }
    };
    let key_text = match std::fs::read_to_string(key_path) {
        Ok(t) => t,
        Err(e) => {
            log_warn!("读不到 CA 私钥（{}）：{e}", key_path.display());
            return None;
        }
    };
    load_ca_from_text(&cert_text, &key_text, &cert_path.display().to_string())
}

/// 从 PEM 文本装配可签发的 CA。
fn load_ca_from_text(cert_text: &str, key_text: &str, source: &str) -> Option<Arc<Ca>> {
    let key_pair = match parse_key_pair(key_text, source) {
        Ok(k) => k,
        Err(e) => {
            log_warn!("{e}");
            return None;
        }
    };

    let issuer = match rcgen::Issuer::from_ca_cert_pem(cert_text, key_pair) {
        Ok(i) => i,
        Err(e) => {
            log_error!("CA 证书解析失败（{source}）：{e}");
            return None;
        }
    };

    let der = match rustls_pemfile::certs(&mut cert_text.as_bytes()).next() {
        Some(Ok(d)) => d,
        _ => {
            log_error!("CA 证书里没有可用证书（{source}）");
            return None;
        }
    };

    let not_after = x509_not_after(&der);
    log_debug!("已加载 CA：{source}");
    Some(Arc::new(Ca {
        der,
        issuer,
        not_after,
    }))
}

/// 从 DER 里取 notAfter（UTC）。取不到就返回 None，不影响签发。
fn x509_not_after(der: &CertificateDer<'_>) -> Option<time::OffsetDateTime> {
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let ts = cert.validity().not_after.timestamp();
    time::OffsetDateTime::from_unix_timestamp(ts).ok()
}

// --------------------------------------------------------------------------
// 叶子签发
// --------------------------------------------------------------------------

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

fn leaf_params(host: &str, days: i64) -> Result<rcgen::CertificateParams, String> {
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])
        .map_err(|e| format!("SAN 非法（{host}）：{e}"))?;
    if !is_ip(host) {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
    }
    // 缺了 SKI/AKI，部分客户端会报「无法验证链」
    params.use_authority_key_identifier_extension = true;
    params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);

    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(days);
    Ok(params)
}

/// 自签证书（CA 不可用时的兜底）。
pub fn make_self_signed(host: &str) -> Result<(CertificateDer<'static>, Vec<u8>), String> {
    let params = leaf_params(host, 825)?;
    let key = rcgen::KeyPair::generate().map_err(|e| format!("生成密钥失败：{e}"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("自签失败：{e}"))?;
    Ok((cert.der().clone(), key.serialize_der()))
}

/// 用 CA 给 host 现签一张叶子证书。
///
/// 返回 (叶子证书, 中间证书, 叶子私钥 PKCS#8)。中间证书必须一起发给客户端，
/// 否则链补不到根。
pub fn make_ca_signed(
    host: &str,
    ca: &Ca,
) -> Result<(CertificateDer<'static>, CertificateDer<'static>, Vec<u8>), String> {
    // 叶子有效期不能超出 CA 的有效期，否则客户端会判「签发者已过期」
    let mut days = LEAF_DAYS;
    if let Some(until) = ca.not_after {
        let room = (until - time::OffsetDateTime::now_utc()).whole_days();
        if room < days {
            days = (room - 1).max(1);
        }
    }

    let params = leaf_params(host, days)?;
    let key = rcgen::KeyPair::generate().map_err(|e| format!("生成密钥失败：{e}"))?;
    let leaf = params
        .signed_by(&key, &ca.issuer)
        .map_err(|e| format!("用 CA 为 {host} 签发失败：{e}"))?;
    Ok((leaf.der().clone(), ca.der.clone(), key.serialize_der()))
}

// --------------------------------------------------------------------------
// 证书缓存 / rustls 配置
// --------------------------------------------------------------------------

/// 一个 SNI 对应的可服务证书。
#[derive(Clone)]
pub struct ServerCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<dyn rustls::sign::SigningKey>,
}

impl ServerCert {
    pub fn into_certified_key(&self) -> CertifiedKey {
        CertifiedKey::new(self.chain.clone(), self.key.clone())
    }
}

fn key_from_pkcs8(der: Vec<u8>) -> Result<Arc<dyn rustls::sign::SigningKey>, String> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der));
    rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| format!("私钥不可用：{e}"))
}

/// 把 cert+key 落成同一个 PEM 文件，返回路径。
///
/// 不用系统临时目录：受限环境下往那里写会**卡住**（不是报错），
/// 所以写到工作目录下的缓存目录；实在不可写再退回临时文件。
pub fn write_pem(host: &str, cert_chain: &[CertificateDer<'_>], key_der: &[u8]) -> Option<PathBuf> {
    let safe = if host.is_empty() {
        // 没有 SNI 时不该在缓存里留一个像域名的名字，
        // 否则 --from-cache 会把 "default" 当成域名写进 SAN
        "_nosni".to_string()
    } else {
        host.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>()
    };

    let dir = Path::new(CERT_DIR);
    let path = dir.join(format!("{safe}.pem"));

    let mut blob = String::new();
    for c in cert_chain {
        blob.push_str(&pem_encode("CERTIFICATE", c));
    }
    blob.push_str(&pem_encode("PRIVATE KEY", key_der));

    if let Ok(existing) = std::fs::read_to_string(&path) {
        if existing == blob {
            return Some(path);
        }
    }
    if std::fs::create_dir_all(dir).is_err() {
        return None;
    }
    let tmp = dir.join(format!("{safe}.pem.tmp"));
    if std::fs::write(&tmp, blob.as_bytes()).is_err() {
        return None;
    }
    if std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    Some(path)
}

/// 把 DER 编码成 PEM（供测试与诊断工具用）。
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(der.len() * 4 / 3 + 64);
    s.push_str(&format!("-----BEGIN {label}-----\n"));
    let mut line = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let pad = 3 - chunk.len();
        for i in 0..4 - pad {
            line.push(T[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
        for _ in 0..pad {
            line.push('=');
        }
        if line.len() >= 64 {
            s.push_str(&line);
            s.push('\n');
            line.clear();
        }
    }
    if !line.is_empty() {
        s.push_str(&line);
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// 证书缓存：按 SNI 缓存已签好的证书，避免每条连接都重新签。
#[derive(Default)]
pub struct CertStore {
    inner: Mutex<HashMap<String, Arc<ServerCert>>>,
}

impl CertStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<Arc<ServerCert>> {
        self.inner.lock().unwrap().get(key).cloned()
    }

    pub fn put(&self, key: String, cert: Arc<ServerCert>) -> Arc<ServerCert> {
        self.inner.lock().unwrap().insert(key, cert.clone());
        cert
    }

    /// 取（或按需创建）host 这条 TLS 的服务端证书。
    ///
    /// 优先级：固定的 `--redirect-cert` -> 用 CA 按 SNI 现签 -> 自签。
    pub fn cert_for(
        &self,
        host: &str,
        ca: Option<&Arc<Ca>>,
        redirect: Option<&(
            Vec<CertificateDer<'static>>,
            Arc<dyn rustls::sign::SigningKey>,
        )>,
    ) -> Result<Arc<ServerCert>, String> {
        let cache_key = if redirect.is_some() {
            "\u{0}file".to_string()
        } else {
            host.to_ascii_lowercase()
        };
        if let Some(hit) = self.get(&cache_key) {
            return Ok(hit);
        }

        let cert = if let Some((chain, key)) = redirect {
            ServerCert {
                chain: chain.clone(),
                key: key.clone(),
            }
        } else {
            match ca.and_then(|c| make_ca_signed(host, c).ok()) {
                Some((leaf, intermediate, key_der)) => {
                    let chain = vec![leaf, intermediate.clone()];
                    // 顺手落盘，mkcert --from-cache 要用
                    write_pem(host, &chain, &key_der);
                    ServerCert {
                        chain,
                        key: key_from_pkcs8(key_der)?,
                    }
                }
                None => {
                    let (leaf, key_der) = make_self_signed(host)?;
                    write_pem(host, std::slice::from_ref(&leaf), &key_der);
                    ServerCert {
                        chain: vec![leaf],
                        key: key_from_pkcs8(key_der)?,
                    }
                }
            }
        };
        Ok(self.put(cache_key, Arc::new(cert)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_paths() -> Option<(String, String)> {
        // 真实 CA 在仓库根的 cert/ 下，crate 根和上一级都找一遍
        for base in ["", "../"] {
            let c = format!("{base}cert/em-ov-tls-ca-g3c.crt");
            let k = format!("{base}cert/EM_OV_TLS_CA_-_G3C.key");
            if Path::new(&c).exists() && Path::new(&k).exists() {
                return Some((c, k));
            }
        }
        None
    }

    /// 拼一个 SEC1 ECPrivateKey，私钥标量就是给定的字节。
    fn fake_sec1(scalar: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x02, 0x01, 0x01]); // version 1
        body.push(0x04);
        body.push(scalar.len() as u8);
        body.extend_from_slice(scalar);
        // [0] 曲线 OID：secp384r1
        body.extend_from_slice(&[0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]);

        let mut out = Vec::new();
        out.push(0x30);
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            out.push(0x81);
            out.push(body.len() as u8);
        }
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn detects_trivial_scalar() {
        // 仓库里那把 CA 私钥的标量就是 4
        let mut scalar = [0u8; 48];
        scalar[47] = 4;
        let bits = sec1_scalar_bits(&fake_sec1(&scalar)).expect("应能读出比特数");
        assert_eq!(bits, 3, "4 的比特长度是 3");
        assert!(bits < WEAK_SCALAR_BITS, "应当被判为弱密钥");
    }

    #[test]
    fn real_ca_key_is_weak_and_flagged() {
        // 这条测试固定住一个事实：仓库 cert/ 里的 CA 私钥是弱密钥。
        // 如果哪天换成正经密钥，这条会失败，提醒把告警也一起去掉。
        let Some((_, key)) = ca_paths() else {
            return;
        };
        let text = std::fs::read_to_string(&key).unwrap();
        let sec1 = pem_der(&text, "EC PRIVATE KEY").unwrap();
        let bits = sec1_scalar_bits(&sec1).unwrap();
        assert!(
            bits < WEAK_SCALAR_BITS,
            "cert/ 里的 CA 私钥应被判为弱密钥（实际 {bits} 比特）"
        );
    }

    #[test]
    fn normal_key_is_not_flagged() {
        // 一个正常的 P-384 标量：高位非零
        let mut scalar = [0u8; 48];
        scalar[0] = 0x9A;
        for (i, b) in scalar.iter_mut().enumerate().skip(1) {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let bits = sec1_scalar_bits(&fake_sec1(&scalar)).unwrap();
        assert!(bits > 380, "应识别出接近 384 比特，实际 {bits}");
        assert!(bits >= WEAK_SCALAR_BITS);
    }

    #[test]
    fn all_zero_scalar_is_weak() {
        let bits = sec1_scalar_bits(&fake_sec1(&[0u8; 48])).unwrap();
        assert_eq!(bits, 0);
        assert!(bits < WEAK_SCALAR_BITS);
    }

    #[test]
    fn embedded_ca_flag_matches_feature() {
        assert_eq!(has_embedded_ca(), cfg!(feature = "embed-ca"));
    }

    #[test]
    fn load_ca_returns_none_when_disabled() {
        // 显式传空串表示不要用 CA，连内嵌的也不用
        let ca = load_ca(CaSource::Disabled);
        assert!(ca.is_none(), "禁用时不该加载任何 CA");
    }

    #[test]
    fn sec1_key_loads_and_reports_curve() {
        let Some((_, key)) = ca_paths() else {
            return;
        };
        let text = std::fs::read_to_string(&key).unwrap();
        let sec1 = pem_der(&text, "EC PRIVATE KEY").expect("应能取出 SEC1");
        let oid = sec1_curve_oid(&sec1).expect("应能取出曲线 OID");
        // 这把是 P-384
        assert!(
            oid.ends_with(&[0x2B, 0x81, 0x04, 0x00, 0x22]),
            "oid={oid:02x?}"
        );
        let kp = load_key_pair(Path::new(&key)).expect("应能加载私钥");
        assert!(matches!(
            kp.algorithm(),
            a if std::ptr::eq(a, &rcgen::PKCS_ECDSA_P384_SHA384)
        ));
    }

    #[test]
    fn ca_signs_leaf_for_domain_and_ip() {
        let Some((cert, key)) = ca_paths() else {
            return;
        };
        let ca = load_ca(CaSource::Files {
            cert: &cert,
            key: &key,
        })
        .expect("应能加载 CA");
        for host in ["example.test", "192.168.1.10"] {
            let (leaf, intermediate, key_der) =
                make_ca_signed(host, &ca).unwrap_or_else(|e| panic!("{host}: {e}"));
            assert!(!leaf.is_empty());
            assert!(!intermediate.is_empty());
            assert!(!key_der.is_empty());
            // 链必须能被 rustls 接受：真的搭一个带这张证书的 ServerConfig。
            // 不能用 ResolvesServerCertUsingSni：它只收合法 DNS 名，IP 会被拒。
            let chain = vec![leaf, intermediate];
            let key = key_from_pkcs8(key_der).unwrap();
            let certified = Arc::new(CertifiedKey::new(chain, key));
            let resolver = FixedCert(certified);
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        }
    }

    /// 只回一张证书的 resolver（测试用）。
    #[derive(Debug)]
    struct FixedCert(Arc<CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedCert {
        fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn self_signed_works_without_ca() {
        let (leaf, key) = make_self_signed("self.test").unwrap();
        assert!(!leaf.is_empty());
        assert!(key_from_pkcs8(key).is_ok());
    }

    #[test]
    fn pem_roundtrip() {
        let der = b"\x30\x03\x02\x01\x01";
        let pem = pem_encode("CERTIFICATE", der);
        assert_eq!(pem_der(&pem, "CERTIFICATE").unwrap(), der);
    }

    #[test]
    fn cert_store_caches_by_host() {
        let store = CertStore::new();
        let a = store.cert_for("cache.test", None, None).unwrap();
        let b = store.cert_for("cache.test", None, None).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let c = store.cert_for("other.test", None, None).unwrap();
        assert!(!Arc::ptr_eq(&a, &c));
    }

    #[test]
    fn write_pem_is_stable() {
        let (leaf, key) = make_self_signed("stable.test").unwrap();
        let p1 = write_pem("stable.test", std::slice::from_ref(&leaf), &key);
        let p2 = write_pem("stable.test", std::slice::from_ref(&leaf), &key);
        assert_eq!(p1, p2);
        let path = p1.unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("BEGIN"));
        let _ = std::fs::remove_file(path);
    }
}
