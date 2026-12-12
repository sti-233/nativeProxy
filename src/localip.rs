//! 本机内网地址探测。
//!
//! 背景：默认的源站地址、DNS 的 `--listen` / `--target` 原先都写死成
//! `192.168.100.17`，换个网络（家里 / 公司 / 手机热点）就得手工改，
//! 忘了就出现跳板页跳到旧地址、DNS 劫持到不存在的机器。
//!
//! 探测思路来自 `LocalServerKt` 的 `LocalIp.kt`：枚举所有网卡的 IPv4，
//! 按「像不像局域网地址」打分取最高分。单靠「是不是虚拟网卡」不够——
//! Windows 上 Hyper-V 网卡和代理软件的 TUN 网卡（Mihomo / Clash）
//! 都不报自己是虚拟的，所以**网卡名与网段要一起判**。

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 覆盖手段：环境变量 `PROXY_IP`。自动探测不准时用。
const OVERRIDE_ENV: &str = "PROXY_IP";

/// 网卡名里出现这些词就当虚拟网卡重罚。
///
/// Windows 下判断「是不是虚拟网卡」的 API 靠不住：Hyper-V 报 false，
/// Mihomo / Clash 的 TUN 也报 false。名字是最可靠的信号。
const VIRTUAL_HINTS: &[&str] = &[
    "hyper-v",
    "vethernet",
    "wsl",
    "virtual",
    "vmware",
    "virtualbox",
    "docker",
    "tailscale",
    "zerotier",
    "tunnel",
    "mihomo",
    "clash",
    "wintun",
    "tap-",
    "tun",
];

/// 缓存 30 秒：DHCP 换了地址能自己跟上，又不必每次都用一次网卡扫描。
const CACHE_TTL: Duration = Duration::from_secs(30);

/// 候选地址：地址本身 + 所属网卡名（名字参与打分）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub ip: String,
    pub interface_name: String,
}

fn cache() -> &'static Mutex<Option<(String, Instant)>> {
    static CELL: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    &CELL
}

/// 当前对外宣告的内网地址：先看覆盖配置，再取缓存，最后重新探测。
pub fn current() -> String {
    if let Ok(v) = std::env::var(OVERRIDE_ENV) {
        let v = v.trim();
        if !v.is_empty() {
            return v.to_string();
        }
    }

    let mut guard = cache().lock().unwrap();
    if let Some((ip, at)) = guard.as_ref() {
        if at.elapsed() < CACHE_TTL {
            return ip.clone();
        }
    }
    let ip = detect();
    *guard = Some((ip.clone(), Instant::now()));
    ip
}

/// 立即探测一次（不读缓存、不写缓存）。
pub fn detect() -> String {
    pick(&scan())
}

/// 枚举本机所有可用的 IPv4 候选地址。
pub fn scan() -> Vec<Candidate> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in interfaces {
        if iface.is_loopback() {
            continue;
        }
        let IpAddr::V4(v4) = iface.ip() else {
            continue;
        };
        // 链路本地（169.254/16）是没拿到 DHCP 时的兜底地址，不可路由
        if v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() {
            continue;
        }
        out.push(Candidate {
            ip: v4.to_string(),
            interface_name: iface.name.clone(),
        });
    }
    out
}

/// 打分取最高的一个；一个都没有时退回回环地址。
pub fn pick(candidates: &[Candidate]) -> String {
    candidates
        .iter()
        .max_by_key(|c| score(c))
        .map(|c| c.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// 给一个候选地址打分。越高越像「适合当局域网访问地址」。
pub fn score(c: &Candidate) -> i32 {
    let ip = c.ip.as_str();
    let mut s = 0;

    // 内网地址优先；公网地址多半是代理 / VPN 出口，不适合当局域网访问地址
    s += if is_private(ip) { 100 } else { -60 };

    // 家用 / 小办公最常见的是 192.168.x
    s += if ip.starts_with("192.168.") {
        30
    } else if ip.starts_with("10.") {
        15
    } else if ip.starts_with("172.") {
        // 172.16/12 常被 WSL、Docker 占用
        -20
    } else {
        0
    };

    // RFC2544 基准测试段：代理软件（Mihomo / Clash）的 TUN 网卡爱用，
    // 绝不能当服务器地址
    if ip.starts_with("198.18.") || ip.starts_with("198.19.") {
        s -= 200;
    }

    let name = c.interface_name.to_ascii_lowercase();
    if VIRTUAL_HINTS.iter().any(|h| name.contains(h)) {
        s -= 200;
    }
    s
}

/// 是否 RFC1918 私有地址（按字符串判，便于单独测试）。
pub fn is_private(ip: &str) -> bool {
    if ip.starts_with("10.") || ip.starts_with("192.168.") {
        return true;
    }
    if !ip.starts_with("172.") {
        return false;
    }
    match ip.split('.').nth(1).and_then(|s| s.parse::<u32>().ok()) {
        Some(second) => (16..=31).contains(&second),
        None => false,
    }
}

/// 把地址里的主机部分换成当前探测到的 IP。
///
/// 用于默认源站 / 跳板页：`http://192.168.100.17/avatar` 这种写死了 IP 的
/// URL，换网络后主机部分要跟着变。端口和路径保留原样。
pub fn rebase_host(url: &str, ip: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // 保留端口（如果有）
    let port = authority.rsplit_once(':').map(|(_, p)| p).filter(|p| {
        // 排除 IPv6 的冒号形式；纯数字才算端口
        !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
    });
    match port {
        Some(p) => format!("{scheme}://{ip}:{p}{tail}"),
        None => format!("{scheme}://{ip}{tail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(ip: &str, name: &str) -> Candidate {
        Candidate {
            ip: ip.into(),
            interface_name: name.into(),
        }
    }

    #[test]
    fn private_ranges() {
        assert!(is_private("192.168.1.1"));
        assert!(is_private("10.0.0.1"));
        assert!(is_private("172.16.0.1"));
        assert!(is_private("172.31.255.254"));
        assert!(!is_private("172.32.0.1"));
        assert!(!is_private("172.15.0.1"));
        assert!(!is_private("8.8.8.8"));
        assert!(!is_private("198.18.0.1"));
    }

    #[test]
    fn prefers_lan_over_tun() {
        // 这台机器真实的样子：WLAN 192.168.x + Mihomo TUN 198.18.x
        let cands = [
            c("198.18.0.1", "Mihomo"),
            c("192.168.100.17", "WLAN"),
            c("172.29.112.1", "vEthernet (WSL (Hyper-V firewall))"),
        ];
        assert_eq!(pick(&cands), "192.168.100.17");
    }

    #[test]
    fn rejects_rfc2544_even_with_innocent_name() {
        // 网卡名没命中关键词，但网段是 RFC2544，仍然要排除
        let cands = [c("198.18.0.1", "Ethernet 2"), c("10.1.2.3", "Ethernet")];
        assert_eq!(pick(&cands), "10.1.2.3");
    }

    #[test]
    fn virtual_name_loses_to_real_lan() {
        let cands = [
            c("10.0.0.5", "vEthernet (Default Switch)"),
            c("192.168.3.34", "Wi-Fi"),
        ];
        assert_eq!(pick(&cands), "192.168.3.34");
    }

    #[test]
    fn public_ip_loses_to_private() {
        let cands = [c("203.0.113.9", "Ethernet"), c("192.168.1.5", "Wi-Fi")];
        assert_eq!(pick(&cands), "192.168.1.5");
    }

    #[test]
    fn empty_falls_back_to_loopback() {
        assert_eq!(pick(&[]), "127.0.0.1");
    }

    #[test]
    fn rebase_keeps_scheme_port_and_path() {
        assert_eq!(
            rebase_host("http://192.168.100.17/avatar", "10.0.0.2"),
            "http://10.0.0.2/avatar"
        );
        assert_eq!(
            rebase_host(
                "https://192.168.100.17:1145/resources/browser.html",
                "10.0.0.2"
            ),
            "https://10.0.0.2:1145/resources/browser.html"
        );
        assert_eq!(
            rebase_host("http://192.168.100.17", "10.0.0.2"),
            "http://10.0.0.2"
        );
    }

    #[test]
    fn rebase_leaves_junk_alone() {
        assert_eq!(rebase_host("not a url", "10.0.0.2"), "not a url");
    }
}
