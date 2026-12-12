//! IP / CIDR 处理：客户端访问控制与 DNS 来源 ACL 都用它。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::TcpStream;

/// 一个网段。IPv4-mapped IPv6 会先还原成 IPv4 再比。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    /// 解析 `1.2.3.0/24`、`1.2.3.4`、`::1/128` 这类写法（等价 ipaddress strict=False）。
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("空网段".into());
        }
        let (host, prefix) = match text.rsplit_once('/') {
            Some((h, p)) => {
                let prefix: u8 = p.parse().map_err(|_| format!("网段前缀非法: {text:?}"))?;
                (h, Some(prefix))
            }
            None => (text, None),
        };
        let addr: IpAddr = host.parse().map_err(|_| format!("不是合法 IP: {text:?}"))?;
        let addr = normalize(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("网段前缀越界: {text:?}"));
        }
        Ok(Self {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize(ip);
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        mask(ip, self.prefix) == self.addr
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// 把 IPv4-mapped IPv6（::ffff:1.2.3.4）还原成 IPv4。
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(bits & m))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & m))
        }
    }
}

/// 解析一组网段；写错直接报错而不是静默忽略。
pub fn parse_networks(values: &[String], label: &str) -> Result<Vec<Network>, String> {
    let mut out = Vec::new();
    for item in values {
        let text = item.trim();
        if text.is_empty() {
            continue;
        }
        out.push(
            Network::parse(text).map_err(|e| format!("{label} 里的网段非法：{text:?}（{e}）"))?,
        );
    }
    Ok(out)
}

/// 判断这个客户端 IP 是否允许使用代理。
///
/// allow 非空时先白名单过滤，再套 deny；任何解析失败都按「拒绝」处理
/// （宁可挡掉一个正常客户端，也不要放过一个构造出来的怪地址）。
pub fn client_allowed(ip_text: &str, allow: &[Network], deny: &[Network]) -> bool {
    if allow.is_empty() && deny.is_empty() {
        return true;
    }
    let host = ip_text.split('%').next().unwrap_or(ip_text);
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    let ip = normalize(ip);
    if !allow.is_empty() && !allow.iter().any(|n| n.contains(ip)) {
        return false;
    }
    !deny.iter().any(|n| n.contains(ip))
}

/// 关掉 Nagle 算法。
///
/// 不设这个，每个小包都可能被内核攒着等 ACK：Nagle + 延迟 ACK 凑在一起
/// 能凭空加出 40 ms。代理这种「一问一答 + 大量小记录」的流量最吃亏——
/// TLS 握手本身就是七八个来回，每个来回都踩一次就上百毫秒了。
///
/// 代理转发的是别人已经切好的数据，没有「小包合并成大包」的收益可图，
/// 所以这里一律关掉。
pub fn tune_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matches() {
        let n = Network::parse("192.168.125.0/24").unwrap();
        assert!(n.contains("192.168.125.9".parse().unwrap()));
        assert!(!n.contains("192.168.126.9".parse().unwrap()));
    }

    #[test]
    fn bare_ip_becomes_host_route() {
        let n = Network::parse("10.1.2.3").unwrap();
        assert_eq!(n.prefix, 32);
        assert!(n.contains("10.1.2.3".parse().unwrap()));
        assert!(!n.contains("10.1.2.4".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_is_restored() {
        let n = Network::parse("192.168.0.0/16").unwrap();
        assert!(n.contains("::ffff:192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn v6_prefix() {
        let n = Network::parse("::1/128").unwrap();
        assert!(n.contains("::1".parse().unwrap()));
        assert!(!n.contains("::2".parse().unwrap()));
    }

    #[test]
    fn bad_input_errors() {
        assert!(Network::parse("300.1.1.1").is_err());
        assert!(Network::parse("10.0.0.0/33").is_err());
        assert!(Network::parse("").is_err());
    }

    #[test]
    fn deny_wins_over_empty_allow() {
        let deny = vec![Network::parse("192.168.125.0/24").unwrap()];
        assert!(!client_allowed("192.168.125.3", &[], &deny));
        assert!(client_allowed("192.168.1.3", &[], &deny));
    }

    #[test]
    fn allow_filters_first() {
        let allow = vec![Network::parse("192.168.1.0/24").unwrap()];
        let deny = vec![Network::parse("192.168.1.9/32").unwrap()];
        assert!(client_allowed("192.168.1.8", &allow, &deny));
        assert!(!client_allowed("192.168.1.9", &allow, &deny));
        assert!(!client_allowed("10.0.0.1", &allow, &deny));
    }

    #[test]
    fn garbage_ip_is_denied() {
        let deny = vec![Network::parse("10.0.0.0/8").unwrap()];
        assert!(!client_allowed("not-an-ip", &[], &deny));
    }
}
