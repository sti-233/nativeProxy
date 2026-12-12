//! 配置与命令行参数。
//!
//! 参数名、默认值、帮助文本都对齐原来的 `proxy.py` / `dns.py`，
//! 方便和 Python 版并存对照。参数解析是手写的：需要精确复刻 argparse
//! 的 `--x=v` / `--x v` / 可重复选项语义，为一个二进制拉 clap 不划算。

use std::collections::HashMap;

use crate::net::Network;
use crate::origin::Origin;

/// CA 来源。命令行只有三种状态，必须分开表达：
/// * 没提 → `Auto`（有内嵌用内嵌，否则读默认路径）
/// * 给了路径 → `Files`
/// * 给了 `none` → `Disabled`（连内嵌的也不用）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaChoice {
    Auto,
    Files { cert: String, key: String },
    Disabled,
}

impl CaChoice {
    pub fn as_source(&self) -> crate::cert::CaSource<'_> {
        match self {
            CaChoice::Auto => crate::cert::CaSource::Auto,
            CaChoice::Disabled => crate::cert::CaSource::Disabled,
            CaChoice::Files { cert, key } => crate::cert::CaSource::Files { cert, key },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub target_port: u16,
    pub upstream: Option<(String, u16)>,
    pub hello_timeout: f64,
    pub connect_timeout: f64,
    /// 隧道单向静默多少秒后断开；0 表示不限。
    pub idle_timeout: f64,
    pub max_connections: usize,
    /// SNI -> 本地代答的源站 URL（命中则本地终止 TLS、反向代理取内容）
    pub origins: HashMap<String, String>,
    /// 更细的规则：按「SNI + 请求路径」匹配，命中就改去别的源站。
    /// 每项是 (host, path_matcher, target_url)。
    pub routes: Vec<(String, String, String)>,
    /// 跳板页：这些域名的所有路径都由代理回一页 HTML。
    pub landing: HashMap<String, String>,
    /// CA 从哪来。默认 `Auto`：有内嵌用内嵌，否则读默认路径。
    pub ca_source: CaChoice,
    pub redirect_cert: Option<String>,
    pub redirect_key: Option<String>,
    /// 建连 / TLS / 首包（响应头 + 第一个正文字节）
    pub origin_timeout: f64,
    /// 首包之后，两次数据之间的最长间隔（0=不限）
    pub sse_idle_timeout: f64,
    pub record_dir: Option<String>,
    pub record_hosts: Vec<String>,
    pub record_max_bytes: usize,
    /// 客户端没发 SNI 时的兜底源站：auto / 具体地址 / off
    pub fallback_origin: String,
    pub forward_client_ip: bool,
    pub deny_clients: Vec<String>,
    pub allow_clients: Vec<String>,
    /// 对所有域名都用本地证书终止 TLS，再以 HTTPS 去连真实目标。
    pub mitm: bool,
    pub cors: bool,
    pub cors_origin: Option<String>,
    pub verify_upstream: bool,
    /// 本地伪造端点（对齐 tekit mock.md 规范）。
    /// 只匹配 changyan.com 三个域名，对其它流量无影响。
    pub mock: crate::mock::MockConfig,
    /// 本机管理模式控制端口。None=不启用（默认）。
    /// 启用后在回环地址上监听，POST /activate 开窗、GET /status 查询。
    pub admin_port: Option<u16>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_host: "0.0.0.0".into(),
            listen_port: 443,
            target_port: 443,
            upstream: Some(("127.0.0.1".into(), 7897)),
            hello_timeout: 10.0,
            connect_timeout: 15.0,
            idle_timeout: 0.0,
            max_connections: 1024,
            origins: HashMap::new(),
            routes: default_routes(),
            landing: default_landing(),
            ca_source: CaChoice::Auto,
            redirect_cert: None,
            redirect_key: None,
            origin_timeout: 10.0,
            sse_idle_timeout: 120.0,
            record_dir: None,
            record_hosts: Vec::new(),
            record_max_bytes: 1024 * 1024,
            fallback_origin: "auto".into(),
            forward_client_ip: true,
            deny_clients: vec!["192.168.125.0/24".into()],
            allow_clients: Vec::new(),
            mitm: true,
            cors: true,
            cors_origin: None,
            verify_upstream: false,
            mock: crate::mock::MockConfig::default(),
            admin_port: None,
        }
    }
}

impl ProxyConfig {
    pub fn allow_networks(&self) -> Result<Vec<Network>, String> {
        crate::net::parse_networks(&self.allow_clients, "--allow-client")
    }

    pub fn deny_networks(&self) -> Result<Vec<Network>, String> {
        crate::net::parse_networks(&self.deny_clients, "--deny-client")
    }
}

/// 学习平台的头像：cycore 对象存储上那张 webp -> 本地 /avatar
///
/// 源站地址里的 IP 用本机探测到的内网地址，换网络后不用手工改。
fn default_routes() -> Vec<(String, String, String)> {
    let ip = crate::localip::current();
    let avatar = format!("http://{ip}/avatar");
    vec![
        (
            "bj.download.cycore.cn".into(),
            "=/zhkt-student-cystore-https/2026/7/25/11/26/\
             64d96a60-0eac-47cd-9891-9dca8657db7d.webp"
                .into(),
            avatar.clone(),
        ),
        (
            "download.cycore.cn".into(),
            "/edc/openapi/avatar_default_student_".into(),
            avatar,
        ),
    ]
}

fn default_landing() -> HashMap<String, String> {
    let mut m = HashMap::new();
    let ip = crate::localip::current();
    m.insert(
        "spark.changyan.com".to_string(),
        format!("https://{ip}:1145/resources/browser.html"),
    );
    m
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub target_ip: String,
    pub ttl: u32,
    pub allowed: Vec<Network>,
    pub answer_aaaa: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        // 绑定和劫持目标都用本机探测到的内网地址。
        //
        // 为什么绑具体地址而不是 0.0.0.0：Windows 上 0.0.0.0:53 经常被
        // Internet 连接共享（ICS，服务名 SharedAccess）占着，绑通配地址
        // 会直接失败；绑具体网卡地址则能和它共存（内核允许一个通配绑定
        // 和一个具体绑定同时存在）。
        let ip = crate::localip::current();
        Self {
            listen_host: ip.clone(),
            listen_port: 53,
            target_ip: ip,
            ttl: 300,
            allowed: Vec::new(),
            answer_aaaa: false,
        }
    }
}

// --------------------------------------------------------------------------
// 参数解析
// --------------------------------------------------------------------------

/// 极简参数表：只支持这个程序用到的三种形态
/// `--flag`、`--key value`、`--key=value`，以及可重复选项。
pub struct Args {
    values: HashMap<String, Vec<String>>,
    flags: HashMap<String, bool>,
    positional: Vec<String>,
}

impl Args {
    pub fn parse(argv: &[String], spec: &[(&str, bool)]) -> Result<Self, String> {
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        let mut flags: HashMap<String, bool> = HashMap::new();
        let mut positional = Vec::new();

        let lookup = |name: &str| spec.iter().find(|(n, _)| *n == name).map(|(_, f)| *f);

        let mut i = 0;
        while i < argv.len() {
            let arg = &argv[i];
            if !arg.starts_with('-') {
                positional.push(arg.clone());
                i += 1;
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (arg.clone(), None),
            };
            let Some(is_flag) = lookup(&name) else {
                return Err(format!("未知参数: {name}"));
            };
            if is_flag {
                flags.insert(name, true);
                i += 1;
                continue;
            }
            let value = match inline {
                Some(v) => {
                    i += 1;
                    v
                }
                None => {
                    let Some(v) = argv.get(i + 1) else {
                        return Err(format!("{name} 缺少值"));
                    };
                    i += 2;
                    v.clone()
                }
            };
            values.entry(name).or_default().push(value);
        }
        Ok(Self {
            values,
            flags,
            positional,
        })
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    pub fn one(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|v| v.last())
            .map(|s| s.as_str())
    }

    pub fn all(&self, name: &str) -> Option<&Vec<String>> {
        self.values.get(name)
    }

    pub fn positional(&self) -> &[String] {
        &self.positional
    }
}

fn parse_endpoint(text: &str) -> Result<(String, u16), String> {
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("应形如 host:port，收到 {text:?}"))?;
    if host.is_empty() {
        return Err(format!("应形如 host:port，收到 {text:?}"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("应形如 host:port，收到 {text:?}"))?;
    Ok((host.to_string(), port))
}

fn optional_path(value: Option<&str>) -> Option<String> {
    let text = value?.trim();
    if text.is_empty() || matches!(text.to_ascii_lowercase().as_str(), "none" | "off") {
        None
    } else {
        Some(text.to_string())
    }
}

const PROXY_SPEC: &[(&str, bool)] = &[
    ("--listen", false),
    ("--port", false),
    ("--target-port", false),
    ("--upstream", false),
    ("--hello-timeout", false),
    ("--connect-timeout", false),
    ("--idle-timeout", false),
    ("--max-conns", false),
    ("--origin", false),
    ("--no-origin", true),
    ("--route", false),
    ("--no-route", true),
    ("--landing", false),
    ("--no-landing", true),
    ("--fallback-origin", false),
    ("--origin-timeout", false),
    ("--sse-idle-timeout", false),
    ("--record-dir", false),
    ("--record-host", false),
    ("--record-max-bytes", false),
    ("--no-forward-client-ip", true),
    ("--deny-client", false),
    ("--allow-client", false),
    ("--ca-cert", false),
    ("--ca-key", false),
    ("--redirect-cert", false),
    ("--redirect-key", false),
    ("--no-mitm", true),
    ("--no-cors", true),
    ("--cors-origin", false),
    ("--verify-upstream", true),
    // mock 端点开关（默认全开，这里都是否定式）
    ("--no-mock", true),
    ("--no-block-telemetry", true),
    ("--no-use-local-policy", true),
    ("--no-tea-manage", true),
    ("--no-user-strategy", true),
    ("--no-dev-strategy", true),
    ("--no-wob-site", true),
    ("--no-app-site", true),
    ("--admin-port", false),
    ("-v", true),
    ("--verbose", true),
    ("-h", true),
    ("--help", true),
];

pub const PROXY_HELP: &str = "\
SNI 透传代理：按 ClientHello 里的 SNI 转发 TLS 流量

用法: proxy [选项]

  --listen ADDR           监听地址，默认 0.0.0.0
  --port PORT             监听端口，默认 443
  --target-port PORT      目标端口，默认 443
  --upstream HOST:PORT    上游 HTTP 代理（CONNECT 隧道），默认 127.0.0.1:7897；none 表示直连
  --hello-timeout SEC     等待 ClientHello 的秒数，默认 10
  --connect-timeout SEC   建隧道超时秒数，默认 15
  --idle-timeout SEC      隧道单向静默多少秒后断开，默认 0（不限）
  --max-conns N           并发连接上限，默认 1024
  --origin SNI=URL        命中该 SNI 时本地终止 TLS 并反代到该源站；可重复
  --no-origin             禁用全部源站规则
  --route SNI|PATH|URL    按「域名 + 请求路径」回 302；PATH 以 = 开头精确匹配，含 * 走 glob，其余前缀；可重复
  --no-route              禁用全部路径路由规则
  --landing SNI=URL       该域名所有路径都回跳板页并注册 Service Worker；可重复
  --no-landing            禁用全部跳板页
  --fallback-origin SPEC  客户端没发 SNI 时反代到哪里：auto（默认）/ HOST[:PORT] / off
  --origin-timeout SEC    建连 / TLS / 首包超时，默认 10
  --sse-idle-timeout SEC  首包之后两次数据之间的最长间隔，默认 120
  --record-dir DIR        把反代请求与响应录制到该目录
  --record-host HOST      只录这些域名（子串匹配），可重复
  --record-max-bytes N    单条记录里响应最多存多少字节，默认 1 MiB
  --no-forward-client-ip  反代时不把客户端 IP 透给源站
  --deny-client CIDR      拒绝这些客户端网段，可重复；默认 192.168.125.0/24，传 none 表示不拒绝
  --allow-client CIDR     只允许这些客户端网段（优先于 deny），可重复
  --ca-cert PEM           按 SNI 现签用的 CA 证书，默认用编译期内嵌的 cert/；none 退回自签
  --ca-key PEM            配合 --ca-cert 的 CA 私钥
  --redirect-cert PEM     固定证书：所有连接都用它
  --redirect-key PEM      配合 --redirect-cert 的私钥
  --no-mitm               关闭 MITM：只对 --origin/--fallback-origin 命中的连接本地终止
  --no-cors               不补 CORS 响应头
  --cors-origin ORIGIN    CORS 的 Allow-Origin 固定值；默认回显请求的 Origin，* 则通配
  --verify-upstream       MITM 去连上游时校验证书（默认不校验）
  --no-mock               关闭全部本地伪造端点（默认开启）
  --no-block-telemetry    不拦截遥测上报（#3/#4/#14 透传）
  --no-use-local-policy   关闭本地策略 mock（#9–#13 透传）
  --no-tea-manage         单独关闭 teaManage 素材（#9）
  --no-user-strategy      单独关闭 user 策略素材（#10）
  --no-dev-strategy       单独关闭 dev 策略素材（#11）
  --no-wob-site           单独关闭 wob 站点素材（#12）
  --no-app-site           单独关闭 appSite 素材（#13）
  --admin-port PORT       本机管理控制端口（回环）；POST /activate 开窗 5 分钟，
                          GET /status 查询。默认不启用
  -v, --verbose           输出调试日志
  -h, --help              显示本帮助
";

/// 解析 proxy 的命令行。返回 `Ok(None)` 表示用户要的是帮助。
pub fn parse_proxy_args(argv: &[String]) -> Result<Option<ProxyConfig>, String> {
    let args = Args::parse(argv, PROXY_SPEC)?;
    if args.flag("-h") || args.flag("--help") {
        return Ok(None);
    }

    let mut cfg = ProxyConfig::default();

    if let Some(v) = args.one("--listen") {
        cfg.listen_host = v.to_string();
    }
    if let Some(v) = args.one("--port") {
        cfg.listen_port = v.parse().map_err(|_| format!("--port 非法: {v:?}"))?;
    }
    if let Some(v) = args.one("--target-port") {
        cfg.target_port = v
            .parse()
            .map_err(|_| format!("--target-port 非法: {v:?}"))?;
    }
    if let Some(v) = args.one("--upstream") {
        let lower = v.to_ascii_lowercase();
        cfg.upstream = if matches!(lower.as_str(), "none" | "direct" | "off" | "") {
            None
        } else {
            Some(parse_endpoint(v)?)
        };
    }
    if let Some(v) = args.one("--hello-timeout") {
        cfg.hello_timeout = v
            .parse()
            .map_err(|_| format!("--hello-timeout 非法: {v:?}"))?;
    }
    if let Some(v) = args.one("--connect-timeout") {
        cfg.connect_timeout = v
            .parse()
            .map_err(|_| format!("--connect-timeout 非法: {v:?}"))?;
    }
    if let Some(v) = args.one("--idle-timeout") {
        cfg.idle_timeout = v
            .parse::<f64>()
            .map_err(|_| format!("--idle-timeout 非法: {v:?}"))?
            .max(0.0);
    }
    if let Some(v) = args.one("--max-conns") {
        cfg.max_connections = v.parse().map_err(|_| format!("--max-conns 非法: {v:?}"))?;
    }

    if args.flag("--no-origin") {
        cfg.origins.clear();
    } else if let Some(items) = args.all("--origin") {
        cfg.origins.clear();
        for item in items {
            let (host, url) = item
                .split_once('=')
                .ok_or_else(|| format!("--origin 应形如 SNI=URL，收到 {item:?}"))?;
            if host.trim().is_empty() || url.trim().is_empty() {
                return Err(format!("--origin 应形如 SNI=URL，收到 {item:?}"));
            }
            Origin::parse(&expand_local_ip(url))
                .map_err(|e| format!("--origin 的 URL 不可用：{e}"))?;
            cfg.origins.insert(
                host.trim().to_ascii_lowercase(),
                expand_local_ip(url.trim()),
            );
        }
    }

    if args.flag("--no-route") {
        cfg.routes.clear();
    } else if let Some(items) = args.all("--route") {
        let mut parsed = Vec::new();
        for item in items {
            // SNI|PATH|URL —— PATH 自身可能含 =，所以用 | 分隔
            let parts: Vec<&str> = item.splitn(3, '|').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.trim().is_empty()) {
                return Err(format!("--route 应形如 SNI|PATH|URL，收到 {item:?}"));
            }
            let (host, matcher, url) = (parts[0].trim(), parts[1].trim(), parts[2].trim());
            Origin::parse(url).map_err(|e| format!("--route 的 URL 不可用：{e}"))?;
            parsed.push((
                host.to_ascii_lowercase(),
                matcher.to_string(),
                url.to_string(),
            ));
        }
        cfg.routes = parsed;
    }

    if args.flag("--no-landing") {
        cfg.landing.clear();
    } else if let Some(items) = args.all("--landing") {
        cfg.landing.clear();
        for item in items {
            let (host, url) = item
                .split_once('=')
                .ok_or_else(|| format!("--landing 应形如 SNI=URL，收到 {item:?}"))?;
            if host.trim().is_empty() || url.trim().is_empty() {
                return Err(format!("--landing 应形如 SNI=URL，收到 {item:?}"));
            }
            // URL 里的 {ip} / auto 换成探测到的本机地址，
            // 这样换网络时不用改命令行
            let url = expand_local_ip(url.trim());
            cfg.landing.insert(host.trim().to_ascii_lowercase(), url);
        }
    }

    if let Some(v) = args.one("--fallback-origin") {
        cfg.fallback_origin = v.to_string();
    }
    if let Some(v) = args.one("--origin-timeout") {
        cfg.origin_timeout = v
            .parse::<f64>()
            .map_err(|_| format!("--origin-timeout 非法: {v:?}"))?
            .max(0.1);
    }
    if let Some(v) = args.one("--sse-idle-timeout") {
        cfg.sse_idle_timeout = v
            .parse::<f64>()
            .map_err(|_| format!("--sse-idle-timeout 非法: {v:?}"))?
            .max(0.0);
    }
    cfg.record_dir = args.one("--record-dir").map(|s| s.to_string());
    cfg.record_hosts = args.all("--record-host").cloned().unwrap_or_default();
    if let Some(v) = args.one("--record-max-bytes") {
        cfg.record_max_bytes = v
            .parse::<usize>()
            .map_err(|_| format!("--record-max-bytes 非法: {v:?}"))?
            .max(1024);
    }
    cfg.forward_client_ip = !args.flag("--no-forward-client-ip");

    if let Some(items) = args.all("--deny-client") {
        if items
            .iter()
            .any(|x| matches!(x.trim().to_ascii_lowercase().as_str(), "none" | "off" | ""))
        {
            cfg.deny_clients.clear();
        } else {
            cfg.deny_clients = items.clone();
        }
    }
    cfg.allow_clients = args.all("--allow-client").cloned().unwrap_or_default();
    // 写错直接报错，不要留到运行时
    cfg.deny_networks()?;
    cfg.allow_networks()?;

    // CA 来源。三种情况要分清：
    // * 没给任何一个     -> Auto
    // * 两个都给了路径   -> Files
    // * 两个都给 none    -> Disabled
    let raw_cert = args.one("--ca-cert");
    let raw_key = args.one("--ca-key");
    match (raw_cert, raw_key) {
        (None, None) => cfg.ca_source = CaChoice::Auto,
        (Some(c), Some(k)) => {
            let c = optional_path(Some(c));
            let k = optional_path(Some(k));
            cfg.ca_source = match (c, k) {
                (Some(c), Some(k)) => CaChoice::Files { cert: c, key: k },
                (None, None) => CaChoice::Disabled,
                _ => return Err("--ca-cert 与 --ca-key 必须一起给路径，或一起给 none 关闭".into()),
            };
        }
        _ => return Err("--ca-cert 与 --ca-key 必须一起给（或都用 none 关闭）".into()),
    }

    cfg.redirect_cert = args.one("--redirect-cert").map(|s| s.to_string());
    cfg.redirect_key = args.one("--redirect-key").map(|s| s.to_string());
    if cfg.redirect_cert.is_some() != cfg.redirect_key.is_some() {
        return Err("--redirect-cert 与 --redirect-key 必须一起给".into());
    }

    cfg.mitm = !args.flag("--no-mitm");
    cfg.cors = !args.flag("--no-cors");
    cfg.cors_origin = args.one("--cors-origin").map(|s| s.to_string());
    cfg.verify_upstream = args.flag("--verify-upstream");

    // mock 端点开关（否定式 flag）
    cfg.mock.enabled = !args.flag("--no-mock");
    cfg.mock.block_telemetry = !args.flag("--no-block-telemetry");
    cfg.mock.use_local_policy = !args.flag("--no-use-local-policy");
    cfg.mock.tea_manage = !args.flag("--no-tea-manage");
    cfg.mock.user_strategy = !args.flag("--no-user-strategy");
    cfg.mock.dev_strategy = !args.flag("--no-dev-strategy");
    cfg.mock.wob_site = !args.flag("--no-wob-site");
    cfg.mock.app_site = !args.flag("--no-app-site");

    if let Some(v) = args.one("--admin-port") {
        cfg.admin_port = Some(
            v.parse::<u16>()
                .map_err(|_| format!("--admin-port 非法: {v:?}"))?,
        );
    }

    crate::log::set_verbose(args.flag("-v") || args.flag("--verbose"));

    Ok(Some(cfg))
}

const DNS_SPEC: &[(&str, bool)] = &[
    ("--listen", false),
    ("--port", false),
    ("--target", false),
    ("--ttl", false),
    ("--allow", false),
    ("--answer-aaaa", true),
    ("-v", true),
    ("--verbose", true),
    ("-h", true),
    ("--help", true),
];

pub const DNS_HELP: &str = "\
把所有 A 查询重定向到指定 IP 的 DNS 服务器（UDP+TCP）

用法: dns [选项]

  --listen ADDR      监听地址，默认自动探测本机内网 IP；auto 也可显式指定
  --port PORT        监听端口，默认 53
  --target IP        A 记录指向的 IP，默认同上；auto 表示自动探测
  --ttl SEC          应答 TTL 秒数，默认 300
  --allow CIDR       允许查询的来源网段，可重复；默认仅本机与私网；传 any 表示不限制
  --answer-aaaa      兼容模式：AAAA 查询也回 A 记录（严格客户端会判 malformed）
  -v, --verbose      输出调试日志
  -h, --help         显示本帮助
";

/// 是否是「自动探测本机地址」的取值。
fn is_auto(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "auto" | "本机" | "自动"
    )
}

/// 把 URL 里的 `{ip}` 占位符换成探测到的本机内网地址。
///
/// 这样命令行可以写 `--landing "site.test=https://{ip}:1145/page.html"`，
/// 换网络时不用改命令。URL 里没有占位符就原样返回。
fn expand_local_ip(url: &str) -> String {
    if !url.contains("{ip}") {
        return url.to_string();
    }
    url.replace("{ip}", &crate::localip::current())
}

/// 解析 dns 的命令行。返回 `Ok(None)` 表示用户要的是帮助。
pub fn parse_dns_args(argv: &[String]) -> Result<Option<DnsConfig>, String> {
    let args = Args::parse(argv, DNS_SPEC)?;
    if args.flag("-h") || args.flag("--help") {
        return Ok(None);
    }
    let mut cfg = DnsConfig::default();
    if let Some(v) = args.one("--listen") {
        // auto / 本机 / 自动 都表示「用探测到的地址」
        cfg.listen_host = if is_auto(v) {
            crate::localip::detect()
        } else {
            v.to_string()
        };
    }
    if let Some(v) = args.one("--port") {
        cfg.listen_port = v.parse().map_err(|_| format!("--port 非法: {v:?}"))?;
    }
    if let Some(v) = args.one("--target") {
        if is_auto(v) {
            cfg.target_ip = crate::localip::detect();
        } else {
            if v.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("--target 不是合法 IP: {v:?}"));
            }
            cfg.target_ip = v.to_string();
        }
    }
    if let Some(v) = args.one("--ttl") {
        cfg.ttl = v.parse().map_err(|_| format!("--ttl 非法: {v:?}"))?;
    }
    match args.all("--allow") {
        None => {
            cfg.allowed = crate::net::parse_networks(
                &[
                    "127.0.0.0/8".to_string(),
                    "::1/128".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                ],
                "--allow",
            )?;
        }
        Some(items) => {
            let any = items.iter().any(|i| {
                matches!(
                    i.trim().to_ascii_lowercase().as_str(),
                    "any" | "all" | "0.0.0.0/0"
                )
            });
            cfg.allowed = if any {
                Vec::new()
            } else {
                crate::net::parse_networks(items, "--allow")?
            };
        }
    }
    cfg.answer_aaaa = args.flag("--answer-aaaa");
    crate::log::set_verbose(args.flag("-v") || args.flag("--verbose"));
    Ok(Some(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_match_python() {
        let cfg = parse_proxy_args(&[]).unwrap().unwrap();
        assert_eq!(cfg.listen_port, 443);
        assert_eq!(cfg.upstream.as_ref().unwrap().1, 7897);
        assert!(cfg.mitm && cfg.cors);
        assert_eq!(cfg.deny_clients, vec!["192.168.125.0/24".to_string()]);
        assert_eq!(cfg.routes.len(), 2);
        assert!(cfg.landing.contains_key("spark.changyan.com"));
    }

    #[test]
    fn parses_space_and_equals_forms() {
        let cfg = parse_proxy_args(&v(&["--port", "8443", "--listen=127.0.0.1"]))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.listen_port, 8443);
        assert_eq!(cfg.listen_host, "127.0.0.1");
    }

    #[test]
    fn upstream_none_means_direct() {
        let cfg = parse_proxy_args(&v(&["--upstream", "none"]))
            .unwrap()
            .unwrap();
        assert!(cfg.upstream.is_none());
    }

    #[test]
    fn repeatable_routes() {
        let cfg = parse_proxy_args(&v(&[
            "--route",
            "a.test|=/p|http://x/1",
            "--route",
            "b.test|/q*|http://y/2",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(cfg.routes[0].0, "a.test");
    }

    #[test]
    fn no_route_clears() {
        let cfg = parse_proxy_args(&v(&["--no-route"])).unwrap().unwrap();
        assert!(cfg.routes.is_empty());
    }

    #[test]
    fn deny_none_clears() {
        let cfg = parse_proxy_args(&v(&["--deny-client", "none"]))
            .unwrap()
            .unwrap();
        assert!(cfg.deny_clients.is_empty());
    }

    #[test]
    fn bad_cidr_is_rejected_early() {
        assert!(parse_proxy_args(&v(&["--deny-client", "999.1.1.1"])).is_err());
    }

    #[test]
    fn ca_none_disables() {
        let cfg = parse_proxy_args(&v(&["--ca-cert", "none", "--ca-key", "none"]))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.ca_source, CaChoice::Disabled);
    }

    #[test]
    fn ca_default_is_auto() {
        let cfg = parse_proxy_args(&v(&[])).unwrap().unwrap();
        assert_eq!(cfg.ca_source, CaChoice::Auto);
    }

    #[test]
    fn ca_explicit_paths() {
        let cfg = parse_proxy_args(&v(&["--ca-cert", "a.crt", "--ca-key", "a.key"]))
            .unwrap()
            .unwrap();
        match cfg.ca_source {
            CaChoice::Files { cert, key } => {
                assert_eq!(cert, "a.crt");
                assert_eq!(key, "a.key");
            }
            other => panic!("应为 Files，实际 {other:?}"),
        }
    }

    #[test]
    fn ca_one_sided_is_rejected() {
        assert!(parse_proxy_args(&v(&["--ca-cert", "a.crt"])).is_err());
        assert!(parse_proxy_args(&v(&["--ca-key", "a.key"])).is_err());
    }

    #[test]
    fn redirect_pair_required() {
        assert!(parse_proxy_args(&v(&["--redirect-cert", "a.pem"])).is_err());
    }

    #[test]
    fn unknown_flag_errors() {
        assert!(parse_proxy_args(&v(&["--nope"])).is_err());
    }

    #[test]
    fn dns_defaults() {
        let cfg = parse_dns_args(&[]).unwrap().unwrap();
        assert_eq!(cfg.listen_port, 53);
        assert_eq!(cfg.ttl, 300);
        assert_eq!(cfg.allowed.len(), 5);
    }

    #[test]
    fn dns_allow_any() {
        let cfg = parse_dns_args(&v(&["--allow", "any"])).unwrap().unwrap();
        assert!(cfg.allowed.is_empty());
    }
}
