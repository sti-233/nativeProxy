//! 源站、路径路由、跳板页。

use crate::config::ProxyConfig;
use crate::http;

/// 命中 SNI 时本地代答的源站。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub host: String,
    pub port: u16,
    /// 页面路径；客户端请求 "/" 时用它
    pub path: String,
    /// true 表示用 TLS 连源站（MITM 模式连真实目标）
    pub tls: bool,
}

impl Origin {
    pub fn new(host: impl Into<String>, port: u16, path: impl Into<String>, tls: bool) -> Self {
        Self {
            host: host.into(),
            port,
            path: path.into(),
            tls,
        }
    }

    /// Host 头里该写的值（默认端口不写端口号）。
    pub fn host_header(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// 把 `http://` 或 `https://` 形式的 `host[:port][/path][?query]` 拆成 Origin。
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("源站只支持 http:// 或 https://（拿到 {url:?}）"))?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            other => return Err(format!("源站只支持 http:// 或 https://（拿到 {other:?}）")),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err("源站缺少主机名".into());
        }
        // 主机名里的 IPv6 用 [..] 包着
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (h, tail) = stripped
                .split_once(']')
                .ok_or_else(|| "源站 IPv6 地址不完整".to_string())?;
            match tail.strip_prefix(':') {
                Some(p) => (h.to_string(), p.parse::<u16>().map_err(|_| "源站端口非法")?),
                None => (h.to_string(), if tls { 443 } else { 80 }),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() => {
                    (h.to_string(), p.parse::<u16>().map_err(|_| "源站端口非法")?)
                }
                _ => (authority.to_string(), if tls { 443 } else { 80 }),
            }
        };
        if host.is_empty() {
            return Err("源站缺少主机名".into());
        }
        Ok(Self {
            host,
            port,
            path: if path.is_empty() {
                "/".into()
            } else {
                path.to_string()
            },
            tls,
        })
    }

    /// 拼成跳转用的绝对 URL。
    pub fn location(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}{}", self.host_header(), self.path)
    }
}

/// 按 SNI 查源站；域名大小写不敏感，配置写错只报错不抛。
pub fn origin_for(sni: &str, cfg: &ProxyConfig) -> Option<Origin> {
    if cfg.origins.is_empty() {
        return None;
    }
    let url = cfg
        .origins
        .get(&sni.to_ascii_lowercase())
        .or_else(|| cfg.origins.get(sni))?;
    match Origin::parse(url) {
        Ok(o) => Some(o),
        Err(e) => {
            crate::log_error!("源站配置有误（SNI {sni}）：{e}");
            None
        }
    }
}

/// 路径匹配：`=` 精确、含 `*` 走 glob、其余按前缀。
///
/// path 含 query，matcher 写不写 query 都行——带 `=` 的按完整路径比，
/// 前缀/glob 的按不带 query 的路径比，这样 `.../x.webp` 也能命中
/// `.../x.webp?t=1`。
pub fn path_matches(matcher: &str, path: &str) -> bool {
    let bare = path.split('?').next().unwrap_or(path);
    if let Some(exact) = matcher.strip_prefix('=') {
        return path == exact || bare == exact;
    }
    if matcher.contains('*') || matcher.contains('?') {
        return glob_match(matcher, bare);
    }
    bare.starts_with(matcher)
}

/// 只支持 `*` 和 `?` 的 glob（等价 fnmatchcase 的常用子集）。
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    // 经典的双指针回溯，避免递归爆栈
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// 按「SNI + 路径」查重定向规则；命中返回新源站，否则 None。
///
/// 规则里的目标 URL 可以带自己的路径，命中后**原请求路径不再拼上去**
/// ——这正是「一张图改去 /avatar」要的行为。
pub fn resolve_route(sni: &str, path: &str, cfg: &ProxyConfig) -> Option<Origin> {
    if cfg.routes.is_empty() || sni.is_empty() {
        return None;
    }
    for (host, matcher, url) in &cfg.routes {
        if !host.eq_ignore_ascii_case(sni) {
            continue;
        }
        if !path_matches(matcher, path) {
            continue;
        }
        return match Origin::parse(url) {
            Ok(o) => Some(o),
            Err(e) => {
                crate::log_error!("路由规则的目标不可用（{host} {matcher} -> {url}）：{e}");
                None
            }
        };
    }
    None
}

const DISABLED_FALLBACK: &[&str] = &["", "off", "none", "direct", "0"];

/// 客户端没发 SNI 时的兜底源站。
///
/// 默认 `auto`：以客户端**连进来的那个本地 IP**当源站（"用哪个 IP 连我、
/// 我就去那个 IP 取同样路径的内容"），因此指向代理机任意一块网卡的访问
/// 都能工作，不必写死某个地址。
pub fn fallback_origin(cfg: &ProxyConfig, local_ip: Option<&str>) -> Option<Origin> {
    let spec = cfg.fallback_origin.trim();
    if DISABLED_FALLBACK.contains(&spec.to_ascii_lowercase().as_str()) {
        return None;
    }
    if !spec.eq_ignore_ascii_case("auto") {
        let url = if spec.contains("://") {
            spec.to_string()
        } else {
            format!("http://{spec}")
        };
        return match Origin::parse(&url) {
            Ok(o) => Some(o),
            Err(e) => {
                crate::log_error!("兜底源站配置有误（{spec}）：{e}");
                None
            }
        };
    }
    let host = local_ip?;
    if host.is_empty() || host == "0.0.0.0" || host == "::" {
        return None;
    }
    Some(Origin::new(host, 80, "/", false))
}

/// MITM 模式下为任意域名造一个「原样转发到真实目标」的源站。
pub fn mitm_origin(sni: &str, cfg: &ProxyConfig) -> Option<Origin> {
    if !cfg.mitm || sni.is_empty() {
        return None;
    }
    Some(Origin::new(sni, 443, "/", true))
}

/// 算出要跟源站要的路径。
///
/// 客户端请求 "/" 时给源站页面路径；其余路径（页面引用的 css/js）原样转发，
/// 否则子资源会被错答成 HTML、页面散架。
///
/// pinned=true 表示这条请求命中了 [`resolve_route`]：路径**一律用规则里写的**，
/// 不再拿客户端路径去替换——否则「任意图片 → /avatar」会变成
/// 「/avatar/zhkt-.../xxx.webp」，源站直接 404。
pub fn origin_target(origin: &Origin, target: &str, pinned: bool) -> String {
    if pinned {
        return origin.path.clone();
    }
    let path = http::path_of(target);
    if path == "/" {
        origin.path.clone()
    } else {
        path
    }
}

/// 这个域名是不是由代理自己回跳板页。
pub fn serves_landing(sni: &str, cfg: &ProxyConfig) -> bool {
    !sni.is_empty() && cfg.landing.contains_key(&sni.to_ascii_lowercase())
}

/// SW 脚本必须放在根路径下，默认 scope 才是 "/"，才管得到整站导航。
pub const LANDING_SW_PATH: &str = "/__spark-sw.js";

const LANDING_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>正在进入学习平台…</title>
<style>
  html,body{margin:0;height:100%}
  body{display:flex;align-items:center;justify-content:center;
       font:16px/1.6 system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
       background:#f6f7f9;color:#333}
  .box{max-width:22rem;padding:2rem;text-align:center}
  h1{margin:0 0 .5rem;font-size:1.15rem;font-weight:600}
  p{margin:0 0 1.25rem;color:#666;font-size:.9rem}
  a{display:inline-block;padding:.6rem 1.2rem;border-radius:.5rem;
    background:#2f6fed;color:#fff;text-decoration:none;font-size:.95rem}
  a:active{background:#2559c4}
  .hint{margin-top:1.25rem;font-size:.78rem;color:#999}
</style>
</head>
<body>
<div class="box">
  <h1>正在进入学习平台…</h1>
  <p>如果没有自动跳转，点下面的按钮。</p>
  <a id="go" href="__TARGET__">打开学习平台</a>
  <div class="hint" id="hint">离线可用 · v__VERSION__</div>
</div>
<script>
(function () {
  var TARGET = "__TARGET__";

  // 注册 SW：装好之后这一页就能在断网时被浏览器直接拿出来，
  // 连 DNS 都不用查。注册失败不影响在线使用，照样跳。
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register("__SW_PATH__", { scope: "/" })
      .catch(function (e) { console.warn('[landing] SW 注册失败：', e); });
  }

  // 立即跳。用 replace 是为了别在这页留下历史记录，
  // 否则用户按返回又回到跳板页，再跳一次，形成循环。
  function go() { window.location.replace(TARGET); }

  // 稍等一下，给 SW 一点时间完成注册（第一次访问时来不及也没关系，
  // 下次就能命中缓存了）。
  if (navigator.serviceWorker && navigator.serviceWorker.ready) {
    var done = false;
    navigator.serviceWorker.ready.then(function () {
      if (!done) { done = true; go(); }
    }).catch(function () {
      if (!done) { done = true; go(); }
    });
    setTimeout(function () { if (!done) { done = true; go(); } }, 300);
  } else {
    go();
  }

  // 手动入口也走 replace，保持一致
  document.getElementById('go').addEventListener('click', function (ev) {
    ev.preventDefault();
    go();
  });
})();
</script>
</body>
</html>
"#;

const LANDING_SW: &str = r#"'use strict';

var VERSION = '__VERSION__';
var CACHE = 'spark-landing-' + VERSION;
var PAGE = '__PAGE_URL__';

// 装：把跳板页本身存下来。存不上就算安装失败——
// 一个装不住页面的 SW 没有任何意义，留着只会抢请求。
self.addEventListener('install', function (ev) {
  ev.waitUntil(
    caches.open(CACHE)
      .then(function (c) { return c.add(new Request(PAGE, { cache: 'reload' })); })
      .then(function () { return self.skipWaiting(); })
  );
});

// 激活：清掉旧版本的缓存，然后立刻接管（不等用户关掉所有标签页）
self.addEventListener('activate', function (ev) {
  ev.waitUntil(
    caches.keys().then(function (names) {
      return Promise.all(names.map(function (n) {
        if (n.indexOf('spark-landing-') === 0 && n !== CACHE) {
          return caches.delete(n);
        }
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (ev) {
  var req = ev.request;

  // 只管导航请求。同源的其它资源（其实没有）和跨域请求直接放过，
  // 免得这个 SW 把不相干的东西也拦下来。
  if (req.mode !== 'navigate') return;

  ev.respondWith(
    caches.open(CACHE).then(function (c) {
      return c.match(PAGE).then(function (hit) {
        if (hit) return hit;
        // 缓存丢了（被清理/首次安装竞态）：退回网络，网络也不通时
        // 给一个最小的可读页面，别让用户看到浏览器的错误页。
        return fetch(req).catch(function () {
          return new Response(
            '<!doctype html><meta charset="utf-8">' +
            '<meta name="viewport" content="width=device-width,initial-scale=1">' +
            '<p style="font:16px system-ui;padding:2rem;text-align:center">' +
            '离线缓存尚未就绪，请连上网络后再打开一次。</p>',
            { headers: { 'Content-Type': 'text/html; charset=utf-8' } }
          );
        });
      });
    })
  );
});
"#;

/// 跳板页的版本号：跟着内容走，内容变了自动换缓存。
///
/// 不写死一个数字，是因为改完跳板页忘了改版本号的话，客户端会一直用旧缓存
/// ——这种 bug 只有换台干净设备才看得出来。
pub fn landing_version() -> String {
    use std::hash::{Hash, Hasher};
    // 用 std 的 SipHash 就够：这里只要「内容变了版本就变」，
    // 不需要密码学强度，也免得为一个 8 位版本号引 sha2。
    let mut h = std::collections::hash_map::DefaultHasher::new();
    LANDING_HTML.hash(&mut h);
    LANDING_SW.hash(&mut h);
    format!("{:016x}", h.finish())[..8].to_string()
}

/// 生成跳板页 HTML。
pub fn landing_page(sni: &str, cfg: &ProxyConfig) -> Vec<u8> {
    let target = cfg
        .landing
        .get(&sni.to_ascii_lowercase())
        .cloned()
        .unwrap_or_default();
    let version = landing_version();
    LANDING_HTML
        .replace("__TARGET__", &target)
        .replace("__VERSION__", &version)
        .replace("__SW_PATH__", LANDING_SW_PATH)
        .into_bytes()
}

/// 生成跳板页的 SW 脚本。
pub fn landing_worker() -> Vec<u8> {
    LANDING_SW
        .replace("__VERSION__", &landing_version())
        .replace("__PAGE_URL__", "/")
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_origin_urls() {
        let o = Origin::parse("http://10.0.0.1").unwrap();
        assert_eq!(
            (o.host.as_str(), o.port, o.path.as_str(), o.tls),
            ("10.0.0.1", 80, "/", false)
        );

        let o = Origin::parse("https://a.test:8443/x?y=1").unwrap();
        assert_eq!((o.port, o.path.as_str(), o.tls), (8443, "/x?y=1", true));
        assert_eq!(o.host_header(), "a.test:8443");
        assert_eq!(o.location(), "https://a.test:8443/x?y=1");
    }

    #[test]
    fn default_ports_hidden_in_host_header() {
        assert_eq!(
            Origin::parse("https://a.test").unwrap().host_header(),
            "a.test"
        );
        assert_eq!(
            Origin::parse("http://a.test:80").unwrap().host_header(),
            "a.test"
        );
    }

    #[test]
    fn rejects_bad_origin() {
        assert!(Origin::parse("ftp://a.test").is_err());
        assert!(Origin::parse("http://").is_err());
        assert!(Origin::parse("no-scheme").is_err());
        assert!(Origin::parse("http://a.test:abc").is_err());
    }

    #[test]
    fn ipv6_origin() {
        let o = Origin::parse("http://[::1]:8080/p").unwrap();
        assert_eq!((o.host.as_str(), o.port), ("::1", 8080));
    }

    #[test]
    fn path_matching_modes() {
        assert!(path_matches("=/a/b", "/a/b"));
        assert!(path_matches("=/a/b", "/a/b?t=1"));
        assert!(!path_matches("=/a/b", "/a/bc"));
        assert!(path_matches("/zhkt/*", "/zhkt/x.webp"));
        assert!(!path_matches("/zhkt/*", "/other/x"));
        assert!(path_matches("/prefix", "/prefix/deep"));
        // 前缀就是纯 startswith，和 Python 版一致：/prefix 也命中 /prefixX
        assert!(path_matches("/prefix", "/prefixX"));
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("*.webp", "a.webp"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "abbc"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*b*c", "axxbyyc"));
    }

    #[test]
    fn resolves_route_by_host_and_path() {
        let mut cfg = ProxyConfig::default();
        cfg.routes = vec![(
            "img.test".into(),
            "=/p.webp".into(),
            "http://10.0.0.9/avatar".into(),
        )];
        let o = resolve_route("IMG.TEST", "/p.webp", &cfg).unwrap();
        assert_eq!(o.path, "/avatar");
        assert!(resolve_route("img.test", "/other", &cfg).is_none());
        assert!(resolve_route("nope.test", "/p.webp", &cfg).is_none());
    }

    #[test]
    fn default_routes_present() {
        let cfg = ProxyConfig::default();
        assert_eq!(cfg.routes.len(), 2);
        let o = resolve_route(
            "download.cycore.cn",
            "/edc/openapi/avatar_default_student_m_3.png?default",
            &cfg,
        )
        .unwrap();
        // 默认源站的主机是本机探测到的内网地址，不能写死某个 IP
        let ip = crate::localip::current();
        assert_eq!(o.location(), format!("http://{ip}/avatar"));
    }

    #[test]
    fn origin_target_keeps_subresources() {
        let o = Origin::parse("http://192.168.100.17/resources/browser.html").unwrap();
        assert_eq!(origin_target(&o, "/", false), "/resources/browser.html");
        assert_eq!(origin_target(&o, "/lib/theme.css", false), "/lib/theme.css");
        // 命中路由时路径固定用规则里的
        assert_eq!(
            origin_target(&o, "/whatever", true),
            "/resources/browser.html"
        );
    }

    #[test]
    fn fallback_auto_uses_local_ip() {
        let cfg = ProxyConfig::default();
        let o = fallback_origin(&cfg, Some("192.168.1.5")).unwrap();
        assert_eq!((o.host.as_str(), o.port), ("192.168.1.5", 80));
        assert!(fallback_origin(&cfg, None).is_none());
        assert!(fallback_origin(&cfg, Some("0.0.0.0")).is_none());
    }

    #[test]
    fn fallback_off_and_explicit() {
        let mut cfg = ProxyConfig::default();
        cfg.fallback_origin = "off".into();
        assert!(fallback_origin(&cfg, Some("1.2.3.4")).is_none());
        cfg.fallback_origin = "10.0.0.2:8080".into();
        let o = fallback_origin(&cfg, None).unwrap();
        assert_eq!((o.host.as_str(), o.port), ("10.0.0.2", 8080));
    }

    #[test]
    fn landing_renders_target() {
        let cfg = ProxyConfig::default();
        let page = String::from_utf8(landing_page("spark.changyan.com", &cfg)).unwrap();
        // 跳板页里的目标地址跟着本机 IP 走
        let ip = crate::localip::current();
        let expected = format!("https://{ip}:1145/resources/browser.html");
        assert!(page.contains(&expected), "页面里应含 {expected}");
        assert!(!page.contains("__TARGET__"));
        assert!(!page.contains("__VERSION__"));
        assert!(page.contains(LANDING_SW_PATH));
    }

    #[test]
    fn sw_script_has_no_placeholders() {
        let sw = String::from_utf8(landing_worker()).unwrap();
        assert!(!sw.contains("__VERSION__"));
        assert!(!sw.contains("__PAGE_URL__"));
    }

    #[test]
    fn landing_version_is_stable_and_short() {
        let a = landing_version();
        assert_eq!(a, landing_version());
        assert_eq!(a.len(), 8);
    }

    #[test]
    fn serves_landing_matches_case_insensitively() {
        let cfg = ProxyConfig::default();
        assert!(serves_landing("Spark.ChangYan.com", &cfg));
        assert!(!serves_landing("other.test", &cfg));
        assert!(!serves_landing("", &cfg));
    }
}
