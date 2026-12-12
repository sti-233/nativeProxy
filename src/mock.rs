//! 本地伪造端点：对齐 `D:\Desktop\tekit\docs\mock.md` 规范。
//!
//! 只处理「不访问源站」的两类动作：Mock（本地伪造）与 Reject（拒绝）。
//! `getHidingApps` 的改写路由不在本模块范围。
//!
//! 设计要点（都影响逐字节一致性）：
//! - 路由按规范表 3.1 的顺序匹配，第一个「启用的」命中生效；
//! - host 折叠后大小写不敏感全串匹配，path 剥离查询串后大小写敏感全串匹配；
//! - 关闭的路由不阻断后续，最终落 Passthrough；
//! - 两种 JSON 内容类型（带空格 / 不带空格）不能混用；
//! - 素材以 `include_bytes!` 编译期嵌入，保持单文件分发。

use crate::config::ProxyConfig;

// ── 常量表（规范第 9 节） ──────────────────────────────────────────────

pub const NETWORK_HOST: &str = "api.changyan.com";
pub const XKTPTAPI_HOST: &str = "xktptapi.changyan.com";
pub const DCP_HOST: &str = "dcp.changyan.com";
pub const PRIVATE_API_PATH: &str = "/edeb7378-8a9a-4d61-9ab3-569b84d9d37b";
pub const MDM_APP_LIST_PATH: &str = "/mdm/dev/queryApplicationByConditionV7";

/// 带空格（常量应答用）
const JSON: &str = "application/json; charset=utf-8";
/// 不带空格（素材与 status 用）
const JSON_COMPACT: &str = "application/json;charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";

/// 控制端口应答用的内容类型（server.rs 引用）。
pub const ACTIVATE_CT: &str = JSON_COMPACT;

// ── 应答体（规范 5.1、5.4，逐字节，UTF-8 无 BOM 无换行） ──────────────

const MDM_OK: &[u8] = br#"{"message":"","class":"com.iflytek.edu.mdm.model.ResultModel","status":"200"}"#; // 77
const BIGDATA_OK: &[u8] = br#"{"code":200,"message":"","data":""}"#; // 35
const FORBIDDEN: &[u8] = b"Forbidden"; // 9
const DEVICE_STATUS: &[u8] = br#"{"network":"tekit","role":"device","version":1}"#; // 47
const METHOD_NOT_ALLOWED: &[u8] = b"Method Not Allowed"; // 18
const BAD_REQUEST: &[u8] = b"Bad Request"; // 11
const UPGRADE_ERROR: &[u8] = b"Bad Gateway: Upgrade is not supported"; // 37

// ── 素材（规范 5.3，编译期内嵌，字节级原样输出） ──────────────────────

const ASSET_TEAMANAGE: &[u8] = include_bytes!("../mock/teamanage.json");
const ASSET_USER: &[u8] = include_bytes!("../mock/user.json");
const ASSET_DEV: &[u8] = include_bytes!("../mock/dev.json");
const ASSET_WOB: &[u8] = include_bytes!("../mock/wob.json");
const ASSET_APPSITE: &[u8] = include_bytes!("../mock/appsite.json");

// ── 配置 ───────────────────────────────────────────────────────────────

/// 伪造端点开关。默认值对齐规范第 4 节（全部 true，功能开启）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockConfig {
    pub enabled: bool,
    pub block_telemetry: bool,
    pub use_local_policy: bool,
    pub tea_manage: bool,
    pub user_strategy: bool,
    pub dev_strategy: bool,
    pub wob_site: bool,
    pub app_site: bool,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_telemetry: true,
            use_local_policy: true,
            tea_manage: true,
            user_strategy: true,
            dev_strategy: true,
            wob_site: true,
            app_site: true,
        }
    }
}

/// 本机管理模式的瞬时窗口（规范 6.3）。
///
/// 用一个「截止时间」表达整个状态机，不需要定时器线程：
/// - activate() 把截止时间设为 now + 5 分钟，重复调用重置计时；
/// - on_check_served() 把截止时间清空；
/// - is_active() 惰性判断 now < 截止时间。
///
/// 「定时器到点关窗」和「求值时发现已过期」在外部完全等价——因为
/// 唯一可观察的后果就是 `enabled()` 的返回值，而它本来就是每请求求值。
/// 进程重启后 State 重建，窗口自然关闭，也符合规范「不落盘」。
#[derive(Debug, Default)]
pub struct LocalAdmin {
    deadline: std::sync::Mutex<Option<std::time::Instant>>,
}

/// 规范 6.3：WINDOW_MS = 5 * 60_000
pub const LOCAL_ADMIN_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

impl LocalAdmin {
    pub fn activate(&self) {
        *self.deadline.lock().unwrap() = Some(std::time::Instant::now() + LOCAL_ADMIN_WINDOW);
    }

    pub fn on_check_served(&self) {
        *self.deadline.lock().unwrap() = None;
    }

    pub fn is_active(&self) -> bool {
        self.deadline
            .lock()
            .unwrap()
            .map(|d| std::time::Instant::now() < d)
            .unwrap_or(false)
    }

    /// 查询窗口剩余秒数（控制端口 GET /status 用）；未激活返回 0。
    pub fn remaining_secs(&self) -> u64 {
        self.deadline
            .lock()
            .unwrap()
            .map(|d| d.saturating_duration_since(std::time::Instant::now()).as_secs())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalPolicyKey {
    TeaManage,
    UserStrategy,
    DevStrategy,
    WobSite,
    AppSite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Telemetry,
    LocalPolicy(LocalPolicyKey),
    Reject,
    Status,
    LocalAdmin,
}

// ── 路由与动作 ─────────────────────────────────────────────────────────

/// 一条固定应答。body 是静态字节，避免每次构造都分配。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockReply {
    pub code: u16,
    pub reason: &'static str,
    /// 空串表示无 Content-Type（错误 500 等用，mock 端点都有值）
    pub content_type: &'static str,
    pub body: &'static [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Mock(MockReply),
    /// #2 checkCodeV3：本机管理模式的关闭信号，应答前要先关窗。
    CheckCode(MockReply),
    Reject,
    Status,
    Passthrough,
}

struct Route {
    host: &'static str,
    path: &'static str,
    group: Group,
    action: Action,
}

const fn mock(code: u16, reason: &'static str, ct: &'static str, body: &'static [u8]) -> Action {
    Action::Mock(MockReply {
        code,
        reason,
        content_type: ct,
        body,
    })
}

const fn check_code(reply: MockReply) -> Action {
    Action::CheckCode(reply)
}

/// 规范表 3.1，顺序即优先级。
///
/// #6–#8（getHidingApps 改写）不在本规范范围。
const ROUTES: &[Route] = &[
    // #1 sendMessageV3 (LOCAL_ADMIN)
    Route {
        host: NETWORK_HOST,
        path: "/mdm/sendMessageV3",
        group: Group::LocalAdmin,
        action: mock(200, "OK", JSON, MDM_OK),
    },
    // #2 checkCodeV3 (LOCAL_ADMIN) — handler：先关窗再应答
    Route {
        host: NETWORK_HOST,
        path: "/mdm/checkCodeV3",
        group: Group::LocalAdmin,
        action: check_code(MockReply {
            code: 200,
            reason: "OK",
            content_type: JSON,
            body: MDM_OK,
        }),
    },
    // #3 insertViolationRecord
    Route {
        host: NETWORK_HOST,
        path: "/mdm/dev/insertViolationRecord",
        group: Group::Telemetry,
        action: mock(200, "OK", JSON, MDM_OK),
    },
    // #4 uploadViolationV4
    Route {
        host: NETWORK_HOST,
        path: "/mdm/uploadViolationV4",
        group: Group::Telemetry,
        action: mock(200, "OK", JSON, MDM_OK),
    },
    // #5 queryApplicationByConditionV7
    Route {
        host: NETWORK_HOST,
        path: MDM_APP_LIST_PATH,
        group: Group::Reject,
        action: Action::Reject,
    },
    // #6–#8 getHidingApps — 改写路由，不在此范围
    // #9 teaManage/getTeaManageData
    Route {
        host: NETWORK_HOST,
        path: "/mdm/teaManage/getTeaManageData",
        group: Group::LocalPolicy(LocalPolicyKey::TeaManage),
        action: mock(200, "OK", JSON_COMPACT, ASSET_TEAMANAGE),
    },
    // #10 getUserStrategyListV4
    Route {
        host: NETWORK_HOST,
        path: "/mdm/getUserStrategyListV4",
        group: Group::LocalPolicy(LocalPolicyKey::UserStrategy),
        action: mock(200, "OK", JSON_COMPACT, ASSET_USER),
    },
    // #11 getDevStrategyListV4
    Route {
        host: NETWORK_HOST,
        path: "/mdm/getDevStrategyListV4",
        group: Group::LocalPolicy(LocalPolicyKey::DevStrategy),
        action: mock(200, "OK", JSON_COMPACT, ASSET_DEV),
    },
    // #12 site/getLatestWOBSiteListV6
    Route {
        host: NETWORK_HOST,
        path: "/mdm/site/getLatestWOBSiteListV6",
        group: Group::LocalPolicy(LocalPolicyKey::WobSite),
        action: mock(200, "OK", JSON_COMPACT, ASSET_WOB),
    },
    // #13 site/getAppSiteV1
    Route {
        host: NETWORK_HOST,
        path: "/mdm/site/getAppSiteV1",
        group: Group::LocalPolicy(LocalPolicyKey::AppSite),
        action: mock(200, "OK", JSON_COMPACT, ASSET_APPSITE),
    },
    // #14 dcp-upload/upload
    Route {
        host: DCP_HOST,
        path: "/dcp-upload/upload",
        group: Group::Telemetry,
        action: mock(200, "OK", JSON, BIGDATA_OK),
    },
    // #15 status (恒启用)
    Route {
        host: NETWORK_HOST,
        path: "/edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status",
        group: Group::Status,
        action: Action::Status,
    },
];

fn enabled(group: Group, cfg: &MockConfig, admin: &LocalAdmin) -> bool {
    match group {
        Group::LocalAdmin => admin.is_active(),
        Group::Telemetry => cfg.block_telemetry,
        Group::LocalPolicy(key) => {
            cfg.use_local_policy
                && match key {
                    LocalPolicyKey::TeaManage => cfg.tea_manage,
                    LocalPolicyKey::UserStrategy => cfg.user_strategy,
                    LocalPolicyKey::DevStrategy => cfg.dev_strategy,
                    LocalPolicyKey::WobSite => cfg.wob_site,
                    LocalPolicyKey::AppSite => cfg.app_site,
                }
        }
        Group::Reject | Group::Status => true,
    }
}

/// 规范 3.3：逐 code unit 折叠，ASCII 小写→大写。
fn fold_host(host: &str) -> String {
    host.chars()
        .map(|c| if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c })
        .collect()
}

/// 规范 3.4：`*` 匹配任意长度但不跨行的字符。
///
/// 本文所有模式都不含 `*`，所以实际走「全串相等」分支；保留 `*`
/// 是为了兼容未来模式。注意这里对 `*`/回溯做了简化（贪心找首个匹配），
/// 对无 `*` 的模式是严格等价的。
fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let (p, t) = if case_insensitive {
        (fold_host(pattern), fold_host(text))
    } else {
        (pattern.to_string(), text.to_string())
    };
    if !p.contains('*') {
        return p == t;
    }
    let segments: Vec<&str> = p.split('*').collect();
    let mut pos = 0usize;
    for (i, seg) in segments.iter().enumerate() {
        if i == 0 {
            if !t.starts_with(*seg) {
                return false;
            }
            pos = seg.len();
        } else if seg.is_empty() {
            continue;
        } else if let Some(off) = t[pos..].find(*seg) {
            let gap = &t[pos..pos + off];
            if gap.chars().any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')) {
                return false;
            }
            pos += off + seg.len();
        } else {
            return false;
        }
    }
    if p.ends_with('*') {
        true
    } else {
        pos == t.len()
    }
}

/// 按规范 3.2 匹配。返回第一个启用的命中动作，否则 Passthrough。
///
/// `admin` 是本机管理模式的瞬时状态：只有窗口打开时 #1/#2 才会命中。
pub fn match_route(host: &str, target: &str, cfg: &ProxyConfig, admin: &LocalAdmin) -> Action {
    if !cfg.mock.enabled {
        return Action::Passthrough;
    }
    let name = fold_host(host);
    // 只切第一个 '?'；没有 '?' 时是整个 target
    let path = match target.split_once('?') {
        Some((p, _)) => p,
        None => target,
    };
    for route in ROUTES {
        if !glob_match(route.host, &name, true) {
            continue;
        }
        if !glob_match(route.path, path, false) {
            continue;
        }
        if !enabled(route.group, &cfg.mock, admin) {
            continue;
        }
        return route.action;
    }
    Action::Passthrough
}

/// 从 target 里剥离查询串，用于日志（规范第 10 节：path 去掉查询串）。
pub fn path_of(target: &str) -> &str {
    match target.split_once('?') {
        Some((p, _)) => p,
        None => target,
    }
}

/// 日志里的 action 名（规范第 10 节）。
pub fn action_name(action: Action) -> &'static str {
    match action {
        Action::Mock(_) => "mock",
        Action::CheckCode(_) => "checkCode",
        Action::Reject => "reject",
        Action::Status => "networkStatus",
        Action::Passthrough => "passthrough",
    }
}

/// 把动作变成实际应答。Status 需要看方法，Reject 是固定 403。
pub fn action_reply(action: Action, method: &str) -> Option<MockReply> {
    match action {
        Action::Mock(reply) => Some(reply),
        Action::CheckCode(reply) => Some(reply),
        Action::Reject => Some(MockReply {
            code: 403,
            reason: "Forbidden",
            content_type: TEXT,
            body: FORBIDDEN,
        }),
        Action::Status => {
            if method == "GET" {
                Some(MockReply {
                    code: 200,
                    reason: "OK",
                    content_type: JSON_COMPACT,
                    body: DEVICE_STATUS,
                })
            } else {
                Some(MockReply {
                    code: 405,
                    reason: "Method Not Allowed",
                    content_type: TEXT,
                    body: METHOD_NOT_ALLOWED,
                })
            }
        }
        Action::Passthrough => None,
    }
}

// ── 应答写回（规范第 7 节） ────────────────────────────────────────────

fn carries_length(code: u16) -> bool {
    !(100..200).contains(&code) && code != 204
}

pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "",
    }
}

/// 渲染一条应答为完整 HTTP/1.1 字节流。
///
/// 规范 7：状态行/头按 ISO-8859-1（这里全是 ASCII），body 按原始字节；
/// HEAD / 1xx / 204 / 304 不写 body；`close` 决定 Connection: close。
pub fn render(reply: MockReply, method: &str, close: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", reply.code, reply.reason).into_bytes();
    if !reply.content_type.is_empty() {
        out.extend_from_slice(format!("Content-Type: {}\r\n", reply.content_type).as_bytes());
    }
    let carries = carries_length(reply.code);
    if carries && reply.code != 304 {
        out.extend_from_slice(format!("Content-Length: {}\r\n", reply.body.len()).as_bytes());
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if method != "HEAD" && carries && reply.code != 304 {
        out.extend_from_slice(reply.body);
    }
    out
}

/// 请求带 `Upgrade` 时的 502（规范第 8 节，路由之前判）。
pub fn upgrade_error(close: bool) -> Vec<u8> {
    render(
        MockReply {
            code: 502,
            reason: reason_phrase(502),
            content_type: TEXT,
            body: UPGRADE_ERROR,
        },
        "POST",
        close,
    )
}

/// 非法请求的 400。
pub fn bad_request(close: bool) -> Vec<u8> {
    render(
        MockReply {
            code: 400,
            reason: reason_phrase(400),
            content_type: TEXT,
            body: BAD_REQUEST,
        },
        "POST",
        close,
    )
}

/// CONNECT 隧道里收到非 CONNECT 请求：405，只有 Allow + Content-Length: 0。
pub fn connect_only_error(close: bool) -> Vec<u8> {
    let mut out = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n".to_vec();
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// handler 异常：500，无 Content-Type，只有 Content-Length: 0。
pub fn handler_error(close: bool) -> Vec<u8> {
    render(
        MockReply {
            code: 500,
            reason: reason_phrase(500),
            content_type: "",
            body: b"",
        },
        "POST",
        close,
    )
}

// ── 单元测试 ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ProxyConfig {
        ProxyConfig::default()
    }

    /// 测试用：默认「窗口关闭」的 admin，包装 match_route 少传一个参数。
    fn mr(host: &str, target: &str, c: &ProxyConfig) -> Action {
        match_route(host, target, c, &LocalAdmin::default())
    }

    #[test]
    fn constant_bytes_exact() {
        assert_eq!(MDM_OK.len(), 77);
        assert_eq!(BIGDATA_OK.len(), 35);
        assert_eq!(FORBIDDEN.len(), 9);
        assert_eq!(DEVICE_STATUS.len(), 47);
        assert_eq!(METHOD_NOT_ALLOWED.len(), 18);
        assert_eq!(UPGRADE_ERROR.len(), 37);
    }

    #[test]
    fn assets_compiled_and_exact_size() {
        assert_eq!(ASSET_TEAMANAGE.len(), 216);
        assert_eq!(ASSET_USER.len(), 7971);
        assert_eq!(ASSET_DEV.len(), 4353);
        assert_eq!(ASSET_WOB.len(), 32679);
        assert_eq!(ASSET_APPSITE.len(), 13225);
        // 五个文件都是单行 JSON，最后一字节是 '}'
        for a in [ASSET_TEAMANAGE, ASSET_USER, ASSET_DEV, ASSET_WOB, ASSET_APPSITE] {
            assert_eq!(*a.last().unwrap(), b'}');
        }
    }

    #[test]
    fn fold_host_ascii_only() {
        assert_eq!(fold_host("API.ChangYan.COM"), "API.CHANGYAN.COM");
        assert_eq!(fold_host("api.changyan.com"), "API.CHANGYAN.COM");
    }

    #[test]
    fn match_query_stripped() {
        let c = cfg();
        assert_eq!(
            mr(NETWORK_HOST, MDM_APP_LIST_PATH, &c),
            Action::Reject
        );
        assert_eq!(
            mr(NETWORK_HOST, "/mdm/dev/queryApplicationByConditionV7?app=1&page=0", &c),
            Action::Reject
        );
    }

    #[test]
    fn match_path_case_sensitive_host_case_insensitive() {
        let c = cfg();
        assert_eq!(
            mr("API.CHANGYAN.COM", "/mdm/getUserStrategyListV4", &c),
            mr(NETWORK_HOST, "/mdm/getUserStrategyListV4", &c)
        );
        assert_ne!(mr(NETWORK_HOST, "/MDM/getUserStrategyListV4", &c), Action::Mock(
            MockReply { code: 200, reason: "OK", content_type: JSON_COMPACT, body: ASSET_USER }
        ));
    }

    #[test]
    fn local_admin_window() {
        let c = cfg();
        let admin = LocalAdmin::default();

        // 未激活：#1/#2 完全不匹配（passthrough）
        assert_eq!(match_route(NETWORK_HOST, "/mdm/sendMessageV3", &c, &admin), Action::Passthrough);
        assert_eq!(match_route(NETWORK_HOST, "/mdm/checkCodeV3", &c, &admin), Action::Passthrough);

        // 激活后：#1 → mock，#2 → checkCode
        admin.activate();
        assert!(admin.is_active());
        let a1 = match_route(NETWORK_HOST, "/mdm/sendMessageV3", &c, &admin);
        assert!(matches!(a1, Action::Mock(_)), "{a1:?}");
        let a2 = match_route(NETWORK_HOST, "/mdm/checkCodeV3", &c, &admin);
        assert!(matches!(a2, Action::CheckCode(_)), "{a2:?}");

        // checkCode 的副作用（关窗）在 server.rs 里做；这里模拟它
        admin.on_check_served();
        assert!(!admin.is_active());
        assert_eq!(match_route(NETWORK_HOST, "/mdm/sendMessageV3", &c, &admin), Action::Passthrough);

        // 重复 activate 重置计时；剩余时间应接近 300 秒
        admin.activate();
        assert!(admin.remaining_secs() <= 300);
        assert!(admin.remaining_secs() > 298);
    }

    #[test]
    fn match_full_string_only() {
        let c = cfg();
        assert_eq!(mr(NETWORK_HOST, "/mdm/sendMessageV3", &c), Action::Passthrough);
        assert_eq!(mr(NETWORK_HOST, "/mdm/getUserStrategyListV4/extra", &c), Action::Passthrough);
        assert_eq!(mr("api.changyan.com.evil", "/mdm/getUserStrategyListV4", &c), Action::Passthrough);
        assert_eq!(mr("dcp.changyan.com", "/mdm/sendMessageV3", &c), Action::Passthrough);
        assert_eq!(mr("example.com", "/mdm/getUserStrategyListV4", &c), Action::Passthrough);
        assert_eq!(mr(NETWORK_HOST, "/mdm/other", &c), Action::Passthrough);
    }

    #[test]
    fn toggles() {
        let mut c = cfg();
        // telemetry 关：#3/#4/#14 passthrough，其余不变
        c.mock.block_telemetry = false;
        assert_eq!(mr(NETWORK_HOST, "/mdm/dev/insertViolationRecord", &c), Action::Passthrough);
        assert_eq!(mr(NETWORK_HOST, "/mdm/uploadViolationV4", &c), Action::Passthrough);
        assert_eq!(mr(DCP_HOST, "/dcp-upload/upload", &c), Action::Passthrough);
        assert_eq!(mr(NETWORK_HOST, MDM_APP_LIST_PATH, &c), Action::Reject);

        // useLocalPolicy 关：#9–#13 全 passthrough
        c = cfg();
        c.mock.use_local_policy = false;
        for p in [
            "/mdm/teaManage/getTeaManageData",
            "/mdm/getUserStrategyListV4",
            "/mdm/getDevStrategyListV4",
            "/mdm/site/getLatestWOBSiteListV6",
            "/mdm/site/getAppSiteV1",
        ] {
            assert_eq!(mr(NETWORK_HOST, p, &c), Action::Passthrough, "{p}");
        }

        // 单个子开关关：只影响对应端点
        c = cfg();
        c.mock.tea_manage = false;
        assert_eq!(mr(NETWORK_HOST, "/mdm/teaManage/getTeaManageData", &c), Action::Passthrough);
        assert_ne!(mr(NETWORK_HOST, "/mdm/getUserStrategyListV4", &c), Action::Passthrough);

        // mock 总开关关：全部 passthrough（含 #5/#15）
        c = cfg();
        c.mock.enabled = false;
        assert_eq!(mr(NETWORK_HOST, MDM_APP_LIST_PATH, &c), Action::Passthrough);
        assert_eq!(mr(NETWORK_HOST, "/edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status", &c), Action::Passthrough);
    }

    #[test]
    fn status_method_check() {
        let a = action_reply(
            mr(NETWORK_HOST, "/edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status", &cfg()),
            "GET",
        ).unwrap();
        assert_eq!(a.code, 200);
        assert_eq!(a.body, DEVICE_STATUS);
        let a = action_reply(
            mr(NETWORK_HOST, "/edeb7378-8a9a-4d61-9ab3-569b84d9d37b/status", &cfg()),
            "POST",
        ).unwrap();
        assert_eq!(a.code, 405);
        assert_eq!(a.body, METHOD_NOT_ALLOWED);
    }

    #[test]
    fn reject_ignores_method() {
        for m in ["GET", "POST", "PUT", "DELETE"] {
            let a = action_reply(mr(NETWORK_HOST, MDM_APP_LIST_PATH, &cfg()), m).unwrap();
            assert_eq!(a.code, 403);
            assert_eq!(a.body, FORBIDDEN);
        }
    }

    #[test]
    fn render_shapes() {
        let reply = MockReply { code: 200, reason: "OK", content_type: JSON, body: MDM_OK };
        let bytes = render(reply, "POST", false);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains(&format!("Content-Length: {}\r\n", MDM_OK.len())));
        assert!(!s.contains("Connection: close"));
        // 有 body：头以 \r\n\r\n 分隔，后面紧跟 body
        assert!(s.contains("\r\n\r\n"));
        assert!(s.ends_with("\"status\":\"200\"}"));

        // HEAD 不写 body
        let head = render(reply, "HEAD", true);
        let s = String::from_utf8_lossy(&head);
        assert!(s.contains("Connection: close\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
        assert!(!s.contains("ResultModel"));
    }

    #[test]
    fn error_shapes() {
        let bytes = upgrade_error(true);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        assert!(s.contains("Content-Length: 37"));
        assert!(s.contains("Bad Gateway: Upgrade is not supported"));

        let bytes = connect_only_error(false);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n"));
        assert!(!s.contains("Content-Type"));

        let bytes = handler_error(false);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.starts_with("HTTP/1.1 500 Internal Server Error\r\n"));
        assert!(s.contains("Content-Length: 0"));
        assert!(!s.contains("Content-Type"));
    }
}
