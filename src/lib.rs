//! SNI 分流代理：按 ClientHello 里的 SNI 决定一条 TLS 连接怎么走。
//!
//! 模块划分对应原来的 proxy.py / dns.py：
//! * [`hello`]   —— ClientHello 增量重组与 SNI 解析
//! * [`cert`]    —— CA 加载、按 SNI 现签叶子证书、缓存
//! * [`http`]    —— 请求/响应头解析、分块编解码、头改写、CORS、本地应答
//! * [`origin`]  —— 源站、路径路由、跳板页
//! * [`record`]  —— 请求响应落盘
//! * [`server`]  —— 连接处理主流程、隧道、反代
//! * [`dns`]     —— DNS 劫持服务

pub mod cert;
pub mod config;
pub mod dns;
pub mod hello;
pub mod http;
pub mod localip;
pub mod log;
pub mod mock;
pub mod net;
pub mod origin;
pub mod record;
pub mod server;
pub mod tls;

/// 让中文日志在 Windows 控制台不乱码。
///
/// 不做这一步，控制台默认 GBK，中文输出会变成乱码。
pub fn setup_console() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
        // 65001 = UTF-8
        unsafe {
            SetConsoleOutputCP(65001);
            SetConsoleCP(65001);
        }
    }
}
