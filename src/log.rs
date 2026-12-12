//! 日志：对齐原来 `logging.basicConfig` 的观感（`HH:MM:SS 级别  消息`）。
//!
//! 没有引入日志框架：这个程序只有两个二进制、一个全局级别开关，
//! 手写一个几十行的够用，也免得为一个 `info!` 拉一整套依赖。

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

/// 设置是否输出 debug 级日志（对应原来的 `-v`）。
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

fn stamp() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    let mut s = String::with_capacity(8);
    let _ = write!(
        s,
        "{:02}:{:02}:{:02}",
        now.hour(),
        now.minute(),
        now.second()
    );
    s
}

fn emit(level: &str, msg: &str) {
    // 对齐 `%(asctime)s %(levelname)-7s %(message)s`
    println!("{} {:<7} {}", stamp(), level, msg);
}

pub fn info(msg: impl AsRef<str>) {
    emit("INFO", msg.as_ref());
}

pub fn warn(msg: impl AsRef<str>) {
    emit("WARNING", msg.as_ref());
}

pub fn error(msg: impl AsRef<str>) {
    emit("ERROR", msg.as_ref());
}

pub fn debug(msg: impl AsRef<str>) {
    if verbose() {
        emit("DEBUG", msg.as_ref());
    }
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { $crate::log::info(format!($($arg)*)) };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => { $crate::log::warn(format!($($arg)*)) };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => { $crate::log::error(format!($($arg)*)) };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::log::verbose() { $crate::log::debug(format!($($arg)*)) }
    };
}
