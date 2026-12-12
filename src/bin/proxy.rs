//! `proxy` 二进制入口：SNI 分流代理。

use std::process::ExitCode;
use std::sync::Arc;

use native_proxy::config::{parse_proxy_args, PROXY_HELP};
use native_proxy::server::{self, State};
use native_proxy::{log_error, log_info, setup_console};

fn main() -> ExitCode {
    setup_console();
    let argv: Vec<String> = std::env::args().skip(1).collect();

    let cfg = match parse_proxy_args(&argv) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            println!("{PROXY_HELP}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            log_error!("{e}");
            eprintln!("\n用 --help 看可用参数。");
            return ExitCode::from(2);
        }
    };

    let state = match State::new(cfg) {
        Ok(s) => s,
        Err(e) => {
            log_error!("{e}");
            return ExitCode::from(1);
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            log_error!("无法创建运行时：{e}");
            return ExitCode::from(1);
        }
    };

    let result = rt.block_on(async move {
        let state: Arc<State> = state;
        // 可选的本机管理控制端口（只在 --admin-port 给定时启动）
        let admin_port = state.cfg.admin_port;
        let admin = state.local_admin.clone();
        tokio::select! {
            r = server::serve(state) => r,
            r = async {
                match admin_port {
                    Some(port) => server::serve_admin(port, admin).await,
                    None => std::future::pending().await,
                }
            } => r,
            _ = tokio::signal::ctrl_c() => {
                log_info!("已退出");
                Ok(())
            }
        }
    });

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log_error!("监听失败：{e}");
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                log_error!("端口需要管理员/root 权限");
            }
            ExitCode::from(1)
        }
    }
}
