//! `dns` 二进制入口：DNS 劫持服务。

use std::process::ExitCode;

use native_proxy::config::{parse_dns_args, DNS_HELP};
use native_proxy::{log_error, setup_console};

fn main() -> ExitCode {
    setup_console();
    let argv: Vec<String> = std::env::args().skip(1).collect();

    let cfg = match parse_dns_args(&argv) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            println!("{DNS_HELP}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            log_error!("{e}");
            eprintln!("\n用 --help 看可用参数。");
            return ExitCode::from(2);
        }
    };

    let port = cfg.listen_port;
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            log_error!("无法创建运行时：{e}");
            return ExitCode::from(1);
        }
    };

    match rt.block_on(native_proxy::dns::serve(cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // serve 里已经把常见原因翻译成可操作提示了，这里直接打出来。
            // 只补一条：权限问题单独提一句，因为它最容易误判成程序 bug。
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                log_error!("端口 {port} 需要管理员/root 权限");
            }
            log_error!("无法监听：{e}");
            ExitCode::from(1)
        }
    }
}
