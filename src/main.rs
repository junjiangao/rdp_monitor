mod config;
mod diagnostics;
mod event_log;
mod logger;
mod monitor;
mod net_check;
mod rdp_sessions;
mod rdp_status;
mod service;

use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "rdp_monitor", about = "Remote Desktop Monitor Service")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 安装并注册 Windows 服务
    Install,
    /// 卸载 Windows 服务
    Uninstall,
    /// 前台运行（调试用）
    Run,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // 加载配置
    let config = Arc::new(config::Config::load()?);

    match &cli.command {
        Some(Commands::Install) => {
            service::install_service(&config)?;
        }
        Some(Commands::Uninstall) => {
            service::uninstall_service(&config)?;
        }
        Some(Commands::Run) => {
            service::run_foreground(config)?;
        }
        None => {
            // 由 SCM 启动，进入服务模式
            service::run_as_service(config)?;
        }
    }

    Ok(())
}
