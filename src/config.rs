use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 全局配置
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub monitor: MonitorConfig,
    pub logging: LoggingConfig,
    pub service: ServiceConfig,
}

/// 监控相关配置
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MonitorConfig {
    /// 各轮询器的主循环间隔（秒），用于 TermService 状态和 WTS 会话轮询
    pub poll_interval_secs: u64,
    /// RDP 服务端口
    pub rdp_port: u16,
}

/// 日志相关配置
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoggingConfig {
    /// 日志目录（相对路径相对于可执行文件目录）
    pub log_dir: String,
    /// 日志保留天数
    pub log_retention_days: u32,
    /// 日志级别（trace/debug/info/warn/error）
    pub log_level: String,
}

/// Windows 服务相关配置
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceConfig {
    /// SCM 服务名称（内部标识）
    pub service_name: String,
    /// SCM 服务显示名称
    pub service_display_name: String,
    /// SCM 服务描述
    pub service_description: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            monitor: MonitorConfig {
                poll_interval_secs: 10,
                rdp_port: 3389,
            },
            logging: LoggingConfig {
                log_dir: "logs".to_string(),
                log_retention_days: 30,
                log_level: "info".to_string(),
            },
            service: ServiceConfig {
                service_name: "RdpMonitor".to_string(),
                service_display_name: "Remote Desktop Monitor Service".to_string(),
                service_description: "Monitors RDP client connections, disconnections, and \
                    service status on the local host."
                    .to_string(),
            },
        }
    }
}

impl Config {
    /// 返回可执行文件同目录下的 config.toml 路径
    pub fn config_path() -> Result<PathBuf> {
        let exe_dir = std::env::current_exe()
            .context("Failed to get executable path")?
            .parent()
            .context("Failed to get executable directory")?
            .to_path_buf();
        Ok(exe_dir.join("config.toml"))
    }

    /// 加载配置。若配置文件不存在则生成默认配置并返回。
    pub fn load() -> Result<Self> {
        let path = Self::config_path()?;
        if path.exists() {
            let content =
                std::fs::read_to_string(&path).context(format!("Failed to read {:?}", path))?;
            let config: Config =
                toml::from_str(&content).context(format!("Failed to parse {:?}", path))?;
            Ok(config)
        } else {
            let config = Config::default();
            config.save(&path)?;
            eprintln!("Default configuration created at: {:?}", path);
            Ok(config)
        }
    }

    /// 写入配置文件
    pub fn save(&self, path: &Path) -> Result<()> {
        let content = toml::to_string_pretty(self).context("Failed to serialize configuration")?;
        std::fs::write(path, content).context(format!("Failed to write {:?}", path))?;
        Ok(())
    }

    /// 返回日志目录的绝对路径
    pub fn log_dir_abs(&self) -> PathBuf {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let log_path = PathBuf::from(&self.logging.log_dir);
        if log_path.is_relative() {
            exe_dir.join(log_path)
        } else {
            log_path
        }
    }
}
