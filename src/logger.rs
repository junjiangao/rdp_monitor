use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Local, TimeDelta};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

/// 本地时间格式化器 — 输出形如 "2026-06-28 15:30:00.123"
struct LocalTimer;

impl FormatTime for LocalTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", Local::now().format("%Y-%m-%d %H:%M:%S%.3f"))
    }
}

/// 初始化 tracing 日志系统
///
/// - 按天轮转（`tracing-appender`）
/// - 人类可读纯文本格式
/// - `WorkerGuard` 必须在程序生命周期内保持存活
pub fn init_logging(log_dir: &Path, log_level: &str) -> Result<WorkerGuard> {
    std::fs::create_dir_all(log_dir).context("Failed to create log directory")?;

    let file_appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("rdp_monitor")
        .filename_suffix("log")
        .build(log_dir)
        .context("Failed to create rolling file appender")?;

    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let env_filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_target(true)
        .with_level(true)
        .with_thread_ids(false)
        .with_thread_names(false)
        .with_file(false)
        .with_line_number(false)
        .with_timer(LocalTimer)
        .compact()
        .finish();

    tracing::subscriber::set_global_default(subscriber)
        .context("Failed to set global tracing subscriber")?;

    tracing::info!(
        "Logging initialized | dir={:?} level={}",
        log_dir,
        log_level
    );

    Ok(guard)
}

/// 清理超过保留天数的历史日志文件
///
/// 使用文件修改时间判断，日志清理标记 `CLEANUP_FLAG` 用于协调整合层
/// （只在启动时和每天定期触发，避免频繁 I/O）。
pub fn cleanup_old_logs(log_dir: &Path, retention_days: u32) -> Result<()> {
    let now = Local::now().naive_local();
    let cutoff = now - TimeDelta::days(retention_days as i64);

    let entries = std::fs::read_dir(log_dir).context("Failed to read log directory")?;

    let mut cleaned = 0u32;
    for entry in entries.flatten() {
        let path = entry.path();

        // 只处理 .log 文件
        if path.extension().and_then(|s| s.to_str()) != Some("log") {
            continue;
        }

        // 保留当前正在写入的文件（名称无日期后缀）
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "rdp_monitor.log" {
            continue;
        }

        match std::fs::metadata(&path) {
            Ok(meta) => match meta.modified() {
                Ok(modified) => {
                    let duration = modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default();
                    if let Some(file_date) = DateTime::from_timestamp(duration.as_secs() as i64, 0)
                    {
                        let file_date = file_date.naive_local();
                        if file_date < cutoff && std::fs::remove_file(&path).is_ok() {
                            cleaned += 1;
                        }
                    }
                }
                Err(_) => continue,
            },
            Err(_) => continue,
        }
    }

    if cleaned > 0 {
        tracing::info!(
            "Cleaned up {} old log file(s) (retention={}d)",
            cleaned,
            retention_days
        );
    }

    Ok(())
}
