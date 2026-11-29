use std::path::Path;

use anyhow::{Context, Result};
use chrono::{NaiveDate, TimeDelta, Utc};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::EnvFilter;

/// UTC format matches Windows event timestamps and file rotation.
struct UtcTimer;

impl FormatTime for UtcTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"))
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

    let (non_blocking, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(false)
        .finish(file_appender);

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
        .with_timer(UtcTimer)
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

/// Remove only old files named by this appender. A retention of zero disables cleanup.
pub fn cleanup_old_logs(log_dir: &Path, retention_days: u32) -> Result<()> {
    if retention_days == 0 {
        return Ok(());
    }
    let today = Utc::now().date_naive();
    let Some(cutoff) = today.checked_sub_signed(TimeDelta::days(retention_days.into())) else {
        return Ok(());
    };

    for entry in std::fs::read_dir(log_dir).context("Failed to read log directory")? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .and_then(log_date)
            .is_some_and(|date| date < cutoff)
        {
            if let Err(error) = std::fs::remove_file(entry.path()) {
                tracing::warn!(path = ?entry.path(), %error, "log_retention_remove_failed");
            }
        }
    }
    Ok(())
}

fn log_date(name: &str) -> Option<NaiveDate> {
    let date = name.strip_prefix("rdp_monitor.")?.strip_suffix(".log")?;
    if date.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_only_recognizes_monitor_daily_logs() {
        assert_eq!(
            log_date("rdp_monitor.2026-06-28.log"),
            NaiveDate::from_ymd_opt(2026, 6, 28)
        );
        assert_eq!(log_date("other.2026-06-28.log"), None);
        assert_eq!(log_date("rdp_monitor.log"), None);
        assert_eq!(log_date("rdp_monitor.2026-06-28.log.bak"), None);
    }
}
