//! 主监控循环协调器
//!
//! 在一个线程中协调所有监控组件，按固定间隔执行轮询：
//! - TermService 状态轮询
//! - WTS 会话轮询
//! - 事件日志读取
//! - 异常断连诊断
//! - 每日日志清理

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::config::Config;
use crate::diagnostics::DiagnosticEngine;
use crate::event_log::RdpEventLogReader;
use crate::logger;
use crate::net_check;
use crate::rdp_sessions::{RdpSessionMonitor, SessionEvent};
use crate::rdp_status::RdpStatusMonitor;

/// 运行主监控循环
///
/// - `config`: 程序配置（Arc 共享）
/// - `shutdown_rx`: 停止信号接收端，收到消息或发送端断开时退出循环
pub fn run_monitor(config: &Arc<Config>, shutdown_rx: Receiver<()>) -> Result<()> {
    let poll_interval = Duration::from_secs(config.monitor.poll_interval_secs);
    let retention_days = config.logging.log_retention_days;
    let log_dir = config.log_dir_abs();

    let mut status_monitor = RdpStatusMonitor::new();
    let mut session_monitor = RdpSessionMonitor::new();
    let mut event_reader = RdpEventLogReader::new();

    // 启动时清理一次旧日志
    let _ = logger::cleanup_old_logs(&log_dir, retention_days);

    let mut last_cleanup = Instant::now();
    let one_day = Duration::from_secs(86400);

    tracing::info!(
        "Monitor loop started | interval={}s retention={}d",
        config.monitor.poll_interval_secs,
        retention_days,
    );

    loop {
        let cycle_start = Instant::now();

        // 1. 轮询 TermService 服务状态
        if let Err(e) = status_monitor.poll() {
            tracing::warn!("TermService poll failed: {}", e);
        }

        // 2. 轮询 WTS 会话
        match session_monitor.poll() {
            Ok(events) => {
                for event in &events {
                    match event {
                        SessionEvent::Connected(info) => {
                            tracing::info!("客户端连接: {}", info);
                        }
                        SessionEvent::Disconnected(info) => {
                            let service_state = status_monitor.last_state();
                            let cause = DiagnosticEngine::diagnose(
                                None,
                                service_state,
                                config.monitor.rdp_port,
                            );
                            tracing::warn!("客户端断开: {} 诊断={}", info, cause);

                            // 收集诊断快照（网络+资源+连接状态）
                            let client_ip = info.client_ip.as_deref();
                            let snapshot =
                                net_check::collect_snapshot(config.monitor.rdp_port, client_ip);
                            tracing::warn!("[诊断快照]\n{}", snapshot);
                        }
                        SessionEvent::StateChanged { .. } => {
                            tracing::info!("会话状态变化: {}", event);
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!("Session poll failed: {}", e);
            }
        }

        // 3. 读取事件日志
        match event_reader.poll() {
            Ok(events) => {
                for ev in &events {
                    match ev.event_id {
                        21 => {
                            tracing::info!(
                                "[日志] 会话登录 | id={:?} user={:?} ip={:?}",
                                ev.session_id,
                                ev.user_name,
                                ev.client_ip
                            );
                        }
                        23 => {
                            tracing::info!(
                                "[日志] 会话注销 | id={:?} user={:?}",
                                ev.session_id,
                                ev.user_name
                            );
                        }
                        24 => {
                            let service_state = status_monitor.last_state();
                            let cause = DiagnosticEngine::diagnose(
                                ev.reason_code,
                                service_state,
                                config.monitor.rdp_port,
                            );

                            let action =
                                matches!(cause, crate::diagnostics::DisconnectCause::Normal)
                                    .then_some("正常断开")
                                    .unwrap_or("异常断开");

                            // 标注 reason_code 是否有效，便于前场判断是否需要关注事件 40 的补充诊断
                            let reason_desc = ev
                                .reason_code
                                .map(|c| format!("reason={}", c))
                                .unwrap_or_else(|| "reason=未知(待事件40补充)".to_string());

                            tracing::warn!(
                                "[日志] 会话{} | id={:?} user={:?} {} 诊断={}",
                                action,
                                ev.session_id,
                                ev.user_name,
                                reason_desc,
                                cause,
                            );

                            // 异常断开时收集诊断快照
                            if action == "异常断开" {
                                let snapshot = net_check::collect_snapshot(
                                    config.monitor.rdp_port,
                                    ev.client_ip.as_deref(),
                                );
                                tracing::warn!("[诊断快照]\n{}", snapshot);
                            }
                        }
                        25 => {
                            tracing::info!(
                                "[日志] 会话重连 | id={:?} user={:?} ip={:?}",
                                ev.session_id,
                                ev.user_name,
                                ev.client_ip
                            );
                        }
                        1149 => {
                            tracing::info!(
                                "[日志] 用户认证 | user={:?} ip={:?}",
                                ev.user_name,
                                ev.client_ip
                            );
                        }
                        40 => {
                            // 事件 40 提供更可靠的断开原因码
                            // 当 reason_code 存在时触发诊断，补充事件 24 可能缺失的原因码信息
                            if let Some(code) = ev.reason_code {
                                let service_state = status_monitor.last_state();
                                let cause = DiagnosticEngine::diagnose(
                                    ev.reason_code,
                                    service_state,
                                    config.monitor.rdp_port,
                                );

                                tracing::warn!(
                                    "[日志] 断开原因码诊断 | id={:?} user={:?} reason={} 诊断={}",
                                    ev.session_id,
                                    ev.user_name,
                                    code,
                                    cause,
                                );

                                // 收集诊断快照
                                let snapshot = net_check::collect_snapshot(
                                    config.monitor.rdp_port,
                                    ev.client_ip.as_deref(),
                                );
                                tracing::warn!("[诊断快照]\n{}", snapshot);
                            } else {
                                tracing::info!(
                                    "[日志] 断开原因码 | id={:?} user={:?} reason={:?}",
                                    ev.session_id,
                                    ev.user_name,
                                    ev.reason_code
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(e) => {
                tracing::warn!("Event log poll failed: {}", e);
            }
        }

        // 4. 每日日志清理
        if last_cleanup.elapsed() >= one_day {
            let _ = logger::cleanup_old_logs(&log_dir, retention_days);
            last_cleanup = Instant::now();
        }

        // 等待到下一个轮询周期（通过 recv_timeout 实现可中断等待）
        let elapsed = cycle_start.elapsed();
        if elapsed < poll_interval {
            let remaining = poll_interval - elapsed;
            match shutdown_rx.recv_timeout(remaining) {
                Ok(()) => break,                              // 收到停止信号，退出循环
                Err(RecvTimeoutError::Timeout) => {}          // 超时，继续下一轮
                Err(RecvTimeoutError::Disconnected) => break, // 发送端断开，退出
            }
        }
    }

    tracing::info!("Monitor loop stopped");
    Ok(())
}
