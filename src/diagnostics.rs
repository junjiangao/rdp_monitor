//! 异常断连诊断引擎
//!
//! 当检测到 RDP 会话非正常断开时触发诊断流程：
//!
//! 1. 检查 TermService 服务当前状态
//! 2. 检查本地 3389 端口监听状态
//! 3. 解析断开原因码（reason code）
//! 4. 综合输出诊断结论

use anyhow::Result;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::AF_INET;

use crate::rdp_status::ServiceState;

/// 诊断结论 — 断连原因分类
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectCause {
    /// 正常注销 / 客户端主动断开
    #[allow(dead_code)]
    Normal,
    /// 远程桌面服务故障（TermService 异常）
    ServiceIssue(String),
    /// 网络或防火墙问题（3389 端口异常等）
    NetworkIssue(String),
    /// 客户端侧问题（超时、客户端崩溃等）
    ClientIssue(String),
    /// 未知原因
    Unknown(String),
}

impl std::fmt::Display for DisconnectCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Normal => write!(f, "正常断开"),
            Self::ServiceIssue(detail) => {
                write!(f, "远程桌面服务问题: {}", detail)
            }
            Self::NetworkIssue(detail) => {
                write!(f, "网络/防火墙问题: {}", detail)
            }
            Self::ClientIssue(detail) => {
                write!(f, "客户端侧问题: {}", detail)
            }
            Self::Unknown(detail) => write!(f, "未知原因: {}", detail),
        }
    }
}

/// 诊断引擎
pub struct DiagnosticEngine;

impl DiagnosticEngine {
    /// 执行完整诊断流程
    ///
    /// - `reason_code`: 事件日志中解析到的断开原因码（None 表示未知）
    /// - `service_state`: 当前 TermService 服务状态
    pub fn diagnose(
        reason_code: Option<u32>,
        service_state: Option<ServiceState>,
        rdp_port: u16,
    ) -> DisconnectCause {
        // 1. 检查服务状态
        if let Some(state) = service_state
            && state != ServiceState::Running
        {
            return DisconnectCause::ServiceIssue(format!(
                "TermService 当前状态为 {}，服务可能已停止或崩溃",
                state
            ));
        }

        // 2. 检查 RDP 端口
        match Self::check_rdp_port(rdp_port) {
            Ok(true) => {}
            Ok(false) => {
                return DisconnectCause::NetworkIssue(
                    "3389 端口未在监听状态，可能是服务未启动或被防火墙拦截".to_string(),
                );
            }
            Err(e) => {
                tracing::warn!("端口检查失败: {}", e);
            }
        }

        // 3. 解析 Reason Code
        if let Some(code) = reason_code {
            return Self::resolve_reason_code(code);
        }

        // 4. 无额外信息，综合判定
        DisconnectCause::ClientIssue("客户端主动断开或网络抖动（无法获取具体原因码）".to_string())
    }

    /// 解析 Windows RDP 断开原因码
    fn resolve_reason_code(code: u32) -> DisconnectCause {
        match code {
            0 => DisconnectCause::ClientIssue("客户端主动断开连接".to_string()),
            1 => DisconnectCause::ClientIssue("客户端空闲超时断开".to_string()),
            2 => DisconnectCause::ClientIssue("登录时间限制到期".to_string()),
            3 => DisconnectCause::ClientIssue("会话被新连接替换".to_string()),
            4 => DisconnectCause::ClientIssue("客户端网络超时断开".to_string()),
            5 => DisconnectCause::ClientIssue("客户端网络连接中断".to_string()),
            6..=100 => {
                if code >= 50 {
                    DisconnectCause::NetworkIssue(format!("网络连接异常 (reason={})", code))
                } else {
                    DisconnectCause::ClientIssue(format!("客户端断开 (reason={})", code))
                }
            }
            1001..=1100 => {
                DisconnectCause::ServiceIssue(format!("远程桌面服务内部错误 (reason={})", code))
            }
            _ => DisconnectCause::Unknown(format!("未识别的断开原因码 {}", code)),
        }
    }

    /// 检查指定端口是否处于 LISTEN 状态
    fn check_rdp_port(port: u16) -> Result<bool> {
        unsafe {
            let mut buf_size: u32 = 0;
            let _ = GetExtendedTcpTable(
                None,
                &mut buf_size as *mut u32,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );

            let mut buf = vec![0u8; buf_size as usize];
            let result = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut buf_size,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );

            // NO_ERROR = 0
            if result != 0 {
                return Ok(false);
            }

            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries;

            let rows = std::slice::from_raw_parts(
                &table.table as *const MIB_TCPROW_OWNER_PID,
                count as usize,
            );

            let target = port.to_be() as u32;
            for row in rows.iter().take(count as usize) {
                // dwState = 2 (MIB_TCP_STATE_LISTEN)
                if row.dwState == 2 && row.dwLocalPort == target {
                    return Ok(true);
                }
            }

            Ok(false)
        }
    }
}
