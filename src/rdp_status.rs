use std::fmt;

/// TermService (Remote Desktop Services) 的运行状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Unknown(u32),
}

impl From<u32> for ServiceState {
    fn from(v: u32) -> Self {
        use windows::Win32::System::Services::*;
        match v {
            v if v == SERVICE_STOPPED.0 => Self::Stopped,
            v if v == SERVICE_START_PENDING.0 => Self::StartPending,
            v if v == SERVICE_STOP_PENDING.0 => Self::StopPending,
            v if v == SERVICE_RUNNING.0 => Self::Running,
            v if v == SERVICE_CONTINUE_PENDING.0 => Self::ContinuePending,
            v if v == SERVICE_PAUSE_PENDING.0 => Self::PausePending,
            v if v == SERVICE_PAUSED.0 => Self::Paused,
            _ => Self::Unknown(v),
        }
    }
}

impl fmt::Display for ServiceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => write!(f, "Stopped"),
            Self::StartPending => write!(f, "StartPending"),
            Self::StopPending => write!(f, "StopPending"),
            Self::Running => write!(f, "Running"),
            Self::ContinuePending => write!(f, "ContinuePending"),
            Self::PausePending => write!(f, "PausePending"),
            Self::Paused => write!(f, "Paused"),
            Self::Unknown(code) => write!(f, "Unknown(0x{code:08X})"),
        }
    }
}

/// TermService 服务状态轮询器
pub struct RdpStatusMonitor {
    name: String,
    last_state: Option<ServiceState>,
}

impl RdpStatusMonitor {
    pub fn new() -> Self {
        Self {
            name: "TermService".to_string(),
            last_state: None,
        }
    }

    /// 执行一次状态轮询，返回当前服务状态
    ///
    /// 如果状态相比上次发生变化则自动记录 `info` 日志。
    pub fn poll(&mut self) -> anyhow::Result<Option<ServiceState>> {
        use windows::Win32::System::Services::*;

        let scm_handle = unsafe {
            OpenSCManagerW(
                windows::core::PCWSTR::null(),
                windows::core::PCWSTR::null(),
                SC_MANAGER_CONNECT,
            )?
        };

        let svc_handle = unsafe {
            let name = windows::core::HSTRING::from(&self.name);
            OpenServiceW(scm_handle, &name, SERVICE_QUERY_STATUS)
        };

        match svc_handle {
            Ok(svc) => {
                let mut buf = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>() + 64];
                let mut needed = 0u32;

                let status = unsafe {
                    QueryServiceStatusEx(
                        svc,
                        SC_STATUS_PROCESS_INFO,
                        Some(&mut buf[..]),
                        &mut needed,
                    )
                };

                unsafe { CloseServiceHandle(svc)? };
                unsafe { CloseServiceHandle(scm_handle)? };
                status?;

                if needed as usize > buf.len() {
                    tracing::warn!("Service status buffer too small, needed={}", needed);
                    return Ok(None);
                }

                let svc_status = unsafe {
                    buf.as_ptr()
                        .cast::<SERVICE_STATUS_PROCESS>()
                        .read_unaligned()
                };

                let state_code = svc_status.dwCurrentState.0;
                let current: ServiceState = state_code.into();

                if self.last_state != Some(current) {
                    if let Some(prev) = self.last_state {
                        tracing::info!(previous = %prev, state = %current, pid = svc_status.dwProcessId,
                            win32_exit = svc_status.dwWin32ExitCode, service_exit = svc_status.dwServiceSpecificExitCode, "term_service_state_changed");
                    } else {
                        tracing::info!(state = %current, pid = svc_status.dwProcessId, "term_service_state_observed");
                    }
                    self.last_state = Some(current);
                }

                Ok(Some(current))
            }
            Err(e) => {
                unsafe { CloseServiceHandle(scm_handle)? };
                Err(e.into())
            }
        }
    }
}
