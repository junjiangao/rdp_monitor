use std::fmt;
use std::mem;

use anyhow::Result;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::RemoteDesktop::*;
use windows::core::PWSTR;

/// 终端服务会话连接状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Connected,
    ConnectQuery,
    Shadow,
    Disconnected,
    Idle,
    Listen,
    Reset,
    Down,
    Init,
    Unknown(i32),
}

impl From<WTS_CONNECTSTATE_CLASS> for SessionState {
    fn from(v: WTS_CONNECTSTATE_CLASS) -> Self {
        if v == WTSActive {
            Self::Active
        } else if v == WTSConnected {
            Self::Connected
        } else if v == WTSConnectQuery {
            Self::ConnectQuery
        } else if v == WTSShadow {
            Self::Shadow
        } else if v == WTSDisconnected {
            Self::Disconnected
        } else if v == WTSIdle {
            Self::Idle
        } else if v == WTSListen {
            Self::Listen
        } else if v == WTSReset {
            Self::Reset
        } else if v == WTSDown {
            Self::Down
        } else if v == WTSInit {
            Self::Init
        } else {
            Self::Unknown(v.0)
        }
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "Active"),
            Self::Connected => write!(f, "Connected"),
            Self::ConnectQuery => write!(f, "ConnectQuery"),
            Self::Shadow => write!(f, "Shadow"),
            Self::Disconnected => write!(f, "Disconnected"),
            Self::Idle => write!(f, "Idle"),
            Self::Listen => write!(f, "Listen"),
            Self::Reset => write!(f, "Reset"),
            Self::Down => write!(f, "Down"),
            Self::Init => write!(f, "Init"),
            Self::Unknown(code) => write!(f, "Unknown({code})"),
        }
    }
}

/// 终端服务会话信息
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: u32,
    pub state: SessionState,
    pub user_name: Option<String>,
    pub client_name: Option<String>,
    pub client_ip: Option<String>,
}

impl fmt::Display for SessionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Session[{}] state={}", self.session_id, self.state)?;
        if let Some(ref name) = self.user_name {
            write!(f, " user=\"{}\"", name)?;
        }
        if let Some(ref ip) = self.client_ip {
            write!(f, " ip={}", ip)?;
        }
        if let Some(ref client) = self.client_name {
            write!(f, " client=\"{}\"", client)?;
        }
        Ok(())
    }
}

/// WTS 会话快照
#[derive(Debug, Clone)]
pub struct SessionSnapshot {
    pub sessions: Vec<SessionInfo>,
}

impl SessionSnapshot {
    pub fn new(sessions: Vec<SessionInfo>) -> Self {
        Self { sessions }
    }

    /// 返回当前快照与上一轮快照之间的差异事件
    pub fn diff(&self, other: &SessionSnapshot) -> Vec<SessionEvent> {
        use std::collections::HashMap;

        let current_map: HashMap<u32, &SessionInfo> =
            self.sessions.iter().map(|s| (s.session_id, s)).collect();
        let prev_map: HashMap<u32, &SessionInfo> =
            other.sessions.iter().map(|s| (s.session_id, s)).collect();

        let mut events = Vec::new();

        // 新出现的会话
        for (&id, &info) in current_map.iter() {
            if !prev_map.contains_key(&id) {
                events.push(SessionEvent::Connected(info.clone()));
            }
        }

        // 消失的会话
        for (&id, &info) in prev_map.iter() {
            if !current_map.contains_key(&id) {
                events.push(SessionEvent::Disconnected(info.clone()));
            }
        }

        // 状态变化的会话
        for (&id, &cur_info) in current_map.iter() {
            if let Some(&prev_info) = prev_map.get(&id)
                && cur_info.state != prev_info.state
            {
                events.push(SessionEvent::StateChanged {
                    session_id: id,
                    from: prev_info.clone(),
                    to: cur_info.clone(),
                });
            }
        }

        events
    }
}

/// 会话变化事件
#[derive(Debug, Clone)]
pub enum SessionEvent {
    Connected(SessionInfo),
    Disconnected(SessionInfo),
    StateChanged {
        session_id: u32,
        from: SessionInfo,
        to: SessionInfo,
    },
}

impl fmt::Display for SessionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected(info) => write!(f, "Connected {}", info),
            Self::Disconnected(info) => write!(f, "Disconnected {}", info),
            Self::StateChanged {
                session_id,
                from,
                to,
            } => {
                write!(
                    f,
                    "StateChange Session[{}] {} -> {}",
                    session_id, from.state, to.state
                )
            }
        }
    }
}

/// WTS 会话轮询器
pub struct RdpSessionMonitor {
    last_snapshot: Option<SessionSnapshot>,
}

impl RdpSessionMonitor {
    pub fn new() -> Self {
        Self {
            last_snapshot: None,
        }
    }

    /// 获取当前所有会话的快照
    pub fn current_snapshot() -> Result<SessionSnapshot> {
        unsafe {
            let mut pp_session_info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
            let mut p_count: u32 = 0;

            let handle = WTS_CURRENT_SERVER_HANDLE;

            WTSEnumerateSessionsW(handle, 0, 1, &mut pp_session_info, &mut p_count)?;

            let sessions_raw = std::slice::from_raw_parts(pp_session_info, p_count as usize);
            let mut sessions = Vec::with_capacity(p_count as usize);

            for raw in sessions_raw {
                let session_id = raw.SessionId;
                let state: SessionState = raw.State.into();

                let user_name = query_session_string(handle, session_id, WTSUserName);
                let client_name = query_session_string(handle, session_id, WTSClientName);
                let client_ip = query_client_ip(handle, session_id);

                sessions.push(SessionInfo {
                    session_id,
                    state,
                    user_name,
                    client_name,
                    client_ip,
                });
            }

            WTSFreeMemory(pp_session_info as *mut _);
            Ok(SessionSnapshot::new(sessions))
        }
    }

    /// 执行一次轮询，返回检测到的会话变化事件列表
    pub fn poll(&mut self) -> Result<Vec<SessionEvent>> {
        let snapshot = Self::current_snapshot()?;
        let events = match &self.last_snapshot {
            Some(prev) => snapshot.diff(prev),
            None => Vec::new(),
        };
        self.last_snapshot = Some(snapshot);
        Ok(events)
    }

    #[allow(dead_code)]
    pub fn last_snapshot(&self) -> Option<&SessionSnapshot> {
        self.last_snapshot.as_ref()
    }
}

/// 查询会话的指定信息字段（字符串类型）
unsafe fn query_session_string(
    handle: HANDLE,
    session_id: u32,
    info_class: WTS_INFO_CLASS,
) -> Option<String> {
    let mut buffer = PWSTR::null();
    let mut bytes_returned: u32 = 0;

    let result = unsafe {
        WTSQuerySessionInformationW(
            handle,
            session_id,
            info_class,
            &mut buffer,
            &mut bytes_returned,
        )
    };

    if result.is_err() || buffer.is_null() || bytes_returned == 0 {
        return None;
    }

    let len = (bytes_returned / 2) as usize;
    let slice = unsafe { std::slice::from_raw_parts(buffer.0, len) };
    let actual_len = slice.iter().position(|&c| c == 0).unwrap_or(len);
    let s = String::from_utf16_lossy(&slice[..actual_len]);

    unsafe { WTSFreeMemory(buffer.0 as *mut _) };
    if s.is_empty() { None } else { Some(s) }
}

/// 查询客户端 IP 地址（从 WTSClientAddress 结构体解析）
unsafe fn query_client_ip(handle: HANDLE, session_id: u32) -> Option<String> {
    let mut buffer = PWSTR::null();
    let mut bytes_returned: u32 = 0;

    let result = unsafe {
        WTSQuerySessionInformationW(
            handle,
            session_id,
            WTSClientAddress,
            &mut buffer,
            &mut bytes_returned,
        )
    };

    if result.is_err() || buffer.is_null() || bytes_returned == 0 {
        return None;
    }

    // WTSClientAddress 返回 WTS_CLIENT_ADDRESS 结构体
    let min_size = mem::size_of::<u32>() as u32 + 4;
    if bytes_returned < min_size {
        unsafe { WTSFreeMemory(buffer.0 as *mut _) };
        return None;
    }

    let buf = unsafe { std::slice::from_raw_parts(buffer.0 as *const u8, bytes_returned as usize) };
    let addr_family = u32::from_ne_bytes(buf[0..4].try_into().unwrap());

    // AF_INET = 2
    let result = if addr_family == 2 && buf.len() >= 10 {
        Some(format!("{}.{}.{}.{}", buf[6], buf[7], buf[8], buf[9]))
    } else {
        None
    };

    unsafe { WTSFreeMemory(buffer.0 as *mut _) };
    result
}
