use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use anyhow::Result;
use chrono::{DateTime, Utc};
use windows::core::PWSTR;
use windows::Win32::System::RemoteDesktop::*;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u32,
    pub state: SessionState,
    pub protocol_confirmed: bool,
    pub locked: Option<bool>,
    pub logon: Option<DateTime<Utc>>,
    pub connected: Option<DateTime<Utc>>,
    pub station: Option<String>,
    pub user: Option<String>,
    pub domain: Option<String>,
    pub client: Option<String>,
    pub client_ip: Option<IpAddr>,
}

impl fmt::Display for SessionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session={} state={} rdp_confirmed={} locked={:?} logon={:?} connected={:?} station={:?} user={:?} domain={:?} client={:?} reported_client_ip={:?}",
            self.id, self.state, self.protocol_confirmed, self.locked, self.logon, self.connected,
            self.station, self.user, self.domain, self.client, self.client_ip)
    }
}

impl SessionInfo {
    pub fn keep_disconnect_metadata(&mut self, previous: &Self) {
        if self.logon.is_some() && previous.logon.is_some() && self.logon != previous.logon {
            return;
        }
        if matches!(
            self.state,
            SessionState::Disconnected | SessionState::Reset | SessionState::Down
        ) {
            self.protocol_confirmed |= previous.protocol_confirmed;
            self.logon = self.logon.or(previous.logon);
            self.connected = self.connected.or(previous.connected);
            self.user = self.user.take().or_else(|| previous.user.clone());
            self.domain = self.domain.take().or_else(|| previous.domain.clone());
            self.client = self.client.take().or_else(|| previous.client.clone());
            self.client_ip = self.client_ip.or(previous.client_ip);
        }
    }
}

pub fn current_sessions() -> Result<Vec<SessionInfo>> {
    let mut sessions = ptr::null_mut();
    let mut count = 0;
    unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut count)? };
    let _buffer = WtsBuffer(sessions.cast());
    if sessions.is_null() || count == 0 {
        return Ok(Vec::new());
    }
    let sessions = unsafe { std::slice::from_raw_parts(sessions, count as usize) };
    let mut remote = sessions
        .iter()
        .filter_map(|session| {
            let id = session.SessionId;
            let state = SessionState::from(session.State);
            if id == 0 || state == SessionState::Listen || id == u32::MAX {
                return None;
            }
            let station = (!session.pWinStationName.is_null())
                .then(|| unsafe { session.pWinStationName.to_string() }.ok())
                .flatten()
                .filter(|value| !value.is_empty());
            let protocol = query(id, WTSClientProtocolType).and_then(|(buffer, bytes)| {
                (bytes >= size_of::<u16>())
                    .then(|| unsafe { buffer.0.cast::<u16>().read_unaligned() })
            });
            let rdp_station = station
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().starts_with("rdp-"));
            let protocol_confirmed = protocol == Some(2) || rdp_station;
            let user = query_string(id, WTSUserName);
            let possible_disconnected_rdp = state == SessionState::Disconnected
                && station.is_none()
                && user.is_some()
                && matches!(protocol, None | Some(0));
            if !protocol_confirmed && !possible_disconnected_rdp {
                return None;
            }
            let details = session_details(id);
            Some(SessionInfo {
                id,
                state,
                station,
                user,
                protocol_confirmed,
                logon: details
                    .as_ref()
                    .and_then(|details| filetime(details.LogonTime)),
                connected: details
                    .as_ref()
                    .and_then(|details| filetime(details.ConnectTime)),
                locked: details.and_then(|details| match details.SessionFlags as u32 {
                    WTS_SESSIONSTATE_LOCK => Some(true),
                    WTS_SESSIONSTATE_UNLOCK => Some(false),
                    _ => None,
                }),
                domain: query_string(id, WTSDomainName),
                client: query_string(id, WTSClientName),
                client_ip: query_client_ip(id),
            })
        })
        .collect::<Vec<_>>();
    remote.sort_by_key(|session| session.id);
    Ok(remote)
}

struct WtsBuffer(*mut std::ffi::c_void);

impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WTSFreeMemory(self.0) };
        }
    }
}

fn query(id: u32, class: WTS_INFO_CLASS) -> Option<(WtsBuffer, usize)> {
    let mut buffer = PWSTR::null();
    let mut size = 0;
    unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, id, class, &mut buffer, &mut size)
    }
    .ok()?;
    let buffer = WtsBuffer(buffer.0.cast());
    (!buffer.0.is_null()).then_some((buffer, size as usize))
}

fn query_string(id: u32, class: WTS_INFO_CLASS) -> Option<String> {
    let (buffer, size) = query(id, class)?;
    let text = unsafe { std::slice::from_raw_parts(buffer.0.cast::<u16>(), size / 2) };
    let text = text.split(|&unit| unit == 0).next()?;
    (!text.is_empty()).then(|| String::from_utf16_lossy(text))
}

fn query_client_ip(id: u32) -> Option<IpAddr> {
    let (buffer, bytes) = query(id, WTSClientAddress)?;
    if bytes < size_of::<WTS_CLIENT_ADDRESS>() {
        return None;
    }
    let address = unsafe { buffer.0.cast::<WTS_CLIENT_ADDRESS>().read_unaligned() };
    let ip = match address.AddressFamily {
        2 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&address.Address[2..6]).ok()?,
        )),
        23 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&address.Address[..16]).ok()?,
        )),
        _ => return None,
    }
    .to_canonical();
    (!ip.is_unspecified()).then_some(ip)
}

fn session_details(id: u32) -> Option<WTSINFOEX_LEVEL1_W> {
    let (buffer, size) = query(id, WTSSessionInfoEx)?;
    if size < size_of::<WTSINFOEXW>() {
        return None;
    }
    let info = unsafe { buffer.0.cast::<WTSINFOEXW>().read_unaligned() };
    (info.Level == 1).then(|| unsafe { info.Data.WTSInfoExLevel1 })
}

fn filetime(ticks: i64) -> Option<DateTime<Utc>> {
    if ticks <= 0 {
        return None;
    }
    const UNIX_EPOCH: i64 = 116_444_736_000_000_000;
    let ticks = ticks - UNIX_EPOCH;
    DateTime::from_timestamp(
        ticks.div_euclid(10_000_000),
        (ticks.rem_euclid(10_000_000) * 100) as u32,
    )
}
