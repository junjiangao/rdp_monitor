//! Windows 事件日志读取模块
//!
//! 使用 Evt API（`EvtQuery` / `EvtNext`）以 pull 模式增量读取以下事件源的关键事件：
//!
//! - `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`
//!   - 21: 会话登录成功
//!   - 23: 会话注销
//!   - 24: 会话断开
//!   - 25: 会话重新连接
//!
//! - `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`
//!   - 1149: 用户认证成功（客户端连接）

use std::collections::HashMap;

use anyhow::{Context, Result};
use windows::Win32::System::EventLog::*;

/// 事件来源
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventSource {
    LocalSessionManager,
    RemoteConnectionManager,
}

impl EventSource {
    fn channel_path(self) -> &'static str {
        match self {
            Self::LocalSessionManager => {
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
            }
            Self::RemoteConnectionManager => {
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
            }
        }
    }
}

/// 解析后的 RDP 事件
#[derive(Debug, Clone)]
pub struct RdpEvent {
    pub event_id: u16,
    pub event_record_id: u64,
    #[allow(dead_code)]
    pub time_created: String,
    #[allow(dead_code)]
    pub source: EventSource,
    pub session_id: Option<u32>,
    pub user_name: Option<String>,
    pub client_ip: Option<String>,
    pub reason_code: Option<u32>,
}

/// 事件日志读取器
///
/// 使用 pull 模式定期拉取增量事件。每次查询后记录已读取的最大
/// `EventRecordID`，下次查询时跳过已读事件。
pub struct RdpEventLogReader {
    sources: Vec<EventSource>,
    last_record_ids: HashMap<EventSource, u64>,
}

impl RdpEventLogReader {
    /// 创建读取器，同时监听 LocalSessionManager 和 RemoteConnectionManager
    pub fn new() -> Self {
        Self {
            last_record_ids: HashMap::new(),
            sources: vec![
                EventSource::LocalSessionManager,
                EventSource::RemoteConnectionManager,
            ],
        }
    }

    /// 执行一次拉取，返回所有新增事件
    pub fn poll(&mut self) -> Result<Vec<RdpEvent>> {
        let mut all_events = Vec::new();

        // 复制 sources 列表避免借用冲突
        let sources = self.sources.clone();
        for source in &sources {
            let events = self.query_events(*source)?;
            all_events.extend(events);
        }

        Ok(all_events)
    }

    /// 查询指定事件源的增量事件
    fn query_events(&mut self, source: EventSource) -> Result<Vec<RdpEvent>> {
        let channel = source.channel_path();
        let last_id = self.last_record_ids.get(&source).copied().unwrap_or(0);

        let query_str = if last_id > 0 {
            format!("*[System[EventRecordID > {}]]", last_id)
        } else {
            // 首次查询：取最近 24 小时
            "*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]".to_string()
        };

        let h_channel = windows::core::HSTRING::from(channel);
        let h_query = windows::core::HSTRING::from(&query_str);

        let h_results = unsafe {
            EvtQuery(
                None,
                windows::core::PCWSTR::from_raw(h_channel.as_ptr()),
                windows::core::PCWSTR::from_raw(h_query.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
            )
        };
        let h_results = h_results.context("EvtQuery failed")?;

        let mut events = Vec::new();
        let batch_size = 32usize;
        let mut max_record_id = last_id;

        loop {
            let mut handles: Vec<isize> = vec![0; batch_size];
            let mut returned = 0u32;

            let ok = unsafe { EvtNext(h_results, &mut handles, 1000, 0, &mut returned) };

            // 没有更多事件或出错
            if ok.is_err() {
                break;
            }

            for handle_val in handles.iter().take(returned as usize) {
                let handle = EVT_HANDLE(*handle_val);
                match Self::parse_event(handle, source) {
                    Ok(Some(ev)) => {
                        if ev.event_record_id > max_record_id {
                            max_record_id = ev.event_record_id;
                        }
                        events.push(ev);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("Parse event failed from {:?}: {}", source, e);
                    }
                }
                unsafe {
                    let _ = EvtClose(handle);
                };
            }

            if returned < batch_size as u32 {
                break;
            }
        }

        unsafe {
            let _ = EvtClose(h_results);
        };

        if max_record_id > last_id {
            self.last_record_ids.insert(source, max_record_id);
        }

        Ok(events)
    }

    /// 解析单个事件句柄为 RdpEvent
    fn parse_event(handle: EVT_HANDLE, source: EventSource) -> Result<Option<RdpEvent>> {
        let xml = Self::render_event_xml(handle)?;
        if xml.is_empty() {
            return Ok(None);
        }

        let event_id = extract_tag_u16(&xml, "EventID").unwrap_or(0);
        let event_record_id = extract_tag_u64(&xml, "EventRecordID").unwrap_or(0);
        let time_created = extract_attribute(&xml, "TimeCreated", "SystemTime").unwrap_or_default();
        let session_id = extract_data(&xml, "SessionID").and_then(|s| s.parse::<u32>().ok());
        let user_name = extract_data(&xml, "User");
        let client_ip = extract_data(&xml, "Address");

        // Reason code 在断开事件（EventID 24）的 EventData 中
        let reason_code = extract_data(&xml, "Reason")
            .or_else(|| extract_data(&xml, "ReasonCode"))
            .and_then(|s| s.parse::<u32>().ok());

        Ok(Some(RdpEvent {
            event_id,
            event_record_id,
            time_created,
            source,
            session_id,
            user_name,
            client_ip,
            reason_code,
        }))
    }

    /// 将事件句柄渲染为 XML 字符串
    fn render_event_xml(handle: EVT_HANDLE) -> Result<String> {
        let mut buf_size: u32 = 2048;
        let mut buf: Vec<u16> = vec![0; buf_size as usize];
        let mut used: u32 = 0;

        loop {
            let ok = unsafe {
                EvtRender(
                    None,
                    handle,
                    EvtRenderEventXml.0,
                    buf_size * 2,
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut used,
                    std::ptr::null_mut(),
                )
            };

            if ok.is_ok() {
                let len = (used / 2) as usize;
                if len == 0 {
                    return Ok(String::new());
                }
                let s = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
                return Ok(s);
            }

            let err = windows::core::Error::from_win32();
            // ERROR_INSUFFICIENT_BUFFER
            if err.code().0 == 122 {
                buf_size = used / 2 + 512;
                buf.resize(buf_size as usize, 0);
                continue;
            }
            return Err(err.into());
        }
    }
}

// ---- XML 简易解析工具 ----

fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)?;
    let value_start = start + open.len();
    let end = xml[value_start..].find(&close)?;
    Some(&xml[value_start..value_start + end])
}

fn extract_tag_u16(xml: &str, tag: &str) -> Option<u16> {
    extract_tag_text(xml, tag)?.parse().ok()
}

fn extract_tag_u64(xml: &str, tag: &str) -> Option<u64> {
    extract_tag_text(xml, tag)?.parse().ok()
}

fn extract_attribute(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let tag_start = xml.find(&format!("<{}", tag))?;
    let tag_end = xml[tag_start..].find('>')?;
    let tag_section = &xml[tag_start..tag_start + tag_end];
    let attr_start = tag_section.find(&format!("{}=\"", attr))?;
    let value_start = attr_start + attr.len() + 2;
    let value_end = tag_section[value_start..].find('"')?;
    Some(tag_section[value_start..value_start + value_end].to_string())
}

fn extract_data(xml: &str, name: &str) -> Option<String> {
    let pattern = format!("<Data Name=\"{}\">", name);
    let start = xml.find(&pattern)? + pattern.len();
    let end = xml[start..].find("</Data>")?;
    Some(xml[start..start + end].to_string())
}
