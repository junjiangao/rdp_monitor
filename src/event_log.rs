use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Instant;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use roxmltree::Document;
use windows::core::{HRESULT, HSTRING, PCWSTR};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows::Win32::System::EventLog::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSource {
    Session,
    Authentication,
    Transport,
    Security,
}

impl EventSource {
    fn channel(self) -> &'static str {
        match self {
            Self::Session => "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            Self::Authentication => {
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
            }
            Self::Transport => "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
            Self::Security => "Security",
        }
    }

    fn filter(self, port: u16, lookback_ms: u128) -> String {
        let ids = match self {
            Self::Session => "EventID=21 or EventID=22 or EventID=23 or EventID=24 or EventID=25 or EventID=39 or EventID=40",
            Self::Authentication => "EventID=1149",
            Self::Transport => "EventID=131",
            Self::Security => "EventID=4625 or EventID=5152 or EventID=5157",
        };
        let mut filter =
            format!("*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]");
        if self == Self::Security {
            filter.push_str(&format!(
                " and (EventData[Data[@Name='LogonType']='10'] or EventData[Data[@Name='SourcePort']='{port}' or Data[@Name='DestPort']='{port}'])"
            ));
        }
        filter.push(']');
        filter
    }
}

#[derive(Debug)]
pub struct RdpEvent {
    pub source: EventSource,
    pub id: u16,
    pub record: u64,
    pub time: DateTime<Utc>,
    pub activity: Option<String>,
    pub session: Option<u32>,
    pub source_session: Option<u32>,
    pub user: Option<String>,
    pub peer: Option<String>,
    pub reason: Option<u32>,
    pub details: Option<String>,
    pub block: Option<NetworkBlock>,
}

#[derive(Debug)]
pub struct NetworkBlock {
    direction: Option<String>,
    source_address: Option<String>,
    source_port: Option<u16>,
    dest_address: Option<String>,
    dest_port: Option<u16>,
    protocol: Option<u32>,
    application: Option<String>,
    pid: Option<u32>,
    pub filter_id: Option<u64>,
    filter_origin: Option<String>,
    layer: Option<String>,
    interface_index: Option<u32>,
}

impl NetworkBlock {
    pub fn peer_on_port(&self, event_id: u16, port: u16) -> Option<IpAddr> {
        if !matches!(self.protocol, Some(6 | 17)) {
            return None;
        }
        match self.direction.as_deref() {
            // 5152 follows packet direction. 5157 reports local endpoints
            // in SourceAddress/SourcePort even for an inbound block.
            Some("%%14592" | "Inbound") if event_id == 5152 && self.dest_port == Some(port) => {
                self.source_address.as_deref().and_then(parse_ip)
            }
            Some("%%14593" | "Outbound") if self.source_port == Some(port) => {
                self.dest_address.as_deref().and_then(parse_ip)
            }
            Some("%%14592" | "Inbound") if event_id == 5157 && self.source_port == Some(port) => {
                self.dest_address.as_deref().and_then(parse_ip)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for NetworkBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "direction={:?} source_address={:?} source_port={:?} dest_address={:?} dest_port={:?} protocol={:?} blocked_application={:?} blocked_pid={:?} filter_id={:?} filter_origin={:?} layer={:?} interface_index={:?}",
            self.direction, self.source_address, self.source_port, self.dest_address,
            self.dest_port, self.protocol, self.application, self.pid, self.filter_id,
            self.filter_origin, self.layer, self.interface_index)
    }
}

pub fn parse_ip(value: &str) -> Option<IpAddr> {
    let ip: IpAddr = value.parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_unspecified()).then_some(ip)
}

struct EventChannel {
    source: EventSource,
    last_poll: Option<Instant>,
    seen: HashSet<(u64, DateTime<Utc>)>,
    last_error: Option<String>,
}

pub struct RdpEventLogReader {
    channels: [EventChannel; 4],
}

impl RdpEventLogReader {
    pub fn new() -> Self {
        Self {
            channels: [
                EventSource::Session,
                EventSource::Authentication,
                EventSource::Transport,
                EventSource::Security,
            ]
            .map(|source| EventChannel {
                source,
                last_poll: None,
                seen: HashSet::new(),
                last_error: None,
            }),
        }
    }

    pub fn poll(&mut self, port: u16) -> Vec<RdpEvent> {
        let mut events = Vec::new();
        for channel in &mut self.channels {
            let now = Instant::now();
            // Overlap the last query for records delivered shortly after their event time.
            let lookback = channel
                .last_poll
                .map_or(60_000, |last| last.elapsed().as_millis() + 5_000);
            match query_events(channel.source, port, lookback) {
                Ok(batch) => {
                    let recovered = channel.last_error.take().is_some();
                    if recovered || channel.last_poll.is_none() {
                        tracing::info!(
                            channel = channel.source.channel(),
                            recovered,
                            "event_log_ready"
                        );
                    }
                    let cutoff = Utc::now() - chrono::TimeDelta::seconds(90);
                    channel.seen.retain(|(_, time)| *time >= cutoff);
                    events.extend(
                        batch
                            .into_iter()
                            .filter(|event| channel.seen.insert((event.record, event.time))),
                    );
                    channel.last_poll = Some(now);
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    if channel.last_error.as_ref() != Some(&error) {
                        tracing::warn!(channel = channel.source.channel(), %error, "event_log_unavailable");
                        channel.last_error = Some(error);
                    }
                }
            }
        }
        events.sort_by_key(|event| event.time);
        events
    }
}

struct OwnedEventHandle(EVT_HANDLE);

impl Drop for OwnedEventHandle {
    fn drop(&mut self) {
        let _ = unsafe { EvtClose(self.0) };
    }
}

fn query_events(source: EventSource, port: u16, lookback_ms: u128) -> Result<Vec<RdpEvent>> {
    let channel = HSTRING::from(source.channel());
    let filter = HSTRING::from(source.filter(port, lookback_ms));
    let results = OwnedEventHandle(
        unsafe {
            EvtQuery(
                None,
                PCWSTR(channel.as_ptr()),
                PCWSTR(filter.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
            )
        }
        .context("EvtQuery")?,
    );

    let mut events = Vec::new();
    let mut handles = [0isize; 32];
    loop {
        let mut returned = 0;
        match unsafe { EvtNext(results.0, &mut handles, 1000, 0, &mut returned) } {
            Err(error) if error.code() == HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) => break,
            result => result.context("EvtNext")?,
        }
        if returned == 0 {
            break;
        }
        for &handle in &handles[..returned as usize] {
            let handle = OwnedEventHandle(EVT_HANDLE(handle));
            match render_xml(handle.0).and_then(|xml| parse_event(source, &xml)) {
                Ok(Some(event)) => events.push(event),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(channel = source.channel(), %error, "event_record_unreadable")
                }
            }
        }
    }
    Ok(events)
}

fn render_xml(handle: EVT_HANDLE) -> Result<String> {
    let mut buffer = vec![0u16; 2048];
    loop {
        let mut used = 0;
        let mut properties = 0;
        let result = unsafe {
            EvtRender(
                None,
                handle,
                EvtRenderEventXml.0,
                (buffer.len() * 2) as u32,
                Some(buffer.as_mut_ptr().cast()),
                &mut used,
                &mut properties,
            )
        };
        match result {
            Ok(()) => {
                return Ok(String::from_utf16_lossy(&buffer[..used as usize / 2])
                    .trim_end_matches('\0')
                    .to_owned())
            }
            Err(error)
                if error.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0)
                    && used as usize > buffer.len() * 2 =>
            {
                buffer.resize((used as usize).div_ceil(2), 0)
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn parse_event(source: EventSource, xml: &str) -> Result<Option<RdpEvent>> {
    let doc = Document::parse(xml)?;
    let event = doc.root_element();
    let system = event
        .children()
        .find(|node| node.has_tag_name("System"))
        .context("missing System")?;
    let system_node = |name| system.children().find(|node| node.has_tag_name(name));
    let id = system_node("EventID")
        .and_then(|node| node.text())
        .context("missing EventID")?
        .parse()?;
    let record = system_node("EventRecordID")
        .and_then(|node| node.text())
        .context("missing EventRecordID")?
        .parse()?;
    let time = system_node("TimeCreated")
        .and_then(|node| node.attribute("SystemTime"))
        .context("missing SystemTime")?
        .parse()?;
    let activity = system_node("Correlation")
        .and_then(|node| node.attribute("ActivityID"))
        .map(str::to_owned);
    let data = |name| {
        event
            .children()
            .filter(|node| node.has_tag_name("UserData") || node.has_tag_name("EventData"))
            .flat_map(|node| node.descendants())
            .find(|node| {
                node.has_tag_name(name)
                    || (node.has_tag_name("Data") && node.attribute("Name") == Some(name))
            })
            .and_then(|node| node.text())
            .map(str::trim)
            .filter(|text| !text.is_empty())
    };
    let field = |name| data(name).map(str::to_owned);
    let mut parsed = RdpEvent {
        source,
        id,
        record,
        time,
        activity,
        session: data("SessionID")
            .or_else(|| data("Session"))
            .or_else(|| data("TargetSession"))
            .and_then(parse_u32),
        source_session: data("Source")
            .or_else(|| data("SourceSession"))
            .and_then(parse_u32),
        user: field("User"),
        peer: field("Address"),
        reason: data("Reason")
            .or_else(|| data("ReasonCode"))
            .and_then(parse_u32),
        details: None,
        block: None,
    };
    match (source, id) {
        (EventSource::Authentication, 1149) => {
            parsed.user = account(data("Param2"), data("Param1"));
            parsed.peer = field("Param3");
        }
        (EventSource::Transport, 131) => {
            parsed.peer = field("ClientIP");
            parsed.details = field("ConnType");
        }
        (EventSource::Security, 4625) if data("LogonType") == Some("10") => {
            parsed.user = account(data("TargetDomainName"), data("TargetUserName"));
            parsed.peer = field("IpAddress");
            parsed.details = Some(format!(
                "status={:?} substatus={:?} auth_package={:?} caller_process={:?} caller_pid={:?}",
                data("Status"),
                data("SubStatus"),
                data("AuthenticationPackageName"),
                data("ProcessName"),
                data("ProcessId")
            ));
        }
        (EventSource::Security, 5152 | 5157) => {
            parsed.block = Some(NetworkBlock {
                direction: field("Direction"),
                source_address: field("SourceAddress"),
                source_port: data("SourcePort").and_then(|value| value.parse().ok()),
                dest_address: field("DestAddress"),
                dest_port: data("DestPort").and_then(|value| value.parse().ok()),
                protocol: data("Protocol").and_then(parse_u32),
                application: field("Application"),
                pid: data("ProcessID")
                    .or_else(|| data("ProcessId"))
                    .and_then(parse_u32),
                filter_id: data("FilterRTID").and_then(|value| value.parse().ok()),
                filter_origin: field("FilterOrigin"),
                layer: field("LayerName"),
                interface_index: data("InterfaceIndex").and_then(parse_u32),
            });
        }
        (EventSource::Session, 21 | 22 | 23 | 24 | 25 | 39 | 40) => {}
        _ => return Ok(None),
    }
    Ok(Some(parsed))
}

fn account(domain: Option<&str>, user: Option<&str>) -> Option<String> {
    let user = user?;
    match domain.filter(|domain| *domain != "-") {
        Some(domain) => Some(format!(r"{domain}\{user}")),
        None => Some(user.to_owned()),
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: u16, data: &str) -> String {
        format!(
            r#"<Event xmlns="urn:event"><System><EventID>{id}</EventID><EventRecordID>7</EventRecordID><TimeCreated SystemTime="2026-06-28T09:20:14.1234567Z"/></System>{data}</Event>"#
        )
    }

    #[test]
    fn parses_session_reason_and_initiating_session() {
        let xml = event(
            40,
            r#"<UserData><EventXML xmlns="Event_NS"><Session>4</Session><Reason>0xC</Reason></EventXML></UserData>"#,
        );
        let parsed = parse_event(EventSource::Session, &xml).unwrap().unwrap();
        assert_eq!((parsed.session, parsed.reason), (Some(4), Some(12)));
        let xml = event(39, "<UserData><EventXML><TargetSession>4</TargetSession><Source>2</Source></EventXML></UserData>");
        let parsed = parse_event(EventSource::Session, &xml).unwrap().unwrap();
        assert_eq!((parsed.session, parsed.source_session), (Some(4), Some(2)));
    }

    #[test]
    fn parses_authentication_xml_and_does_not_label_network_logon_as_rdp() {
        let xml = event(1149, "<UserData><EventXML><Param1>A&amp;B</Param1><Param2>DOMAIN</Param2><Param3>2001:db8::1</Param3></EventXML></UserData>");
        let parsed = parse_event(EventSource::Authentication, &xml)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.user.as_deref(), Some(r"DOMAIN\A&B"));
        let xml = event(
            4625,
            r#"<EventData><Data Name="LogonType">3</Data></EventData>"#,
        );
        assert!(parse_event(EventSource::Security, &xml).unwrap().is_none());
    }

    #[test]
    fn matches_wfp_port_only_on_local_endpoint() {
        let xml = event(
            5152,
            r#"<EventData>
          <Data Name="Direction">%%14592</Data><Data Name="Protocol">6</Data>
          <Data Name="SourceAddress">::ffff:192.0.2.1</Data><Data Name="SourcePort">50000</Data>
          <Data Name="DestAddress">192.0.2.2</Data><Data Name="DestPort">3390</Data>
          <Data Name="ProcessId">0x123</Data><Data Name="FilterRTID">42</Data>
          <Data Name="Application">test.exe</Data><Data Name="FilterOrigin">Example rule</Data>
        </EventData>"#,
        );
        let block = parse_event(EventSource::Security, &xml)
            .unwrap()
            .unwrap()
            .block
            .unwrap();
        assert_eq!(block.peer_on_port(5152, 3390), parse_ip("192.0.2.1"));
        assert_eq!(block.peer_on_port(5152, 50000), None);
        assert_eq!(block.peer_on_port(5157, 3390), None);
        assert_eq!(block.peer_on_port(5157, 50000), parse_ip("192.0.2.2"));
        assert_eq!(block.pid, Some(291));
        assert_eq!(block.filter_origin.as_deref(), Some("Example rule"));
    }
}
