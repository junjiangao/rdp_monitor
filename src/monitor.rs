use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use windows_service::service::SessionChangeReason;

use crate::config::Config;
use crate::event_log::{parse_ip, EventSource, RdpEvent, RdpEventLogReader};
use crate::logger;
use crate::net_check;
use crate::rdp_sessions::{current_sessions, SessionInfo, SessionState};
use crate::rdp_status::RdpStatusMonitor;
use crate::wfp;

const EVENT_POLL: Duration = Duration::from_secs(1);
const EVIDENCE_WINDOW: TimeDelta = TimeDelta::seconds(5);

pub enum Command {
    Stop,
    Session {
        id: u32,
        reason: SessionChangeReason,
        time: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Scm,
    Snapshot,
    SessionLog,
}

struct Disconnect {
    session: u32,
    time: DateTime<Utc>,
    event_peer: Option<IpAddr>,
    reported_peer: Option<IpAddr>,
    observed: Instant,
    signals: Vec<Signal>,
}

struct Monitor {
    port: u16,
    status: RdpStatusMonitor,
    sessions: HashMap<u32, SessionInfo>,
    remote_notices: HashMap<u32, Instant>,
    events: RdpEventLogReader,
    reasons: VecDeque<RdpEvent>,
    blocks: VecDeque<(DateTime<Utc>, u64, IpAddr)>,
    pending: Vec<Disconnect>,
    started: DateTime<Utc>,
}

impl Monitor {
    fn new(port: u16) -> Self {
        Self {
            port,
            status: RdpStatusMonitor::new(),
            sessions: HashMap::new(),
            remote_notices: HashMap::new(),
            events: RdpEventLogReader::new(),
            reasons: VecDeque::new(),
            blocks: VecDeque::new(),
            pending: Vec::new(),
            started: Utc::now(),
        }
    }

    fn session_notice(&mut self, id: u32, reason: SessionChangeReason, time: DateTime<Utc>) {
        use SessionChangeReason::*;
        let remote_transport = matches!(reason, RemoteConnect | RemoteDisconnect);
        if remote_transport {
            self.remote_notices.insert(id, Instant::now());
        }
        if remote_transport
            || self.sessions.contains_key(&id)
            || self.remote_notices.contains_key(&id)
        {
            let session = self.sessions.get(&id).map(ToString::to_string);
            tracing::info!(session_id = id, ?reason, %time, ?session, "scm_session_change");
        }
        if reason == RemoteDisconnect {
            let peer = self.sessions.get(&id).and_then(|session| session.client_ip);
            self.disconnect(id, time, None, peer, Signal::Scm);
        }
        if matches!(reason, SessionLogoff | SessionTerminate | ConsoleConnect) {
            self.remote_notices.remove(&id);
        }
    }

    fn poll_sessions(&mut self) {
        if let Err(error) = self.status.poll() {
            tracing::warn!(%error, "term_service_status_unavailable");
        }
        let sessions = match current_sessions() {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::warn!(%error, "wts_session_inventory_unavailable");
                return;
            }
        };
        let mut previous = std::mem::take(&mut self.sessions);
        let now = Utc::now();
        for mut session in sessions {
            let id = session.id;
            session.protocol_confirmed |= self.remote_notices.contains_key(&id);
            match previous.remove(&id) {
                Some(old) => {
                    session.keep_disconnect_metadata(&old);
                    if session != old {
                        tracing::info!(previous_state = %old.state, %session, "wts_session_changed");
                    }
                    if session.protocol_confirmed
                        && session.state == SessionState::Disconnected
                        && old.state != SessionState::Disconnected
                    {
                        self.disconnect(id, now, None, old.client_ip, Signal::Snapshot);
                    }
                }
                None => tracing::info!(%session, "wts_session_observed"),
            }
            self.sessions.insert(id, session);
        }
        for (_, session) in previous {
            tracing::info!(%session, "wts_session_no_longer_listed");
            if session.protocol_confirmed
                && matches!(
                    session.state,
                    SessionState::Active | SessionState::Connected | SessionState::Shadow
                )
            {
                self.disconnect(session.id, now, None, session.client_ip, Signal::Snapshot);
            }
        }
        self.remote_notices
            .retain(|_, instant| instant.elapsed() < Duration::from_secs(30));
    }

    fn poll_events(&mut self) {
        let mut engine = None;
        let mut live_filters = HashMap::new();
        for event in self.events.poll(self.port) {
            if let Some(block) = &event.block {
                if let Some(peer) = block.peer_on_port(event.id, self.port) {
                    let filter_metadata = block.filter_id.filter(|&id| id != 0).and_then(|id| {
                        // Do not attach current metadata to a runtime ID from before this service start.
                        if event.time < self.started {
                            return None;
                        }
                        live_filters
                            .entry(id)
                            .or_insert_with(|| {
                                engine
                                    .get_or_insert_with(wfp::Engine::open)
                                    .as_ref()
                                    .ok()?
                                    .filter(id)
                                    .map(|filter| filter.to_string())
                            })
                            .clone()
                    });
                    tracing::warn!(event_id = event.id, record_id = event.record, time = %event.time, %peer,
                        %block, live_filter = ?filter_metadata, "rdp_port_wfp_block");
                    self.blocks.push_back((event.time, event.record, peer));
                }
                continue;
            }
            // LSM also reports console sessions. Addressless events are still useful,
            // but are only linked to RDP when a disconnect for that session is observed.
            if event.source == EventSource::Session
                && event
                    .peer
                    .as_deref()
                    .is_some_and(|peer| peer.eq_ignore_ascii_case("LOCAL"))
            {
                continue;
            }
            tracing::info!(source = ?event.source, event_id = event.id, record_id = event.record,
                time = %event.time, activity = ?event.activity, session_id = ?event.session,
                initiating_session = ?event.source_session, user = ?event.user, peer = ?event.peer,
                windows_reason = ?event.reason, details = ?event.details, "windows_rdp_event");
            if event.source != EventSource::Session {
                continue;
            }
            if let Some(id) = event.session {
                if event.id == 24 && event.time >= self.started {
                    let event_peer = event.peer.as_deref().and_then(parse_ip);
                    let wts_peer = self.sessions.get(&id).and_then(|session| session.client_ip);
                    if event_peer.is_some()
                        || wts_peer.is_some()
                        || self
                            .sessions
                            .get(&id)
                            .is_some_and(|session| session.protocol_confirmed)
                        || self.remote_notices.contains_key(&id)
                    {
                        self.disconnect(id, event.time, event_peer, wts_peer, Signal::SessionLog);
                    }
                }
                if matches!(event.id, 23 | 24 | 25 | 39 | 40) {
                    self.reasons.push_back(event);
                }
            }
        }

        let cutoff = Utc::now() - TimeDelta::seconds(60);
        self.reasons.retain(|event| event.time >= cutoff);
        self.blocks.retain(|(time, _, _)| *time >= cutoff);
    }

    fn disconnect(
        &mut self,
        session: u32,
        time: DateTime<Utc>,
        event_peer: Option<IpAddr>,
        reported_peer: Option<IpAddr>,
        signal: Signal,
    ) {
        let matching = self
            .pending
            .iter_mut()
            .filter(|item| {
                item.session == session
                    && !item.signals.contains(&signal)
                    && close_in_time(item.time, time)
            })
            .min_by_key(|item| (item.time - time).abs());
        if let Some(item) = matching {
            item.signals.push(signal);
            item.event_peer = event_peer.or(item.event_peer);
            item.reported_peer = item.reported_peer.or(reported_peer);
            return;
        }
        let term_service = match self.status.poll() {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(%error, "term_service_status_unavailable");
                None
            }
        };
        tracing::info!(session_id = session, %time, ?event_peer, ?reported_peer, ?signal, "rdp_disconnect_observed");
        net_check::write_snapshot(session, self.port, term_service);
        self.pending.push(Disconnect {
            session,
            time,
            event_peer,
            reported_peer,
            observed: Instant::now(),
            signals: vec![signal],
        });
    }

    fn report_disconnects(&mut self, stopping: bool) {
        self.pending.retain(|item| {
            if !stopping && item.observed.elapsed() < Duration::from_secs(7) {
                return true;
            }
            let related = |event: &&RdpEvent| {
                let first = event.time.min(item.time);
                let last = event.time.max(item.time);
                event.session == Some(item.session)
                    && close_in_time(event.time, item.time)
                    && !self.reasons.iter().any(|reconnect| {
                        reconnect.id == 25 && reconnect.session == Some(item.session)
                            && reconnect.time > first && reconnect.time < last
                    })
            };
            let reason = self.reasons.iter().filter(related).filter(|event| {
                matches!(event.id, 24 | 40) && event.reason.is_some()
            }).min_by_key(|event| (event.id != 40, (event.time - item.time).abs()));
            let initiator = self.reasons.iter().filter(related).filter(|event| {
                event.id == 39 && event.source_session.is_some()
            }).min_by_key(|event| (event.time - item.time).abs());
            let logoff = self.reasons.iter().filter(related).any(|event| event.id == 23);
            let peer = item.event_peer.or(item.reported_peer);
            let mut block_records = self.blocks.iter().filter(|(time, _, address)| {
                Some(*address) == peer && close_in_time(*time, item.time)
            }).map(|(_, record, _)| *record);
            let candidates = block_records.by_ref().take(8).collect::<Vec<_>>();
            let more_wfp_candidates = block_records.next().is_some();
            let evidence = if reason.is_some() || initiator.is_some() {
                "windows_session_event"
            } else if logoff {
                "logoff_observed"
            } else if !candidates.is_empty() {
                "possible_wfp_block"
            } else {
                "unknown"
            };
            tracing::info!(session_id = item.session, time = %item.time, %evidence, ?peer,
                windows_event = ?reason.map(|event| event.id),
                reason_record_id = ?reason.map(|event| event.record),
                windows_reason = ?reason.and_then(|event| event.reason),
                initiating_session = ?initiator.and_then(|event| event.source_session),
                initiator_record_id = ?initiator.map(|event| event.record),
                logoff_observed = logoff, possible_wfp_record_ids = ?candidates,
                more_wfp_candidates, evidence_window_complete = !stopping, "rdp_disconnect_evidence");
            false
        });
    }
}

fn close_in_time(first: DateTime<Utc>, second: DateTime<Utc>) -> bool {
    (first - second).abs() <= EVIDENCE_WINDOW
}

pub fn run_monitor(config: &Config, commands: Receiver<Command>) {
    let mut monitor = Monitor::new(config.monitor.rdp_port);
    let session_interval = Duration::from_secs(config.monitor.poll_interval_secs.clamp(1, 3600));
    let mut next_events = Instant::now();
    let mut next_sessions = next_events;
    let mut next_cleanup = next_events;
    tracing::info!(rdp_port = monitor.port, "monitor_started");

    loop {
        // Check stop even when a polling cycle took longer than the interval.
        let deadline = next_events.min(next_sessions).min(next_cleanup);
        match commands.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Command::Session { id, reason, time }) => {
                monitor.session_notice(id, reason, time);
                next_sessions = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {}
        }

        let now = Instant::now();
        if now >= next_sessions {
            monitor.poll_sessions();
            next_sessions = Instant::now() + session_interval;
        }
        if now >= next_events {
            monitor.poll_events();
            next_events = Instant::now() + EVENT_POLL;
        }
        monitor.report_disconnects(false);
        if now >= next_cleanup {
            if let Err(error) =
                logger::cleanup_old_logs(&config.log_dir_abs(), config.logging.log_retention_days)
            {
                tracing::warn!(%error, "log_retention_cleanup_failed");
            }
            next_cleanup = Instant::now() + Duration::from_secs(86_400);
        }
    }
    monitor.report_disconnects(true);
    tracing::info!("monitor_stopped");
}
