use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use sysinfo::System;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;
use xentinel_protocol::auth::{sign_bytes, SigningKey};
use xentinel_protocol::frames::{decode_input_event, RemoteInputEvent};
use xentinel_protocol::messages::{
    AgentMessage, MonitorInfo, QualityPreset, RemoteMode, ServerMessage, ShellResult, SpecialKey,
    UpdateState, UpdateStatus,
};

use crate::inventory::{collect_hardware_inventory, current_console_user};
use crate::session_mgr::{
    active_console_session_id, query_session_locked, send_sas, HelperBridge, HelperCommand,
    HelperEvent,
};
use crate::shell::run_oneshot_command;
use crate::updater::{
    apply_staged_update, download_release_binary, load_release_pubkey, validate_release_version,
    UpdateOutcome, UpdatePaths, DEFAULT_CHECKIN_DEADLINE, MAX_RELEASE_BINARY_BYTES,
};

pub const DEFAULT_OFFLINE_QUEUE_MAX_BYTES: usize = 100 * 1024 * 1024;
pub const BACKOFF_STEPS_SECS: [u64; 5] = [2, 4, 8, 16, 30];
pub const WS_CLOSE_REVOKED: u16 = 4403;
pub const INVENTORY_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

const DEFAULT_HEARTBEAT_SECS: u64 = 30;
const AUTH_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const HELPER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DESKTOP_POLL_INTERVAL: Duration = Duration::from_secs(2);
const OUTBOUND_TEXT_CAP: usize = 128;
const OUTBOUND_BIN_CAP: usize = 8;
const INBOUND_BIN_CAP: usize = 64;

#[derive(Debug)]
struct QueueEntry {
    seq: u64,
    len: usize,
    path: PathBuf,
}

/// File-backed FIFO queue that drops oldest persisted entries once `max_bytes`
/// would be exceeded.
pub struct OfflineQueue {
    dir: PathBuf,
    max_bytes: usize,
    next_seq: u64,
    total_bytes: usize,
    entries: VecDeque<QueueEntry>,
}

impl OfflineQueue {
    pub fn open(dir: impl Into<PathBuf>, max_bytes: usize) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create offline queue dir {}", dir.display()))?;

        let mut entries_vec: Vec<QueueEntry> = Vec::new();
        let mut total_bytes = 0usize;
        let mut max_seq = 0u64;

        for entry in std::fs::read_dir(&dir)
            .with_context(|| format!("read offline queue dir {}", dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name.starts_with('.') && path.extension().and_then(|e| e.to_str()) == Some("tmp")
            {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("msg") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(seq) = stem.parse::<u64>() else {
                continue;
            };
            let len = entry.metadata()?.len() as usize;
            total_bytes = total_bytes.saturating_add(len);
            max_seq = max_seq.max(seq);
            entries_vec.push(QueueEntry { seq, len, path });
        }

        entries_vec.sort_by_key(|e| e.seq);
        let mut queue = Self {
            dir,
            max_bytes,
            next_seq: max_seq.saturating_add(1),
            total_bytes,
            entries: entries_vec.into(),
        };
        while queue.total_bytes > queue.max_bytes {
            if queue.drop_oldest().is_none() {
                break;
            }
        }
        Ok(queue)
    }

    pub fn push(&mut self, msg: &AgentMessage) -> Result<()> {
        let bytes = serde_json::to_vec(msg).context("serialize offline message")?;
        if bytes.len() > self.max_bytes {
            return Ok(());
        }

        while self.total_bytes.saturating_add(bytes.len()) > self.max_bytes {
            if self.drop_oldest().is_none() {
                break;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let final_path = self.dir.join(format!("{seq:020}.msg"));
        let tmp_path = self.dir.join(format!(".{seq:020}.tmp"));
        std::fs::write(&tmp_path, &bytes)
            .with_context(|| format!("write queue temp file {}", tmp_path.display()))?;
        if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).context("commit offline queue entry");
        }

        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.entries.push_back(QueueEntry {
            seq,
            len: bytes.len(),
            path: final_path,
        });
        Ok(())
    }

    pub fn peek(&mut self) -> Result<Option<AgentMessage>> {
        while let Some(front) = self.entries.front() {
            let bytes = match std::fs::read(&front.path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "xentinel-service offline queue dropping unreadable entry {}: {err}",
                        front.path.display()
                    );
                    self.drop_oldest();
                    continue;
                }
            };
            match serde_json::from_slice::<AgentMessage>(&bytes) {
                Ok(msg) => return Ok(Some(msg)),
                Err(err) => {
                    eprintln!(
                        "xentinel-service offline queue dropping corrupt entry {}: {err}",
                        front.path.display()
                    );
                    self.drop_oldest();
                }
            }
        }
        Ok(None)
    }

    pub fn pop_front(&mut self) -> Result<Option<AgentMessage>> {
        while let Some(front) = self.entries.pop_front() {
            self.total_bytes = self.total_bytes.saturating_sub(front.len);
            let bytes = match std::fs::read(&front.path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "xentinel-service offline queue dropping unreadable entry {}: {err}",
                        front.path.display()
                    );
                    let _ = std::fs::remove_file(&front.path);
                    continue;
                }
            };
            let _ = std::fs::remove_file(&front.path);
            match serde_json::from_slice::<AgentMessage>(&bytes) {
                Ok(msg) => return Ok(Some(msg)),
                Err(err) => {
                    eprintln!(
                        "xentinel-service offline queue dropping corrupt entry {}: {err}",
                        front.path.display()
                    );
                }
            }
        }
        Ok(None)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn drop_oldest(&mut self) -> Option<QueueEntry> {
        let front = self.entries.pop_front()?;
        self.total_bytes = self.total_bytes.saturating_sub(front.len);
        let _ = std::fs::remove_file(&front.path);
        Some(front)
    }
}

pub enum WsSessionExit {
    Disconnected,
    Revoked(String),
    Shutdown,
}

#[derive(Debug)]
pub enum WsControlEvent {
    Connected,
    Disconnected,
    Message(ServerMessage),
}

pub struct WsMediaChannels {
    pub outbound_rx: mpsc::Receiver<AgentMessage>,
    pub outbound_binary_rx: mpsc::Receiver<Vec<u8>>,
    /// Unbounded so critical session-termination transitions (`Disconnected`,
    /// `StopCapture`, `Revoke`) are never silently dropped during helper stalls.
    pub control_tx: mpsc::UnboundedSender<WsControlEvent>,
    pub inbound_binary_tx: mpsc::Sender<Vec<u8>>,
}

/// Defense-in-depth gate ensuring remote input events and `SendSAS` run only
/// when an active remote session is explicitly in `RemoteControl` mode.
pub fn should_inject_input(active_session: Option<Uuid>, mode: RemoteMode) -> bool {
    active_session.is_some() && mode == RemoteMode::RemoteControl
}

pub fn backoff_delay(attempt: usize) -> Duration {
    let idx = attempt.min(BACKOFF_STEPS_SECS.len() - 1);
    Duration::from_secs(BACKOFF_STEPS_SECS[idx])
}

pub fn ws_url_for_device(server_url: &str, device_id: Uuid) -> Result<String> {
    let base = server_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        bail!("unsupported server_url scheme: {server_url}");
    };
    Ok(format!("{ws_base}/ws/agent?device_id={device_id}"))
}

pub struct WsLoopConfig {
    pub server_url: String,
    pub device_id: Uuid,
    pub signing_key: SigningKey,
    pub agent_version: String,
    pub queue_dir: PathBuf,
    pub queue_max_bytes: usize,
    pub update_paths: UpdatePaths,
}

/// Persists an `AgentMessage` directly into `queue_dir`. Call ONLY when no
/// `run_ws_loop` task is actively owning the same directory.
pub fn persist_offline_message(
    queue_dir: &std::path::Path,
    queue_max_bytes: usize,
    msg: &AgentMessage,
) -> Result<()> {
    let mut queue = OfflineQueue::open(queue_dir, queue_max_bytes)?;
    queue.push(msg)
}

fn take_watchdog_rollback(
    watchdog_outcome_rx: &mut Option<watch::Receiver<Option<UpdateOutcome>>>,
) -> Option<AgentMessage> {
    let maybe_outcome = watchdog_outcome_rx
        .as_ref()
        .and_then(|rx| rx.borrow().clone());
    match maybe_outcome {
        Some(UpdateOutcome::RolledBack { version, reason }) => {
            *watchdog_outcome_rx = None;
            Some(AgentMessage::UpdateStatus(UpdateStatus {
                version,
                state: UpdateState::RolledBack,
                detail: Some(reason),
                timestamp: Utc::now(),
            }))
        }
        _ => None,
    }
}

async fn finalize_rollback_after_ws_exit<T>(
    ws_stop_tx: &watch::Sender<bool>,
    ws_task: tokio::task::JoinHandle<T>,
    watchdog_outcome_rx: &mut Option<watch::Receiver<Option<UpdateOutcome>>>,
    mut pending_rollback_msg: Option<AgentMessage>,
    mut exit_kind: RuntimeExit,
    queue_dir: &std::path::Path,
    queue_max_bytes: usize,
) -> RuntimeExit {
    let _ = ws_stop_tx.send(true);
    let _ = ws_task.await;
    // Re-check after ws_task exits so a rollback racing shutdown.changed() (or
    // completing during shutdown) is never dropped and still exits with code 1.
    if pending_rollback_msg.is_none() {
        if let Some(msg) = take_watchdog_rollback(watchdog_outcome_rx) {
            pending_rollback_msg = Some(msg);
            exit_kind = RuntimeExit::RestartForUpdate;
        }
    }
    // Persist rollback status strictly after ws_task exits so only one OfflineQueue
    // writer ever touches `queue_dir` at a time.
    if let Some(msg) = pending_rollback_msg {
        if let Err(err) = persist_offline_message(queue_dir, queue_max_bytes, &msg) {
            eprintln!("xentinel-service failed to persist rollback status: {err:#}");
        }
    }
    exit_kind
}

/// Optional handle connecting an early-boot startup update watchdog (created
/// before `HelperBridge` / `wait_for_ws_config`) into `run_agent_runtime`.
pub struct StartupWatchdogHandle {
    pub checkin_tx: watch::Sender<bool>,
    pub outcome_rx: watch::Receiver<Option<UpdateOutcome>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeExit {
    Shutdown,
    RestartForUpdate,
}

struct ActiveRemoteSession {
    session_id: Uuid,
    mode: RemoteMode,
    monitor_id: u8,
    quality: QualityPreset,
}

/// Runs the full endpoint runtime bridging `xentinel-server` WSS, `HelperBridge`
/// (DXGI/Winlogon capture + `SendSAS`), one-shot shell execution, signed
/// auto-update staging/watchdog, and 6h hardware inventory pushes.
pub async fn run_agent_runtime(
    cfg: WsLoopConfig,
    bridge: &mut HelperBridge,
    mut shutdown: watch::Receiver<bool>,
    startup_watchdog: Option<StartupWatchdogHandle>,
) -> Result<RuntimeExit> {
    let server_url = cfg.server_url.clone();
    let agent_version = cfg.agent_version.clone();
    let queue_dir = cfg.queue_dir.clone();
    let queue_max_bytes = cfg.queue_max_bytes;
    let update_paths = cfg.update_paths.clone();

    let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(OUTBOUND_TEXT_CAP);
    let (outbound_binary_tx, outbound_binary_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_BIN_CAP);
    let (control_tx, mut control_rx) = mpsc::unbounded_channel::<WsControlEvent>();
    let (inbound_binary_tx, mut inbound_binary_rx) = mpsc::channel::<Vec<u8>>(INBOUND_BIN_CAP);
    let (restart_tx, mut restart_rx) = watch::channel(false);
    let update_in_progress = Arc::new(AtomicBool::new(false));

    let (checkin_tx, mut watchdog_outcome_rx) = match startup_watchdog {
        Some(sw) => (Some(sw.checkin_tx), Some(sw.outcome_rx)),
        None => (None, None),
    };

    let (ws_stop_tx, ws_stop_rx) = watch::channel(*shutdown.borrow());
    let ws_task = tokio::spawn(run_ws_loop(
        cfg,
        WsMediaChannels {
            outbound_rx,
            outbound_binary_rx,
            control_tx,
            inbound_binary_tx,
        },
        ws_stop_rx,
    ));

    let mut desktop_poll = tokio::time::interval(DESKTOP_POLL_INTERVAL);
    desktop_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut inventory_timer = tokio::time::interval(INVENTORY_INTERVAL);
    inventory_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    inventory_timer.reset();

    let mut active: Option<ActiveRemoteSession> = None;
    let mut cached_monitors: Vec<MonitorInfo> = Vec::new();
    let mut exit_kind = RuntimeExit::Shutdown;
    let mut pending_rollback_msg: Option<AgentMessage> = None;

    let initial_outcome = watchdog_outcome_rx
        .as_ref()
        .and_then(|rx| rx.borrow().clone());
    if let Some(outcome) = initial_outcome {
        match outcome {
            UpdateOutcome::Confirmed { version } => {
                let _ = outbound_tx.try_send(AgentMessage::UpdateStatus(UpdateStatus {
                    version,
                    state: UpdateState::Updated,
                    detail: Some("post-update check-in confirmed".into()),
                    timestamp: Utc::now(),
                }));
                watchdog_outcome_rx = None;
            }
            UpdateOutcome::RolledBack { version, reason } => {
                pending_rollback_msg = Some(AgentMessage::UpdateStatus(UpdateStatus {
                    version,
                    state: UpdateState::RolledBack,
                    detail: Some(reason),
                    timestamp: Utc::now(),
                }));
                exit_kind = RuntimeExit::RestartForUpdate;
            }
        }
    }

    while pending_rollback_msg.is_none() {
        if *shutdown.borrow() {
            break;
        }
        let has_watchdog = watchdog_outcome_rx.is_some();
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    if let Some(msg) = take_watchdog_rollback(&mut watchdog_outcome_rx) {
                        pending_rollback_msg = Some(msg);
                        exit_kind = RuntimeExit::RestartForUpdate;
                    }
                    break;
                }
            }
            _ = restart_rx.changed() => {
                if *restart_rx.borrow() {
                    exit_kind = RuntimeExit::RestartForUpdate;
                    break;
                }
            }
            changed = async {
                if let Some(ref mut rx) = watchdog_outcome_rx {
                    rx.changed().await
                } else {
                    std::future::pending().await
                }
            }, if has_watchdog => {
                if changed.is_err() {
                    watchdog_outcome_rx = None;
                    continue;
                }
                let maybe_outcome = watchdog_outcome_rx
                    .as_ref()
                    .and_then(|rx| rx.borrow().clone());
                if let Some(outcome) = maybe_outcome {
                    watchdog_outcome_rx = None;
                    match outcome {
                        UpdateOutcome::Confirmed { version } => {
                            let _ = outbound_tx
                                .send(AgentMessage::UpdateStatus(UpdateStatus {
                                    version,
                                    state: UpdateState::Updated,
                                    detail: Some("post-update check-in confirmed".into()),
                                    timestamp: Utc::now(),
                                }))
                                .await;
                        }
                        UpdateOutcome::RolledBack { version, reason } => {
                            pending_rollback_msg = Some(AgentMessage::UpdateStatus(UpdateStatus {
                                version,
                                state: UpdateState::RolledBack,
                                detail: Some(reason),
                                timestamp: Utc::now(),
                            }));
                            exit_kind = RuntimeExit::RestartForUpdate;
                            break;
                        }
                    }
                }
            }
            _ = desktop_poll.tick() => {
                if let Ok(true) = bridge.ensure_active_desktop(HELPER_CONNECT_TIMEOUT).await {
                    if let Some(ref s) = active {
                        let _ = bridge
                            .send_command(&HelperCommand::StartCapture {
                                monitor_id: s.monitor_id,
                                mode: s.mode,
                                quality: s.quality,
                            })
                            .await;
                    }
                }
            }
            _ = inventory_timer.tick() => {
                spawn_inventory_push(outbound_tx.clone());
            }
            maybe_ctrl = control_rx.recv() => {
                let Some(ev) = maybe_ctrl else {
                    break;
                };
                match ev {
                    WsControlEvent::Connected => {
                        if let Some(ref tx) = checkin_tx {
                            let _ = tx.send(true);
                        }
                        inventory_timer.reset();
                        spawn_inventory_push(outbound_tx.clone());
                    }
                    WsControlEvent::Disconnected => {
                        if active.take().is_some() && bridge.is_connected() {
                            let _ = bridge.send_command(&HelperCommand::StopCapture).await;
                        }
                    }
                    WsControlEvent::Message(msg) => {
                        handle_server_message(
                            msg,
                            bridge,
                            &mut active,
                            &cached_monitors,
                            &outbound_tx,
                            &server_url,
                            &agent_version,
                            &update_paths,
                            &restart_tx,
                            &update_in_progress,
                        )
                        .await;
                    }
                }
            }
            maybe_bin = inbound_binary_rx.recv() => {
                let Some(raw) = maybe_bin else {
                    break;
                };
                let (session_id, mode) = match active.as_ref() {
                    Some(s) => (Some(s.session_id), s.mode),
                    None => (None, RemoteMode::LiveView),
                };
                if !should_inject_input(session_id, mode) {
                    continue;
                }
                let Ok(input_ev) = decode_input_event(&raw) else {
                    continue;
                };
                if matches!(input_ev, RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel)) {
                    if let Err(err) = send_sas() {
                        eprintln!("xentinel-service SendSAS failed: {err:#}");
                        let _ = outbound_tx.try_send(AgentMessage::Error {
                            code: "send_sas_failed".into(),
                            message: err.to_string(),
                        });
                    }
                } else if bridge.is_connected() {
                    let _ = bridge
                        .send_command(&HelperCommand::InjectInput(input_ev))
                        .await;
                }
            }
            ev = bridge.recv_event(), if bridge.is_connected() => {
                match ev {
                    Ok(HelperEvent::TileFrame(raw)) => {
                        if active.is_some() {
                            let _ = outbound_binary_tx.try_send(raw);
                        }
                    }
                    Ok(HelperEvent::Monitors { monitors }) => {
                        cached_monitors = monitors.clone();
                        let _ = outbound_tx.try_send(AgentMessage::Monitors { monitors });
                    }
                    Ok(HelperEvent::CaptureStopped { reason }) => {
                        if let Some(s) = active.take() {
                            let _ = outbound_tx.try_send(AgentMessage::CaptureStopped {
                                session_id: s.session_id,
                                reason,
                            });
                        }
                    }
                    Ok(HelperEvent::DesktopSwitched { .. }) => {
                        if let Ok(true) = bridge.ensure_active_desktop(HELPER_CONNECT_TIMEOUT).await {
                            if let Some(ref s) = active {
                                let _ = bridge
                                    .send_command(&HelperCommand::StartCapture {
                                        monitor_id: s.monitor_id,
                                        mode: s.mode,
                                        quality: s.quality,
                                    })
                                    .await;
                            }
                        }
                    }
                    Ok(HelperEvent::Error { message }) => {
                        let _ = outbound_tx.try_send(AgentMessage::Error {
                            code: "helper_error".into(),
                            message,
                        });
                    }
                    Ok(_) => {}
                    Err(_) => {
                        if let Some(s) = active.take() {
                            let _ = outbound_tx.try_send(AgentMessage::CaptureStopped {
                                session_id: s.session_id,
                                reason: "helper_disconnected".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    if active.take().is_some() && bridge.is_connected() {
        let _ = bridge.send_command(&HelperCommand::StopCapture).await;
    }
    bridge.shutdown().await;
    Ok(finalize_rollback_after_ws_exit(
        &ws_stop_tx,
        ws_task,
        &mut watchdog_outcome_rx,
        pending_rollback_msg,
        exit_kind,
        &queue_dir,
        queue_max_bytes,
    )
    .await)
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_message(
    msg: ServerMessage,
    bridge: &mut HelperBridge,
    active: &mut Option<ActiveRemoteSession>,
    cached_monitors: &[MonitorInfo],
    outbound_tx: &mpsc::Sender<AgentMessage>,
    server_url: &str,
    agent_version: &str,
    update_paths: &UpdatePaths,
    restart_tx: &watch::Sender<bool>,
    update_in_progress: &Arc<AtomicBool>,
) {
    match msg {
        ServerMessage::StartCapture {
            session_id,
            mode,
            quality,
            monitor_id,
        } => {
            if !bridge.is_connected() {
                if let Err(err) = bridge.start_and_connect(HELPER_CONNECT_TIMEOUT).await {
                    let _ = outbound_tx.try_send(AgentMessage::Error {
                        code: "helper_start_failed".into(),
                        message: err.to_string(),
                    });
                    return;
                }
            }
            *active = Some(ActiveRemoteSession {
                session_id,
                mode,
                monitor_id,
                quality,
            });
            if !cached_monitors.is_empty() {
                let _ = outbound_tx.try_send(AgentMessage::Monitors {
                    monitors: cached_monitors.to_vec(),
                });
            }
            if let Err(err) = bridge
                .send_command(&HelperCommand::StartCapture {
                    monitor_id,
                    mode,
                    quality,
                })
                .await
            {
                *active = None;
                let _ = outbound_tx.try_send(AgentMessage::CaptureStopped {
                    session_id,
                    reason: format!("start_capture_failed: {err}"),
                });
            }
        }
        ServerMessage::StopCapture { session_id } => {
            if active.as_ref().is_some_and(|s| s.session_id == session_id) {
                *active = None;
                if bridge.is_connected() {
                    let _ = bridge.send_command(&HelperCommand::StopCapture).await;
                }
            }
        }
        ServerMessage::SetRemoteMode { session_id, mode } => {
            if let Some(s) = active.as_mut().filter(|s| s.session_id == session_id) {
                s.mode = mode;
                if bridge.is_connected() {
                    let _ = bridge
                        .send_command(&HelperCommand::SetMode { mode })
                        .await;
                }
            }
        }
        ServerMessage::SetQuality {
            session_id,
            quality,
        } => {
            if let Some(s) = active.as_mut().filter(|s| s.session_id == session_id) {
                s.quality = quality;
                if bridge.is_connected() {
                    let _ = bridge
                        .send_command(&HelperCommand::SetQuality { quality })
                        .await;
                }
            }
        }
        ServerMessage::SelectMonitor {
            session_id,
            monitor_id,
        } => {
            if let Some(s) = active.as_mut().filter(|s| s.session_id == session_id) {
                s.monitor_id = monitor_id;
                if bridge.is_connected() {
                    let _ = bridge
                        .send_command(&HelperCommand::SetMonitor { monitor_id })
                        .await;
                }
            }
        }
        ServerMessage::RunShell {
            job_id,
            shell,
            command,
            timeout_secs,
        } => {
            let tx = outbound_tx.clone();
            tokio::spawn(async move {
                let bounded_timeout = u64::from(timeout_secs.clamp(1, 300));
                let chunk_tx = tx.clone();
                let result = run_oneshot_command(shell, &command, bounded_timeout, |sc| {
                    let _ = chunk_tx.try_send(AgentMessage::ShellOutputChunk {
                        job_id,
                        is_stderr: sc.is_stderr,
                        chunk: sc.chunk,
                    });
                })
                .await;

                let payload = match result {
                    Ok(out) => ShellResult {
                        job_id,
                        exit_code: (!out.timed_out).then_some(out.exit_code),
                        stdout: out.stdout,
                        stderr: out.stderr,
                        timed_out: out.timed_out,
                        truncated: out.truncated,
                        completed_at: Utc::now(),
                    },
                    Err(err) => ShellResult {
                        job_id,
                        exit_code: None,
                        stdout: String::new(),
                        stderr: err.to_string(),
                        timed_out: false,
                        truncated: false,
                        completed_at: Utc::now(),
                    },
                };
                let _ = tx.send(AgentMessage::ShellCompleted(payload)).await;
            });
        }
        ServerMessage::RequestInventory => {
            spawn_inventory_push(outbound_tx.clone());
        }
        ServerMessage::Revoke { .. } => {
            if active.take().is_some() && bridge.is_connected() {
                let _ = bridge.send_command(&HelperCommand::StopCapture).await;
            }
        }
        ServerMessage::TriggerUpdate {
            manifest,
            download_url,
        } => {
            if let Err(err) = validate_release_version(&manifest.version) {
                let _ = outbound_tx.try_send(AgentMessage::Error {
                    code: "update_invalid_version".into(),
                    message: format!("version={}; {err}", manifest.version),
                });
                return;
            }
            if update_in_progress
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let tx = outbound_tx.clone();
            let srv_url = server_url.to_string();
            let cur_ver = agent_version.to_string();
            let paths = update_paths.clone();
            let restart = restart_tx.clone();
            let guard = Arc::clone(update_in_progress);
            tokio::spawn(async move {
                let version_label = manifest.version.clone();
                let _ = tx
                    .send(AgentMessage::UpdateStatus(UpdateStatus {
                        version: version_label.clone(),
                        state: UpdateState::Downloading,
                        detail: None,
                        timestamp: Utc::now(),
                    }))
                    .await;

                let step_result = async {
                    let client = reqwest::Client::builder()
                        .timeout(Duration::from_secs(60))
                        .build()
                        .context("build HTTP client for update")?;
                    let payload = download_release_binary(
                        &client,
                        &srv_url,
                        &download_url,
                        MAX_RELEASE_BINARY_BYTES,
                    )
                    .await?;
                    let pubkey = load_release_pubkey()?;
                    tokio::task::spawn_blocking(move || {
                        apply_staged_update(
                            &paths,
                            &manifest,
                            &payload,
                            &pubkey,
                            &cur_ver,
                            DEFAULT_CHECKIN_DEADLINE,
                        )
                    })
                    .await
                    .context("join apply_staged_update task")?
                }
                .await;

                match step_result {
                    Ok(_) => {
                        let _ = restart.send(true);
                    }
                    Err(err) => {
                        guard.store(false, Ordering::SeqCst);
                        let _ = tx
                            .send(AgentMessage::Error {
                                code: "update_failed".into(),
                                message: format!("version={version_label}; {err}"),
                            })
                            .await;
                    }
                }
            });
        }
        ServerMessage::AuthChallenge { .. } | ServerMessage::AuthOk { .. } => {}
    }
}

fn spawn_inventory_push(outbound_tx: mpsc::Sender<AgentMessage>) {
    tokio::spawn(async move {
        if let Ok(inv) = tokio::task::spawn_blocking(collect_hardware_inventory).await {
            let _ = outbound_tx.try_send(AgentMessage::Inventory(Box::new(inv)));
        }
    });
}

/// Maintains the persistent outbound WSS connection with Ed25519
/// challenge-response auth, 30s heartbeat, exponential backoff (`2s..30s`),
/// binary remote frame streaming, and disk-backed FIFO offline queueing.
pub async fn run_ws_loop(
    cfg: WsLoopConfig,
    mut channels: WsMediaChannels,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut queue = OfflineQueue::open(&cfg.queue_dir, cfg.queue_max_bytes)?;
    let mut attempt = 0usize;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let session_result = connect_and_run_once(
            &cfg,
            &mut queue,
            &mut channels,
            &mut shutdown,
            &mut attempt,
        )
        .await;

        let _ = channels.control_tx.send(WsControlEvent::Disconnected);

        match session_result {
            Ok(WsSessionExit::Shutdown) => return Ok(()),
            Ok(WsSessionExit::Revoked(reason)) => {
                eprintln!("xentinel-service ws revoked (4403): {reason}");
                attempt = BACKOFF_STEPS_SECS.len() - 1;
            }
            Ok(WsSessionExit::Disconnected) => {}
            Err(err) => {
                eprintln!("xentinel-service ws error: {err:#}");
            }
        }

        while let Ok(msg) = channels.outbound_rx.try_recv() {
            let _ = queue.push(&msg);
        }
        while channels.outbound_binary_rx.try_recv().is_ok() {}

        let sleep = tokio::time::sleep(backoff_delay(attempt));
        tokio::pin!(sleep);
        attempt = attempt.saturating_add(1);
        let mut outbound_open = true;
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                maybe_msg = channels.outbound_rx.recv(), if outbound_open => {
                    match maybe_msg {
                        Some(msg) => {
                            let _ = queue.push(&msg);
                        }
                        None => outbound_open = false,
                    }
                }
            }
        }
    }
}

async fn connect_and_run_once(
    cfg: &WsLoopConfig,
    queue: &mut OfflineQueue,
    channels: &mut WsMediaChannels,
    shutdown: &mut watch::Receiver<bool>,
    attempt: &mut usize,
) -> Result<WsSessionExit> {
    // shortcut: direct TCP+SChannel WSS connect; add WinINET HTTP CONNECT proxy tunneling if endpoints require authenticated corporate proxies.
    let url = ws_url_for_device(&cfg.server_url, cfg.device_id)?;
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .with_context(|| format!("connect WSS {url}"))?;

    let challenge_frame = tokio::time::timeout(AUTH_WAIT_TIMEOUT, ws.next())
        .await
        .context("timed out waiting for AuthChallenge")?;
    let nonce_b64 = match challenge_frame {
        Some(Ok(WsMessage::Text(text))) => {
            let msg: ServerMessage =
                serde_json::from_str(&text).context("parse AuthChallenge")?;
            match msg {
                ServerMessage::AuthChallenge { nonce } => nonce,
                other => bail!("expected AuthChallenge, got {other:?}"),
            }
        }
        Some(Ok(WsMessage::Close(Some(cf)))) if u16::from(cf.code) == WS_CLOSE_REVOKED => {
            return Ok(WsSessionExit::Revoked(cf.reason.to_string()));
        }
        Some(Ok(WsMessage::Close(_))) | None => return Ok(WsSessionExit::Disconnected),
        Some(Ok(other)) => bail!("unexpected frame before auth: {other:?}"),
        Some(Err(err)) => return Err(err.into()),
    };

    let nonce = STANDARD
        .decode(nonce_b64.trim())
        .context("decode AuthChallenge nonce")?;
    let signature_b64 = STANDARD.encode(sign_bytes(&cfg.signing_key, &nonce));
    send_agent_msg(
        &mut ws,
        &AgentMessage::AuthResponse {
            device_id: cfg.device_id,
            signature_b64,
        },
    )
    .await?;

    let auth_ok_frame = tokio::time::timeout(AUTH_WAIT_TIMEOUT, ws.next())
        .await
        .context("timed out waiting for AuthOk")?;
    let heartbeat_secs = match auth_ok_frame {
        Some(Ok(WsMessage::Text(text))) => {
            let msg: ServerMessage = serde_json::from_str(&text).context("parse AuthOk")?;
            match msg {
                ServerMessage::AuthOk {
                    heartbeat_interval_secs,
                } => u64::from(heartbeat_interval_secs.max(1)),
                other => bail!("expected AuthOk, got {other:?}"),
            }
        }
        Some(Ok(WsMessage::Close(Some(cf)))) if u16::from(cf.code) == WS_CLOSE_REVOKED => {
            return Ok(WsSessionExit::Revoked(cf.reason.to_string()));
        }
        Some(Ok(WsMessage::Close(_))) | None => return Ok(WsSessionExit::Disconnected),
        Some(Ok(other)) => bail!("unexpected frame after AuthResponse: {other:?}"),
        Some(Err(err)) => return Err(err.into()),
    };

    *attempt = 0;

    while let Some(queued) = queue.peek()? {
        if send_agent_msg(&mut ws, &queued).await.is_err() {
            return Ok(WsSessionExit::Disconnected);
        }
        let _ = queue.pop_front()?;
    }

    let _ = channels.control_tx.send(WsControlEvent::Connected);

    let hb_duration = Duration::from_secs(if heartbeat_secs == 0 {
        DEFAULT_HEARTBEAT_SECS
    } else {
        heartbeat_secs
    });
    let mut heartbeat = tokio::time::interval(hb_duration);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut outbound_open = true;
    let mut bin_open = true;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let _ = ws.close(None).await;
                    return Ok(WsSessionExit::Shutdown);
                }
            }
            _ = heartbeat.tick() => {
                let screen_locked = active_console_session_id()
                    .ok()
                    .and_then(query_session_locked)
                    .unwrap_or(false);
                let hb = AgentMessage::Heartbeat {
                    agent_version: cfg.agent_version.clone(),
                    active_user: current_console_user(),
                    screen_locked,
                    idle_seconds: 0,
                    uptime_seconds: System::uptime(),
                    timestamp: Utc::now(),
                };
                if send_agent_msg(&mut ws, &hb).await.is_err() {
                    let _ = queue.push(&hb);
                    return Ok(WsSessionExit::Disconnected);
                }
            }
            maybe_out = channels.outbound_rx.recv(), if outbound_open => {
                match maybe_out {
                    Some(msg) => {
                        if send_agent_msg(&mut ws, &msg).await.is_err() {
                            let _ = queue.push(&msg);
                            return Ok(WsSessionExit::Disconnected);
                        }
                    }
                    None => outbound_open = false,
                }
            }
            maybe_bin = channels.outbound_binary_rx.recv(), if bin_open => {
                match maybe_bin {
                    Some(raw) => {
                        if ws.send(WsMessage::Binary(raw.into())).await.is_err() {
                            return Ok(WsSessionExit::Disconnected);
                        }
                    }
                    None => bin_open = false,
                }
            }
            maybe_in = ws.next() => {
                match maybe_in {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Ok(srv_msg) = serde_json::from_str::<ServerMessage>(&text) {
                            if let ServerMessage::Revoke { reason } = &srv_msg {
                                let _ = channels
                                    .control_tx
                                    .send(WsControlEvent::Message(srv_msg.clone()));
                                return Ok(WsSessionExit::Revoked(reason.clone()));
                            }
                            let _ = channels
                                .control_tx
                                .send(WsControlEvent::Message(srv_msg));
                        }
                    }
                    Some(Ok(WsMessage::Binary(data))) => {
                        let _ = channels.inbound_binary_tx.try_send(data.to_vec());
                    }
                    Some(Ok(WsMessage::Close(Some(cf)))) if u16::from(cf.code) == WS_CLOSE_REVOKED => {
                        return Ok(WsSessionExit::Revoked(cf.reason.to_string()));
                    }
                    Some(Ok(WsMessage::Close(_))) | None => {
                        return Ok(WsSessionExit::Disconnected);
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if ws.send(WsMessage::Pong(payload)).await.is_err() {
                            return Ok(WsSessionExit::Disconnected);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => return Ok(WsSessionExit::Disconnected),
                }
            }
        }
    }
}

async fn send_agent_msg(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    msg: &AgentMessage,
) -> Result<()> {
    let json = serde_json::to_string(msg).context("serialize AgentMessage")?;
    ws.send(WsMessage::Text(json.into()))
        .await
        .context("send WS frame")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_queue_enforces_fifo_cap() {
        let dir = std::env::temp_dir().join(format!("xentinel-q-test-{}", Uuid::new_v4()));
        let make_msg = |label: &str| AgentMessage::Error {
            code: "offline".into(),
            message: format!("{label}:{}", "x".repeat(80)),
        };
        let sample_len = serde_json::to_vec(&make_msg("m1")).unwrap().len();
        let cap = sample_len * 2 + 10;

        let mut q = OfflineQueue::open(&dir, cap).expect("open queue");
        q.push(&make_msg("m1")).expect("push m1");
        q.push(&make_msg("m2")).expect("push m2");
        q.push(&make_msg("m3")).expect("push m3");

        assert!(q.total_bytes() <= cap);
        assert_eq!(q.len(), 2);

        let mut reopened = OfflineQueue::open(&dir, cap).expect("reopen queue");
        let first = reopened.pop_front().expect("pop1").expect("msg");
        let second = reopened.pop_front().expect("pop2").expect("msg");
        assert!(reopened.pop_front().expect("pop3").is_none());

        match (first, second) {
            (AgentMessage::Error { message: a, .. }, AgentMessage::Error { message: b, .. }) => {
                assert!(a.starts_with("m2:"), "expected m2 first (m1 evicted), got {a}");
                assert!(b.starts_with("m3:"), "expected m3 second, got {b}");
            }
            other => panic!("unexpected messages: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws_url_and_backoff_progression() {
        let id = Uuid::new_v4();
        assert_eq!(
            ws_url_for_device("https://vps.example.com/", id).unwrap(),
            format!("wss://vps.example.com/ws/agent?device_id={id}")
        );
        assert_eq!(
            ws_url_for_device("http://127.0.0.1:8080", id).unwrap(),
            format!("ws://127.0.0.1:8080/ws/agent?device_id={id}")
        );
        assert!(ws_url_for_device("ftp://bad", id).is_err());

        let delays: Vec<u64> = (0..7).map(|i| backoff_delay(i).as_secs()).collect();
        assert_eq!(delays, vec![2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn remote_input_gate_allows_only_active_remote_control() {
        let sid = Uuid::new_v4();
        assert!(!should_inject_input(None, RemoteMode::RemoteControl));
        assert!(!should_inject_input(None, RemoteMode::LiveView));
        assert!(!should_inject_input(Some(sid), RemoteMode::LiveView));
        assert!(should_inject_input(Some(sid), RemoteMode::RemoteControl));
    }

    #[test]
    fn control_channel_delivers_stop_capture_and_disconnect_after_burst() {
        let (tx, mut rx) = mpsc::unbounded_channel::<WsControlEvent>();
        let sid = Uuid::new_v4();
        for _ in 0..100 {
            tx.send(WsControlEvent::Message(ServerMessage::RequestInventory))
                .expect("burst send must not drop");
        }
        tx.send(WsControlEvent::Message(ServerMessage::StopCapture {
            session_id: sid,
        }))
        .expect("StopCapture must not drop");
        tx.send(WsControlEvent::Disconnected)
            .expect("Disconnected must not drop");

        let mut saw_stop = false;
        let mut saw_disc = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                WsControlEvent::Message(ServerMessage::StopCapture { session_id })
                    if session_id == sid =>
                {
                    saw_stop = true;
                }
                WsControlEvent::Disconnected => saw_disc = true,
                _ => {}
            }
        }
        assert!(saw_stop, "StopCapture was dropped");
        assert!(saw_disc, "Disconnected was dropped");
    }

    #[test]
    fn offline_queue_prunes_stale_tmp_and_skips_corrupt_msg_entries() {
        let dir = std::env::temp_dir().join(format!("xentinel-q-corrupt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let stale_tmp = dir.join(".00000000000000000001.tmp");
        let corrupt_peek = dir.join("00000000000000000001.msg");
        let valid_after_peek = dir.join("00000000000000000002.msg");
        let corrupt_pop = dir.join("00000000000000000003.msg");
        let valid_after_pop = dir.join("00000000000000000004.msg");

        std::fs::write(&stale_tmp, b"partial-write").unwrap();
        std::fs::write(&corrupt_peek, b"{truncated-json").unwrap();
        let msg_a = AgentMessage::Error {
            code: "ok_a".into(),
            message: "valid-a".into(),
        };
        let msg_b = AgentMessage::Error {
            code: "ok_b".into(),
            message: "valid-b".into(),
        };
        std::fs::write(&valid_after_peek, serde_json::to_vec(&msg_a).unwrap()).unwrap();
        std::fs::write(&corrupt_pop, b"not-json-at-all").unwrap();
        std::fs::write(&valid_after_pop, serde_json::to_vec(&msg_b).unwrap()).unwrap();

        let mut q = OfflineQueue::open(&dir, DEFAULT_OFFLINE_QUEUE_MAX_BYTES).expect("open");
        assert!(!stale_tmp.exists(), "stale .tmp must be removed on open");

        let peeked = q.peek().expect("peek must skip corrupt entry").expect("msg_a");
        assert_eq!(peeked, msg_a);
        assert!(!corrupt_peek.exists(), "corrupt .msg must be deleted");

        let popped_a = q.pop_front().expect("pop_front a").expect("msg_a");
        assert_eq!(popped_a, msg_a);

        let popped_b = q
            .pop_front()
            .expect("pop_front must skip corrupt entry")
            .expect("msg_b");
        assert_eq!(popped_b, msg_b);
        assert!(!corrupt_pop.exists(), "corrupt .msg must be deleted");

        assert!(q.peek().expect("peek empty").is_none());
        assert!(q.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persist_rollback_after_ws_loop_exit_avoids_offline_queue_seq_collision() {
        let dir = std::env::temp_dir().join(format!("xentinel-q-race-{}", Uuid::new_v4()));
        let queue_dir = dir.join("queue");
        let (sk, _) = xentinel_protocol::auth::generate_keypair();
        let cfg = WsLoopConfig {
            server_url: "http://127.0.0.1:1".into(),
            device_id: Uuid::new_v4(),
            signing_key: sk,
            agent_version: "0.2.0".into(),
            queue_dir: queue_dir.clone(),
            queue_max_bytes: DEFAULT_OFFLINE_QUEUE_MAX_BYTES,
            update_paths: UpdatePaths::from_dirs(dir.join("install"), &dir),
        };
        let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(8);
        let (_bin_tx, outbound_binary_rx) = mpsc::channel::<Vec<u8>>(4);
        let (control_tx, _control_rx) = mpsc::unbounded_channel::<WsControlEvent>();
        let (inbound_binary_tx, _inbound_binary_rx) = mpsc::channel::<Vec<u8>>(4);
        let (stop_tx, stop_rx) = watch::channel(false);

        let ws_task = tokio::spawn(run_ws_loop(
            cfg,
            WsMediaChannels {
                outbound_rx,
                outbound_binary_rx,
                control_tx,
                inbound_binary_tx,
            },
            stop_rx,
        ));

        outbound_tx
            .send(AgentMessage::Error {
                code: "queued_before_rollback".into(),
                message: "keep-me".into(),
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = stop_tx.send(true);
        let _ = ws_task.await.unwrap();

        let rollback_msg = AgentMessage::UpdateStatus(UpdateStatus {
            version: "0.2.0".into(),
            state: UpdateState::RolledBack,
            detail: Some("deadline expired".into()),
            timestamp: Utc::now(),
        });
        persist_offline_message(&queue_dir, DEFAULT_OFFLINE_QUEUE_MAX_BYTES, &rollback_msg)
            .expect("persist rollback after ws_task exit");

        let mut reopened = OfflineQueue::open(&queue_dir, DEFAULT_OFFLINE_QUEUE_MAX_BYTES).unwrap();
        assert_eq!(reopened.len(), 2, "both messages must survive without seq collision");
        let first = reopened.pop_front().unwrap().unwrap();
        let second = reopened.pop_front().unwrap().unwrap();
        assert!(matches!(first, AgentMessage::Error { code, .. } if code == "queued_before_rollback"));
        assert!(matches!(second, AgentMessage::UpdateStatus(st) if st.state == UpdateState::RolledBack));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn runtime_preserves_rollback_and_restart_exit_when_shutdown_races_watchdog() {
        let dir = std::env::temp_dir().join(format!("xentinel-wd-race-{}", Uuid::new_v4()));
        let queue_dir = dir.join("queue");
        let (sk, _) = xentinel_protocol::auth::generate_keypair();
        let cfg = WsLoopConfig {
            server_url: "http://127.0.0.1:1".into(),
            device_id: Uuid::new_v4(),
            signing_key: sk,
            agent_version: "0.2.0".into(),
            queue_dir: queue_dir.clone(),
            queue_max_bytes: DEFAULT_OFFLINE_QUEUE_MAX_BYTES,
            update_paths: UpdatePaths::from_dirs(dir.join("install"), &dir),
        };
        let (checkin_tx, _checkin_rx) = watch::channel(false);
        let (outcome_tx, outcome_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Case 1: both outcome_tx and shutdown_tx are already signaled before run_agent_runtime polls.
        outcome_tx
            .send(Some(UpdateOutcome::RolledBack {
                version: "0.2.0".into(),
                reason: "timeout raced shutdown".into(),
            }))
            .unwrap();
        shutdown_tx.send(true).unwrap();

        let mut bridge = HelperBridge::new(
            format!(r"\\.\pipe\xentinel-unused-{}", Uuid::new_v4()),
            crate::session_mgr::BridgeMode::ConsoleDev,
            dir.join("no-helper.exe"),
        );
        let exit = run_agent_runtime(
            cfg,
            &mut bridge,
            shutdown_rx,
            Some(StartupWatchdogHandle {
                checkin_tx,
                outcome_rx,
            }),
        )
        .await
        .expect("run_agent_runtime exits cleanly");
        assert_eq!(exit, RuntimeExit::RestartForUpdate);

        let mut q = OfflineQueue::open(&queue_dir, DEFAULT_OFFLINE_QUEUE_MAX_BYTES).unwrap();
        assert_eq!(q.len(), 1);
        let msg = q.pop_front().unwrap().unwrap();
        assert!(matches!(
            msg,
            AgentMessage::UpdateStatus(UpdateStatus {
                ref version,
                state: UpdateState::RolledBack,
                ..
            }) if version == "0.2.0"
        ));

        // Case 2: simulates shutdown.changed() winning select! before watchdog_outcome_rx.changed(),
        // leaving pending_rollback_msg = None and exit_kind = Shutdown on loop break.
        let (ws_stop_tx, mut ws_stop_rx) = watch::channel(false);
        let ws_task = tokio::spawn(async move {
            let _ = ws_stop_rx.changed().await;
        });
        let (outcome_tx2, outcome_rx2) = watch::channel(Some(UpdateOutcome::RolledBack {
            version: "0.3.0".into(),
            reason: "shutdown won select".into(),
        }));
        let mut opt_rx = Some(outcome_rx2);
        let exit2 = finalize_rollback_after_ws_exit(
            &ws_stop_tx,
            ws_task,
            &mut opt_rx,
            None,
            RuntimeExit::Shutdown,
            &queue_dir,
            DEFAULT_OFFLINE_QUEUE_MAX_BYTES,
        )
        .await;
        drop(outcome_tx2);
        assert_eq!(exit2, RuntimeExit::RestartForUpdate);

        let mut q2 = OfflineQueue::open(&queue_dir, DEFAULT_OFFLINE_QUEUE_MAX_BYTES).unwrap();
        assert_eq!(q2.len(), 1);
        let msg2 = q2.pop_front().unwrap().unwrap();
        assert!(matches!(
            msg2,
            AgentMessage::UpdateStatus(UpdateStatus {
                ref version,
                state: UpdateState::RolledBack,
                ..
            }) if version == "0.3.0"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
