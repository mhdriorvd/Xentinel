use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;
use xentinel_protocol::auth::{verify_signature, VerifyingKey};
use xentinel_protocol::messages::{AgentMessage, ServerMessage};

use crate::db;
use crate::{ApiError, AppState};

pub const HEARTBEAT_INTERVAL_SECS: u32 = 30;
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
pub const WS_CLOSE_AUTH_FAILED: u16 = 4401;
pub const WS_CLOSE_REVOKED: u16 = 4403;
pub const MAX_WS_CLOSE_REASON_BYTES: usize = 123;

const AGENT_CHANNEL_CAP: usize = 64;

#[derive(Debug, Error)]
pub enum HubError {
    #[error("device {0} is offline")]
    Offline(Uuid),
    #[error("outbound channel closed for device {0}")]
    Disconnected(Uuid),
    #[error("outbound channel full for device {0}")]
    Backpressure(Uuid),
    #[error("failed to serialize server message: {0}")]
    Serialize(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAcquireError {
    Offline,
    Busy,
}

#[derive(Debug, Clone)]
pub struct AgentPresence {
    pub connected: bool,
    pub screen_locked: bool,
    pub idle_seconds: u64,
    pub live_view_active: bool,
    pub last_seen_at: DateTime<Utc>,
    pub agent_version: Option<String>,
    pub active_user: Option<String>,
}

enum AgentOutbound {
    Text(String),
    Binary(Vec<u8>),
}

struct AgentConnection {
    conn_id: Uuid,
    tx: mpsc::Sender<AgentOutbound>,
    close_tx: watch::Sender<Option<(u16, String)>>,
    binary_tx: Option<mpsc::Sender<Vec<u8>>>,
    remote_event_tx: Option<mpsc::Sender<String>>,
    active_remote_session_id: Option<Uuid>,
    screen_locked: bool,
    idle_seconds: u64,
    live_view_active: bool,
    last_seen_at: DateTime<Utc>,
    agent_version: Option<String>,
    active_user: Option<String>,
}

impl AgentConnection {
    fn snapshot(&self) -> AgentPresence {
        AgentPresence {
            connected: true,
            screen_locked: self.screen_locked,
            idle_seconds: self.idle_seconds,
            live_view_active: self.live_view_active,
            last_seen_at: self.last_seen_at,
            agent_version: self.agent_version.clone(),
            active_user: self.active_user.clone(),
        }
    }
}

#[derive(Clone, Default)]
pub struct AgentHub {
    inner: Arc<RwLock<HashMap<Uuid, AgentConnection>>>,
}

impl AgentHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn register(
        &self,
        device_id: Uuid,
        conn_id: Uuid,
        tx: mpsc::Sender<AgentOutbound>,
        close_tx: watch::Sender<Option<(u16, String)>>,
    ) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let conn = AgentConnection {
            conn_id,
            tx,
            close_tx,
            binary_tx: None,
            remote_event_tx: None,
            active_remote_session_id: None,
            screen_locked: false,
            idle_seconds: 0,
            live_view_active: false,
            last_seen_at: Utc::now(),
            agent_version: None,
            active_user: None,
        };
        if let Some(prev) = map.insert(device_id, conn) {
            let _ = prev
                .close_tx
                .send(Some((1000, "replaced by newer connection".to_string())));
        }
    }

    fn unregister(&self, device_id: Uuid, conn_id: Uuid) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if map.get(&device_id).is_some_and(|c| c.conn_id == conn_id) {
            map.remove(&device_id);
        }
    }

    fn record_heartbeat(
        &self,
        device_id: Uuid,
        conn_id: Uuid,
        agent_version: String,
        active_user: Option<String>,
        screen_locked: bool,
        idle_seconds: u64,
    ) -> bool {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(conn) = map.get_mut(&device_id) else {
            return false;
        };
        if conn.conn_id != conn_id {
            return false;
        }
        conn.agent_version = Some(agent_version);
        if active_user.is_some() {
            conn.active_user = active_user;
        }
        conn.screen_locked = screen_locked;
        conn.idle_seconds = idle_seconds;
        conn.last_seen_at = Utc::now();
        true
    }

    fn touch_seen(&self, device_id: Uuid, conn_id: Uuid) -> bool {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(conn) = map.get_mut(&device_id) else {
            return false;
        };
        if conn.conn_id != conn_id {
            return false;
        }
        conn.last_seen_at = Utc::now();
        true
    }

    fn set_agent_version(&self, device_id: Uuid, conn_id: Uuid, version: String) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = map.get_mut(&device_id) {
            if conn.conn_id == conn_id {
                conn.agent_version = Some(version);
                conn.last_seen_at = Utc::now();
            }
        }
    }

    pub fn is_online(&self, device_id: Uuid) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&device_id)
    }

    pub fn online_count(&self) -> i64 {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len() as i64
    }

    pub fn presence(&self, device_id: Uuid) -> Option<AgentPresence> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device_id)
            .map(AgentConnection::snapshot)
    }

    pub fn all_presence(&self) -> HashMap<Uuid, AgentPresence> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, conn)| (*id, conn.snapshot()))
            .collect()
    }

    pub async fn send_to_device(
        &self,
        device_id: Uuid,
        msg: &ServerMessage,
    ) -> Result<(), HubError> {
        let payload =
            serde_json::to_string(msg).map_err(|e| HubError::Serialize(e.to_string()))?;
        let tx = {
            let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
            map.get(&device_id)
                .map(|c| c.tx.clone())
                .ok_or(HubError::Offline(device_id))?
        };
        tx.send(AgentOutbound::Text(payload))
            .await
            .map_err(|_| HubError::Disconnected(device_id))
    }

    pub fn try_send_to_device(
        &self,
        device_id: Uuid,
        msg: &ServerMessage,
    ) -> Result<(), HubError> {
        let payload =
            serde_json::to_string(msg).map_err(|e| HubError::Serialize(e.to_string()))?;
        let tx = {
            let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
            map.get(&device_id)
                .map(|c| c.tx.clone())
                .ok_or(HubError::Offline(device_id))?
        };
        tx.try_send(AgentOutbound::Text(payload)).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => HubError::Backpressure(device_id),
            mpsc::error::TrySendError::Closed(_) => HubError::Disconnected(device_id),
        })
    }

    pub async fn send_binary_to_device(
        &self,
        device_id: Uuid,
        payload: Vec<u8>,
    ) -> Result<(), HubError> {
        let tx = {
            let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
            map.get(&device_id)
                .map(|c| c.tx.clone())
                .ok_or(HubError::Offline(device_id))?
        };
        tx.try_send(AgentOutbound::Binary(payload)).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => HubError::Backpressure(device_id),
            mpsc::error::TrySendError::Closed(_) => HubError::Disconnected(device_id),
        })
    }

    /// Immediately removes the device from the live registry and signals its
    /// WebSocket writer task to send close code `4403` (revoked).
    pub fn disconnect_device(&self, device_id: Uuid, reason: &str) -> bool {
        let removed = self
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&device_id);
        let Some(conn) = removed else {
            return false;
        };
        if let Ok(revoke_json) = serde_json::to_string(&ServerMessage::Revoke {
            reason: reason.to_string(),
        }) {
            let _ = conn.tx.try_send(AgentOutbound::Text(revoke_json));
        }
        let _ = conn
            .close_tx
            .send(Some((WS_CLOSE_REVOKED, truncate_ws_close_reason(reason))));
        true
    }

    /// Atomically acquires exclusive remote session ownership on the currently
    /// connected agent, returning its `conn_id` so cleanup never clears a newer
    /// connection's session.
    pub fn try_acquire_remote_session(
        &self,
        device_id: Uuid,
        session_id: Uuid,
        binary_tx: mpsc::Sender<Vec<u8>>,
        event_tx: mpsc::Sender<String>,
    ) -> Result<Uuid, RemoteAcquireError> {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let conn = map.get_mut(&device_id).ok_or(RemoteAcquireError::Offline)?;
        if conn.active_remote_session_id.is_some() {
            return Err(RemoteAcquireError::Busy);
        }
        conn.active_remote_session_id = Some(session_id);
        conn.binary_tx = Some(binary_tx);
        conn.remote_event_tx = Some(event_tx);
        conn.live_view_active = true;
        Ok(conn.conn_id)
    }

    pub fn release_remote_session(
        &self,
        device_id: Uuid,
        conn_id: Uuid,
        session_id: Uuid,
    ) -> bool {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(conn) = map.get_mut(&device_id) else {
            return false;
        };
        if conn.conn_id != conn_id || conn.active_remote_session_id != Some(session_id) {
            return false;
        }
        conn.active_remote_session_id = None;
        conn.binary_tx = None;
        conn.remote_event_tx = None;
        conn.live_view_active = false;
        true
    }

    fn forward_remote_event(
        &self,
        device_id: Uuid,
        conn_id: Uuid,
        session_id: Option<Uuid>,
        payload: String,
    ) {
        let tx = {
            let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = map.get_mut(&device_id) else {
                return;
            };
            if conn.conn_id != conn_id {
                return;
            }
            conn.last_seen_at = Utc::now();
            if let Some(sid) = session_id {
                if conn.active_remote_session_id != Some(sid) {
                    return;
                }
            }
            conn.remote_event_tx.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.try_send(payload);
        }
    }

    /// Attaches a binary frame subscriber (used by Task 6 remote relay).
    pub fn attach_binary_subscriber(
        &self,
        device_id: Uuid,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> bool {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let Some(conn) = map.get_mut(&device_id) else {
            return false;
        };
        conn.binary_tx = Some(tx);
        true
    }

    pub fn detach_binary_subscriber(&self, device_id: Uuid) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = map.get_mut(&device_id) {
            conn.binary_tx = None;
            conn.live_view_active = false;
        }
    }

    pub fn set_live_view_active(&self, device_id: Uuid, active: bool) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = map.get_mut(&device_id) {
            conn.live_view_active = active;
        }
    }

    fn forward_binary(&self, device_id: Uuid, conn_id: Uuid, payload: Vec<u8>) {
        let sub = {
            let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = map.get_mut(&device_id) else {
                return;
            };
            if conn.conn_id != conn_id {
                return;
            }
            conn.last_seen_at = Utc::now();
            conn.binary_tx.clone()
        };
        if let Some(tx) = sub {
            // Non-blocking drop keeps a slow viewer tab from stalling the agent loop.
            let _ = tx.try_send(payload);
        }
    }
}

pub async fn send_to_device(
    hub: &AgentHub,
    device_id: Uuid,
    msg: &ServerMessage,
) -> Result<(), HubError> {
    hub.send_to_device(device_id, msg).await
}

#[derive(Debug, Deserialize)]
struct WsAgentQuery {
    device_id: Uuid,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/ws/agent", get(ws_agent_handler))
}

async fn ws_agent_handler(
    State(state): State<AppState>,
    Query(query): Query<WsAgentQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let device = db::find_device_auth(state.db.pool(), query.device_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;

    Ok(ws
        .on_upgrade(move |socket| handle_agent_socket(state, query.device_id, device, socket))
        .into_response())
}

async fn handle_agent_socket(
    state: AppState,
    device_id: Uuid,
    initial_device: db::DeviceAuthRow,
    mut socket: WebSocket,
) {
    // Review Focus #2: reject revoked devices immediately with WS close 4403 before
    // sending a challenge, accepting heartbeats, or registering online.
    if initial_device.revoked {
        send_close(&mut socket, WS_CLOSE_REVOKED, "device revoked").await;
        return;
    }

    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let challenge = ServerMessage::AuthChallenge {
        nonce: STANDARD.encode(nonce),
    };
    let Ok(challenge_json) = serde_json::to_string(&challenge) else {
        send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "challenge error").await;
        return;
    };
    if socket.send(Message::Text(challenge_json.into())).await.is_err() {
        return;
    }

    let auth_frame = match tokio::time::timeout(AUTH_TIMEOUT, socket.recv()).await {
        Ok(Some(Ok(msg))) => msg,
        _ => {
            send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "auth timeout").await;
            return;
        }
    };

    let (claimed_id, signature_b64) = match auth_frame {
        Message::Text(text) => match serde_json::from_str::<AgentMessage>(&text) {
            Ok(AgentMessage::AuthResponse {
                device_id,
                signature_b64,
            }) => (device_id, signature_b64),
            _ => {
                send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "expected auth_response").await;
                return;
            }
        },
        _ => {
            send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "expected text auth_response").await;
            return;
        }
    };

    if claimed_id != device_id {
        send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "device_id mismatch").await;
        return;
    }

    // Re-check device status and key right after challenge response in case the
    // device was revoked or re-enrolled during the handshake window.
    let current = match db::find_device_auth(state.db.pool(), device_id).await {
        Ok(Some(row)) => row,
        _ => {
            send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "device unavailable").await;
            return;
        }
    };
    if current.revoked {
        send_close(&mut socket, WS_CLOSE_REVOKED, "device revoked").await;
        return;
    }

    let Ok(verifying_key) = parse_verifying_key_b64(&current.public_key) else {
        send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "invalid stored key").await;
        return;
    };
    let Ok(sig_bytes) = STANDARD.decode(&signature_b64) else {
        send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "invalid signature encoding").await;
        return;
    };
    if verify_signature(&verifying_key, &nonce, &sig_bytes).is_err() {
        send_close(&mut socket, WS_CLOSE_AUTH_FAILED, "signature verification failed").await;
        return;
    }

    let conn_id = Uuid::new_v4();
    let (out_tx, mut out_rx) = mpsc::channel::<AgentOutbound>(AGENT_CHANNEL_CAP);
    let (close_tx, mut close_rx) = watch::channel::<Option<(u16, String)>>(None);

    state.hub.register(device_id, conn_id, out_tx, close_tx);

    // Double-check barrier closing the race with concurrent revoke:
    // revoke updates DB first then calls disconnect_device; connect registers first
    // then re-checks DB revoked flag.
    match db::is_device_revoked(state.db.pool(), device_id).await {
        Ok(Some(false)) => {}
        _ => {
            state.hub.unregister(device_id, conn_id);
            send_close(&mut socket, WS_CLOSE_REVOKED, "device revoked").await;
            return;
        }
    }

    let _ = db::mark_device_seen(state.db.pool(), device_id).await;

    let (mut ws_tx, mut ws_rx) = socket.split();
    let auth_ok = serde_json::to_string(&ServerMessage::AuthOk {
        heartbeat_interval_secs: HEARTBEAT_INTERVAL_SECS,
    })
    .expect("serialize AuthOk");
    if ws_tx.send(Message::Text(auth_ok.into())).await.is_err() {
        state.hub.unregister(device_id, conn_id);
        return;
    }

    if let Ok(Some(pending)) = db::find_pending_release_for_device(state.db.pool(), device_id).await
    {
        let trigger = ServerMessage::TriggerUpdate {
            manifest: xentinel_protocol::auth::ReleaseManifest {
                version: pending.version.clone(),
                sha256: pending.sha256,
                size_bytes: pending.size_bytes.max(0) as u64,
                signature: pending.signature_b64,
            },
            download_url: format!("/api/v1/agent/releases/{}/binary", pending.version),
        };
        let _ = state.hub.try_send_to_device(device_id, &trigger);
    }

    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<()>();
    let _writer = tokio::spawn(async move {
        let mut pending_close: Option<(u16, String)> = None;
        loop {
            tokio::select! {
                biased;
                _ = close_rx.changed() => {
                    pending_close = close_rx.borrow().clone();
                    break;
                }
                maybe_msg = out_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        // `register`/`disconnect_device` may drop `tx` and `close_tx` together;
                        // always inspect `close_rx` before exiting so CloseFrame(1000/4403) is sent.
                        pending_close = close_rx.borrow().clone();
                        break;
                    };
                    let frame = match msg {
                        AgentOutbound::Text(t) => Message::Text(t.into()),
                        AgentOutbound::Binary(b) => Message::Binary(b.into()),
                    };
                    if ws_tx.send(frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        if let Some((code, reason)) = pending_close {
            // Flush any queued final control message (e.g. Revoke) before closing.
            while let Ok(pending) = out_rx.try_recv() {
                if let AgentOutbound::Text(text) = pending {
                    let _ = ws_tx.send(Message::Text(text.into())).await;
                }
            }
            let _ = ws_tx
                .send(Message::Close(Some(CloseFrame {
                    code,
                    reason: truncate_ws_close_reason(&reason).into(),
                })))
                .await;
        }
        let _ = ws_tx.flush().await;
        let _ = writer_done_tx.send(());
    });

    loop {
        let next_frame = tokio::select! {
            biased;
            _ = &mut writer_done_rx => break,
            res = tokio::time::timeout(HEARTBEAT_TIMEOUT, ws_rx.next()) => match res {
                Ok(Some(Ok(frame))) => frame,
                _ => break,
            },
        };

        match next_frame {
            Message::Text(text) => {
                let Ok(msg) = serde_json::from_str::<AgentMessage>(&text) else {
                    continue;
                };
                match msg {
                    AgentMessage::Heartbeat {
                        agent_version,
                        active_user,
                        screen_locked,
                        idle_seconds,
                        uptime_seconds,
                        ..
                    } => {
                        if !state.hub.record_heartbeat(
                            device_id,
                            conn_id,
                            agent_version.clone(),
                            active_user.clone(),
                            screen_locked,
                            idle_seconds,
                        ) {
                            break;
                        }
                        let _ = db::update_device_heartbeat(
                            state.db.pool(),
                            device_id,
                            &agent_version,
                            active_user.as_deref(),
                            screen_locked,
                            idle_seconds,
                            uptime_seconds,
                        )
                        .await;
                    }
                    AgentMessage::Inventory(inv) => {
                        if !state.hub.touch_seen(device_id, conn_id) {
                            break;
                        }
                        let _ = db::update_device_inventory(state.db.pool(), device_id, &inv).await;
                    }
                    AgentMessage::ShellOutputChunk {
                        job_id,
                        is_stderr,
                        chunk,
                    } => {
                        if !state.hub.touch_seen(device_id, conn_id) {
                            break;
                        }
                        let _ = db::append_shell_job_chunk(
                            state.db.pool(),
                            device_id,
                            job_id,
                            is_stderr,
                            &chunk,
                            db::MAX_SHELL_OUTPUT_BYTES,
                        )
                        .await;
                    }
                    AgentMessage::ShellCompleted(result) => {
                        if !state.hub.touch_seen(device_id, conn_id) {
                            break;
                        }
                        let _ = db::complete_shell_job(
                            state.db.pool(),
                            device_id,
                            &result,
                            db::MAX_SHELL_OUTPUT_BYTES,
                        )
                        .await;
                    }
                    AgentMessage::Monitors { monitors } => {
                        let payload = serde_json::json!({
                            "type": "monitors",
                            "monitors": monitors,
                        })
                        .to_string();
                        state
                            .hub
                            .forward_remote_event(device_id, conn_id, None, payload);
                    }
                    AgentMessage::CaptureStopped { session_id, reason } => {
                        let payload = serde_json::json!({
                            "type": "capture_stopped",
                            "session_id": session_id,
                            "reason": reason,
                        })
                        .to_string();
                        state
                            .hub
                            .forward_remote_event(device_id, conn_id, Some(session_id), payload);
                    }
                    AgentMessage::Error { code, message } => {
                        if code == "update_failed" || code == "update_invalid_version" {
                            let (parsed_ver, reason) = parse_update_error_message(&message);
                            let valid_ver = parsed_ver
                                .filter(|v| crate::validate_release_version(v).is_ok());
                            let recorded_ver = if let Some(ref ver) = valid_ver {
                                db::record_device_update_failure(
                                    state.db.pool(),
                                    device_id,
                                    Some(ver.as_str()),
                                    reason,
                                )
                                .await
                                .ok()
                                .flatten()
                                .or_else(|| Some(ver.clone()))
                            } else {
                                None
                            };
                            let _ = db::append_audit_log(
                                state.db.pool(),
                                db::NewAuditLog {
                                    admin_id: None,
                                    device_id: Some(device_id),
                                    action: "device_update_failed",
                                    target_type: Some("agent_release"),
                                    target_id: recorded_ver.as_deref(),
                                    target_label: recorded_ver.as_deref(),
                                    detail: Some(reason),
                                    ip_address: None,
                                    details_json: serde_json::json!({
                                        "code": code,
                                        "version": recorded_ver,
                                        "reason": reason,
                                    }),
                                },
                            )
                            .await;
                        }
                        let payload = serde_json::json!({
                            "type": "error",
                            "code": code,
                            "message": message,
                        })
                        .to_string();
                        state
                            .hub
                            .forward_remote_event(device_id, conn_id, None, payload);
                    }
                    AgentMessage::UpdateStatus(status) => {
                        if !state.hub.touch_seen(device_id, conn_id) {
                            break;
                        }
                        if crate::validate_release_version(&status.version).is_ok() {
                            let recorded = db::record_device_update_status(
                                state.db.pool(),
                                device_id,
                                &status.version,
                                status.state,
                                status.detail.as_deref(),
                                status.timestamp,
                            )
                            .await
                            .unwrap_or(false);
                            if recorded {
                                if status.state == xentinel_protocol::messages::UpdateState::Updated
                                {
                                    state.hub.set_agent_version(
                                        device_id,
                                        conn_id,
                                        status.version.clone(),
                                    );
                                    let _ = db::append_audit_log(
                                        state.db.pool(),
                                        db::NewAuditLog {
                                            admin_id: None,
                                            device_id: Some(device_id),
                                            action: "device_update_updated",
                                            target_type: Some("agent_release"),
                                            target_id: Some(&status.version),
                                            target_label: Some(&status.version),
                                            detail: status.detail.as_deref(),
                                            ip_address: None,
                                            details_json: serde_json::json!({
                                                "version": status.version,
                                                "state": "updated",
                                            }),
                                        },
                                    )
                                    .await;
                                } else if status.state
                                    == xentinel_protocol::messages::UpdateState::RolledBack
                                {
                                    let _ = db::append_audit_log(
                                        state.db.pool(),
                                        db::NewAuditLog {
                                            admin_id: None,
                                            device_id: Some(device_id),
                                            action: "device_update_rolled_back",
                                            target_type: Some("agent_release"),
                                            target_id: Some(&status.version),
                                            target_label: Some(&status.version),
                                            detail: status.detail.as_deref(),
                                            ip_address: None,
                                            details_json: serde_json::json!({
                                                "version": status.version,
                                                "state": "rolled_back",
                                                "reason": status.detail,
                                            }),
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    _ => {
                        if !state.hub.touch_seen(device_id, conn_id) {
                            break;
                        }
                    }
                }
            }
            Message::Binary(data) => {
                state.hub.forward_binary(device_id, conn_id, data.to_vec());
            }
            Message::Pong(_) | Message::Ping(_) => {
                if !state.hub.touch_seen(device_id, conn_id) {
                    break;
                }
            }
            Message::Close(_) => break,
        }
    }

    // Do not abort `_writer`: unregister drops `out_tx`/`close_tx` so it exits
    // cleanly right after flushing any queued CloseFrame(4403/1000).
    state.hub.unregister(device_id, conn_id);
}

fn parse_update_error_message(message: &str) -> (Option<String>, &str) {
    if let Some(rest) = message.strip_prefix("version=") {
        if let Some((ver, detail)) = rest.split_once("; ") {
            let trimmed_ver = ver.trim();
            if !trimmed_ver.is_empty() {
                return (Some(trimmed_ver.to_string()), detail.trim());
            }
        }
    }
    (None, message.trim())
}

pub fn truncate_ws_close_reason(reason: &str) -> String {
    if reason.len() <= MAX_WS_CLOSE_REASON_BYTES {
        return reason.to_string();
    }
    let mut end = MAX_WS_CLOSE_REASON_BYTES;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_string()
}

pub fn parse_verifying_key_b64(public_key_b64: &str) -> Result<VerifyingKey, &'static str> {
    let bytes = STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| "invalid base64")?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "expected 32-byte public key")?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "invalid Ed25519 verifying key")
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: &str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: truncate_ws_close_reason(reason).into(),
        })))
        .await;
    let _ = socket.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_ws_close_reason_respects_rfc6455_and_utf8_boundaries() {
        assert_eq!(truncate_ws_close_reason("device revoked"), "device revoked");

        let ascii_200 = "a".repeat(200);
        let truncated_ascii = truncate_ws_close_reason(&ascii_200);
        assert_eq!(truncated_ascii.len(), MAX_WS_CLOSE_REASON_BYTES);

        // 122 ASCII bytes + 4-byte emoji (126 bytes total): must truncate to 122 bytes.
        let boundary = format!("{}🔒X", "x".repeat(122));
        let truncated_utf8 = truncate_ws_close_reason(&boundary);
        assert_eq!(truncated_utf8.len(), 122);
        assert!(truncated_utf8.chars().all(|c| c == 'x'));

        let multi_byte = "é".repeat(80);
        let truncated_multi = truncate_ws_close_reason(&multi_byte);
        assert!(truncated_multi.len() <= MAX_WS_CLOSE_REASON_BYTES);
        assert_eq!(truncated_multi.len(), 122);
    }
}
