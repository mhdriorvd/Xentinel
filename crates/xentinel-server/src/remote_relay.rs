use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use uuid::Uuid;
use xentinel_protocol::frames::{encode_input_event, RemoteInputEvent, MAX_PACKET_SIZE};
use xentinel_protocol::messages::{QualityPreset, RemoteMode, ServerMessage, SpecialKey};

use crate::auth::{extract_client_ip, require_role, AdminRole, AuthAdmin};
use crate::db::{self, append_audit_log, NewAuditLog};
use crate::ws_hub::{AgentHub, HubError, RemoteAcquireError};
use crate::{ApiError, AppState};

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

const BINARY_SUB_CHANNEL_CAP: usize = 16;
const EVENT_SUB_CHANNEL_CAP: usize = 16;

#[derive(Debug, Deserialize)]
struct RemoteRelayQuery {
    mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AdminRelayCommand {
    SetMode {
        mode: RemoteMode,
    },
    SetQuality {
        quality: QualityPreset,
    },
    #[serde(alias = "select_monitor")]
    SetMonitor {
        monitor_id: u8,
    },
    SpecialKey {
        key: SpecialKey,
    },
    Ping,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/ws/admin/remote/{device_id}", get(ws_admin_remote_handler))
}

fn parse_mode_query(raw: Option<&str>) -> Result<RemoteMode, ApiError> {
    match raw.map(str::trim).unwrap_or("live") {
        "live" | "live_view" => Ok(RemoteMode::LiveView),
        "control" | "remote_control" => Ok(RemoteMode::RemoteControl),
        _ => Err(ApiError::bad_request(
            "Parameter mode tidak valid (gunakan 'live' atau 'control').",
        )),
    }
}

fn mode_str(mode: RemoteMode) -> &'static str {
    match mode {
        RemoteMode::LiveView => "live_view",
        RemoteMode::RemoteControl => "remote_control",
    }
}

struct RemoteSessionGuard {
    db: db::Db,
    hub: AgentHub,
    device_id: Uuid,
    conn_id: Uuid,
    session_id: Uuid,
    admin_id: Uuid,
    hostname: String,
    ip_address: String,
    started_at: Instant,
    active: bool,
    start_logged: bool,
    capture_started: bool,
}

impl RemoteSessionGuard {
    async fn finish(mut self, reason: &'static str) {
        if !self.active {
            return;
        }
        self.active = false;
        let duration_secs = self.started_at.elapsed().as_secs();

        self.hub
            .release_remote_session(self.device_id, self.conn_id, self.session_id);

        if self.capture_started {
            let _ = self
                .hub
                .send_to_device(
                    self.device_id,
                    &ServerMessage::StopCapture {
                        session_id: self.session_id,
                    },
                )
                .await;
        }

        if self.start_logged {
            let detail = format!("reason={reason} duration_secs={duration_secs}");
            let _ = append_audit_log(
                self.db.pool(),
                NewAuditLog {
                    admin_id: Some(self.admin_id),
                    device_id: Some(self.device_id),
                    action: "remote_session_end",
                    target_type: Some("device"),
                    target_id: Some(&self.device_id.to_string()),
                    target_label: Some(&self.hostname),
                    detail: Some(&detail),
                    ip_address: Some(&self.ip_address),
                    details_json: json!({
                        "session_id": self.session_id,
                        "reason": reason,
                        "duration_secs": duration_secs,
                    }),
                },
            )
            .await;
        }
    }
}

impl Drop for RemoteSessionGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let duration_secs = self.started_at.elapsed().as_secs();

        self.hub
            .release_remote_session(self.device_id, self.conn_id, self.session_id);

        if self.capture_started {
            let _ = self.hub.try_send_to_device(
                self.device_id,
                &ServerMessage::StopCapture {
                    session_id: self.session_id,
                },
            );
        }

        if self.start_logged {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let db = self.db.clone();
                let admin_id = self.admin_id;
                let device_id = self.device_id;
                let session_id = self.session_id;
                let hostname = self.hostname.clone();
                let ip_address = self.ip_address.clone();
                handle.spawn(async move {
                    let detail = format!("reason=dropped duration_secs={duration_secs}");
                    let _ = append_audit_log(
                        db.pool(),
                        NewAuditLog {
                            admin_id: Some(admin_id),
                            device_id: Some(device_id),
                            action: "remote_session_end",
                            target_type: Some("device"),
                            target_id: Some(&device_id.to_string()),
                            target_label: Some(&hostname),
                            detail: Some(&detail),
                            ip_address: Some(&ip_address),
                            details_json: json!({
                                "session_id": session_id,
                                "reason": "dropped",
                                "duration_secs": duration_secs,
                            }),
                        },
                    )
                    .await;
                });
            }
        }
    }
}

struct RemoteOperator(AuthAdmin);

impl FromRequestParts<AppState> for RemoteOperator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let admin = AuthAdmin::from_request_parts(parts, state).await?;
        require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;
        Ok(Self(admin))
    }
}

async fn ws_admin_remote_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RemoteOperator(admin): RemoteOperator,
    Path(device_id): Path<Uuid>,
    Query(query): Query<RemoteRelayQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let initial_mode = parse_mode_query(query.mode.as_deref())?;

    let device = db::find_device(state.db.pool(), device_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;
    if device.revoked {
        return Err(ApiError::conflict("Perangkat sudah di-revoke."));
    }

    let session_id = Uuid::new_v4();
    let (binary_tx, binary_rx) = mpsc::channel::<Vec<u8>>(BINARY_SUB_CHANNEL_CAP);
    let (event_tx, event_rx) = mpsc::channel::<String>(EVENT_SUB_CHANNEL_CAP);

    let conn_id = match state
        .hub
        .try_acquire_remote_session(device_id, session_id, binary_tx, event_tx)
    {
        Ok(id) => id,
        Err(RemoteAcquireError::Offline) => {
            return Err(ApiError::conflict("Perangkat sedang offline."));
        }
        Err(RemoteAcquireError::Busy) => {
            return Err(ApiError::conflict(
                "Perangkat sedang digunakan oleh sesi remote lain.",
            ));
        }
    };

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    let guard = RemoteSessionGuard {
        db: state.db.clone(),
        hub: state.hub.clone(),
        device_id,
        conn_id,
        session_id,
        admin_id: admin.id,
        hostname: device.hostname,
        ip_address: client_ip,
        started_at: Instant::now(),
        active: true,
        start_logged: false,
        capture_started: false,
    };

    Ok(ws
        .on_upgrade(move |socket| {
            handle_admin_remote_socket(state, guard, initial_mode, binary_rx, event_rx, socket)
        })
        .into_response())
}

async fn handle_admin_remote_socket(
    state: AppState,
    mut guard: RemoteSessionGuard,
    mut current_mode: RemoteMode,
    mut binary_rx: mpsc::Receiver<Vec<u8>>,
    mut event_rx: mpsc::Receiver<String>,
    mut socket: WebSocket,
) {
    let start_msg = ServerMessage::StartCapture {
        session_id: guard.session_id,
        mode: current_mode,
        quality: QualityPreset::Auto,
        monitor_id: 0,
    };
    if state.hub.send_to_device(guard.device_id, &start_msg).await.is_err() {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: 1011,
                reason: "agent disconnected".into(),
            })))
            .await;
        guard.finish("agent_send_failed").await;
        return;
    }
    guard.capture_started = true;

    let start_detail = format!("mode={}", mode_str(current_mode));
    let _ = append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(guard.admin_id),
            device_id: Some(guard.device_id),
            action: "remote_session_start",
            target_type: Some("device"),
            target_id: Some(&guard.device_id.to_string()),
            target_label: Some(&guard.hostname),
            detail: Some(&start_detail),
            ip_address: Some(&guard.ip_address),
            details_json: json!({
                "session_id": guard.session_id,
                "mode": mode_str(current_mode),
            }),
        },
    )
    .await;
    guard.start_logged = true;

    let ready = json!({
        "type": "session_ready",
        "session_id": guard.session_id,
        "device_id": guard.device_id,
        "mode": mode_str(current_mode),
        "quality": "auto",
        "monitor_id": 0,
    })
    .to_string();
    if socket.send(Message::Text(ready.into())).await.is_err() {
        guard.finish("admin_disconnected").await;
        return;
    }

    let idle_timeout = state.remote_idle_timeout;
    let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;
    let end_reason = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline) => {
                let msg = json!({
                    "type": "session_ended",
                    "reason": "idle_timeout",
                })
                .to_string();
                let _ = socket.send(Message::Text(msg.into())).await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 1000,
                        reason: "idle timeout".into(),
                    })))
                    .await;
                break "idle_timeout";
            }
            maybe_bin = binary_rx.recv() => {
                let Some(frame_bytes) = maybe_bin else {
                    let msg = json!({
                        "type": "session_ended",
                        "reason": "agent_disconnected",
                    })
                    .to_string();
                    let _ = socket.send(Message::Text(msg.into())).await;
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: 1011,
                            reason: "agent disconnected".into(),
                        })))
                        .await;
                    break "agent_disconnected";
                };
                // Zero-transcode binary forwarding from agent to admin browser.
                if socket.send(Message::Binary(frame_bytes.into())).await.is_err() {
                    break "admin_disconnected";
                }
            }
            maybe_ev = event_rx.recv() => {
                let Some(ev_json) = maybe_ev else {
                    break "agent_disconnected";
                };
                let is_capture_stopped = serde_json::from_str::<serde_json::Value>(&ev_json)
                    .ok()
                    .is_some_and(|v| {
                        v.get("type").and_then(serde_json::Value::as_str)
                            == Some("capture_stopped")
                            && v.get("session_id").and_then(serde_json::Value::as_str)
                                == Some(guard.session_id.to_string().as_str())
                    });
                if socket.send(Message::Text(ev_json.into())).await.is_err() {
                    break if is_capture_stopped {
                        "capture_stopped"
                    } else {
                        "admin_disconnected"
                    };
                }
                if is_capture_stopped {
                    guard.capture_started = false;
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: 1000,
                            reason: "capture stopped".into(),
                        })))
                        .await;
                    break "capture_stopped";
                }
            }
            maybe_in = socket.next() => {
                let Some(Ok(frame)) = maybe_in else {
                    break "admin_disconnected";
                };
                match frame {
                    Message::Binary(data) => {
                        idle_deadline = tokio::time::Instant::now() + idle_timeout;
                        if current_mode != RemoteMode::RemoteControl {
                            continue;
                        }
                        if data.is_empty() || data.len() > MAX_PACKET_SIZE {
                            continue;
                        }
                        match state
                            .hub
                            .send_binary_to_device(guard.device_id, data.to_vec())
                            .await
                        {
                            Ok(()) | Err(HubError::Backpressure(_)) => {}
                            Err(HubError::Offline(_) | HubError::Disconnected(_)) => {
                                break "agent_disconnected";
                            }
                            Err(HubError::Serialize(_)) => {}
                        }
                    }
                    Message::Text(text) => {
                        idle_deadline = tokio::time::Instant::now() + idle_timeout;
                        let Ok(cmd) = serde_json::from_str::<AdminRelayCommand>(&text) else {
                            if send_error(&mut socket, "invalid_command", "Perintah kontrol remote tidak valid.").await.is_err() {
                                break "admin_disconnected";
                            }
                            continue;
                        };
                        match cmd {
                            AdminRelayCommand::SetMode { mode } => {
                                if mode != current_mode {
                                    let prev = current_mode;
                                    current_mode = mode;
                                    if state
                                        .hub
                                        .send_to_device(
                                            guard.device_id,
                                            &ServerMessage::SetRemoteMode {
                                                session_id: guard.session_id,
                                                mode,
                                            },
                                        )
                                        .await
                                        .is_err()
                                    {
                                        break "agent_disconnected";
                                    }
                                    let detail = format!("{} -> {}", mode_str(prev), mode_str(mode));
                                    let _ = append_audit_log(
                                        state.db.pool(),
                                        NewAuditLog {
                                            admin_id: Some(guard.admin_id),
                                            device_id: Some(guard.device_id),
                                            action: "remote_mode_changed",
                                            target_type: Some("device"),
                                            target_id: Some(&guard.device_id.to_string()),
                                            target_label: Some(&guard.hostname),
                                            detail: Some(&detail),
                                            ip_address: Some(&guard.ip_address),
                                            details_json: json!({
                                                "session_id": guard.session_id,
                                                "from": mode_str(prev),
                                                "to": mode_str(mode),
                                            }),
                                        },
                                    )
                                    .await;
                                }
                                let ack = json!({
                                    "type": "mode_changed",
                                    "mode": mode_str(current_mode),
                                })
                                .to_string();
                                if socket.send(Message::Text(ack.into())).await.is_err() {
                                    break "admin_disconnected";
                                }
                            }
                            AdminRelayCommand::SetQuality { quality } => {
                                if state
                                    .hub
                                    .send_to_device(
                                        guard.device_id,
                                        &ServerMessage::SetQuality {
                                            session_id: guard.session_id,
                                            quality,
                                        },
                                    )
                                    .await
                                    .is_err()
                                {
                                    break "agent_disconnected";
                                }
                            }
                            AdminRelayCommand::SetMonitor { monitor_id } => {
                                if state
                                    .hub
                                    .send_to_device(
                                        guard.device_id,
                                        &ServerMessage::SelectMonitor {
                                            session_id: guard.session_id,
                                            monitor_id,
                                        },
                                    )
                                    .await
                                    .is_err()
                                {
                                    break "agent_disconnected";
                                }
                            }
                            AdminRelayCommand::SpecialKey { key } => {
                                if current_mode != RemoteMode::RemoteControl {
                                    if send_error(
                                        &mut socket,
                                        "live_view_read_only",
                                        "Aktifkan mode Remote Control untuk mengirim tombol khusus.",
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break "admin_disconnected";
                                    }
                                    continue;
                                }
                                let Ok(encoded) =
                                    encode_input_event(&RemoteInputEvent::SpecialKey(key))
                                else {
                                    continue;
                                };
                                match state
                                    .hub
                                    .send_binary_to_device(guard.device_id, encoded)
                                    .await
                                {
                                    Ok(()) | Err(HubError::Backpressure(_)) => {}
                                    Err(HubError::Offline(_) | HubError::Disconnected(_)) => {
                                        break "agent_disconnected";
                                    }
                                    Err(HubError::Serialize(_)) => {}
                                }
                            }
                            AdminRelayCommand::Ping => {
                                if socket
                                    .send(Message::Text(r#"{"type":"pong"}"#.into()))
                                    .await
                                    .is_err()
                                {
                                    break "admin_disconnected";
                                }
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break "admin_disconnected";
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => break "admin_disconnected",
                }
            }
        }
    };

    guard.finish(end_reason).await;
    let _ = socket.close().await;
}

async fn send_error(socket: &mut WebSocket, code: &str, message: &str) -> Result<(), axum::Error> {
    let payload = json!({
        "type": "error",
        "code": code,
        "message": message,
    })
    .to_string();
    socket.send(Message::Text(payload.into())).await
}
