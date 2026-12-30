use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;
use xentinel_protocol::auth::{sign_bytes, SigningKey};
use xentinel_protocol::messages::{AgentMessage, ServerMessage};

pub const DEFAULT_OFFLINE_QUEUE_MAX_BYTES: usize = 100 * 1024 * 1024;
pub const BACKOFF_STEPS_SECS: [u64; 5] = [2, 4, 8, 16, 30];
pub const WS_CLOSE_REVOKED: u16 = 4403;

const DEFAULT_HEARTBEAT_SECS: u64 = 30;
const AUTH_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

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
            // Single message larger than queue cap; drop to uphold strict size limit.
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

    pub fn peek(&self) -> Result<Option<AgentMessage>> {
        let Some(front) = self.entries.front() else {
            return Ok(None);
        };
        let bytes = std::fs::read(&front.path)
            .with_context(|| format!("read queued message {}", front.path.display()))?;
        let msg = serde_json::from_slice(&bytes).context("deserialize queued message")?;
        Ok(Some(msg))
    }

    pub fn pop_front(&mut self) -> Result<Option<AgentMessage>> {
        let Some(front) = self.entries.pop_front() else {
            return Ok(None);
        };
        self.total_bytes = self.total_bytes.saturating_sub(front.len);
        let bytes = std::fs::read(&front.path)
            .with_context(|| format!("read queued message {}", front.path.display()))?;
        let _ = std::fs::remove_file(&front.path);
        let msg = serde_json::from_slice(&bytes).context("deserialize queued message")?;
        Ok(Some(msg))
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
}

/// Maintains the persistent outbound WSS connection with Ed25519
/// challenge-response auth, 30s heartbeat, exponential backoff (`2s..30s`),
/// and disk-backed FIFO offline queueing.
pub async fn run_ws_loop(
    cfg: WsLoopConfig,
    mut outbound_rx: mpsc::Receiver<AgentMessage>,
    server_msg_tx: mpsc::Sender<ServerMessage>,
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
            &mut outbound_rx,
            &server_msg_tx,
            &mut shutdown,
            &mut attempt,
        )
        .await;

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

        // Drain any messages queued while offline before sleeping for backoff.
        while let Ok(msg) = outbound_rx.try_recv() {
            let _ = queue.push(&msg);
        }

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
                maybe_msg = outbound_rx.recv(), if outbound_open => {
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
    outbound_rx: &mut mpsc::Receiver<AgentMessage>,
    server_msg_tx: &mpsc::Sender<ServerMessage>,
    shutdown: &mut watch::Receiver<bool>,
    attempt: &mut usize,
) -> Result<WsSessionExit> {
    // shortcut: direct TCP+SChannel WSS connect; add WinINET HTTP CONNECT proxy tunneling if endpoints require authenticated corporate proxies.
    let url = ws_url_for_device(&cfg.server_url, cfg.device_id)?;
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .with_context(|| format!("connect WSS {url}"))?;

    // Wait for AuthChallenge (or immediate 4403 close if revoked).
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

    // Replay queued messages FIFO; pop only after confirmed send.
    while let Some(queued) = queue.peek()? {
        if send_agent_msg(&mut ws, &queued).await.is_err() {
            return Ok(WsSessionExit::Disconnected);
        }
        let _ = queue.pop_front()?;
    }

    let hb_duration = Duration::from_secs(if heartbeat_secs == 0 {
        DEFAULT_HEARTBEAT_SECS
    } else {
        heartbeat_secs
    });
    let mut heartbeat = tokio::time::interval(hb_duration);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut outbound_open = true;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let _ = ws.close(None).await;
                    return Ok(WsSessionExit::Shutdown);
                }
            }
            _ = heartbeat.tick() => {
                let hb = AgentMessage::Heartbeat {
                    agent_version: cfg.agent_version.clone(),
                    active_user: std::env::var("USERNAME").ok().filter(|s| !s.is_empty()),
                    screen_locked: false,
                    idle_seconds: 0,
                    uptime_seconds: 0,
                    timestamp: Utc::now(),
                };
                if send_agent_msg(&mut ws, &hb).await.is_err() {
                    let _ = queue.push(&hb);
                    return Ok(WsSessionExit::Disconnected);
                }
            }
            maybe_out = outbound_rx.recv(), if outbound_open => {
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
            maybe_in = ws.next() => {
                match maybe_in {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Ok(srv_msg) = serde_json::from_str::<ServerMessage>(&text) {
                            if let ServerMessage::Revoke { reason } = &srv_msg {
                                let _ = server_msg_tx.try_send(srv_msg.clone());
                                return Ok(WsSessionExit::Revoked(reason.clone()));
                            }
                            let _ = server_msg_tx.try_send(srv_msg);
                        }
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

        // Reopen from disk to prove persistence and FIFO ordering survive restarts.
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
}
