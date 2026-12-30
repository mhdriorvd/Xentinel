use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;
use uuid::Uuid;

use xentinel_protocol::auth::{generate_keypair, sign_bytes, SigningKey};
use xentinel_protocol::frames::{
    encode_input_event, encode_tile_frame, DirtyTile, MouseButtonKind, RemoteInputEvent,
    TileEncoding, TileFrame,
};
use xentinel_protocol::messages::{
    AgentMessage, RemoteMode, ServerMessage, ShellKind, ShellResult, SpecialKey,
};
use xentinel_server::auth::AdminRole;
use xentinel_server::db::Db;
use xentinel_server::{build_app, AppState};

const TEST_DB_ADVISORY_LOCK_KEY: i64 = 88_421_005;

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:5432/xentinel_test".into())
}

struct TestDbGuard {
    _lock_conn: PgConnection,
    _local: tokio::sync::MutexGuard<'static, ()>,
}

static TEST_DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn setup_server(
    idle_timeout: Option<Duration>,
) -> (axum::Router, AppState, SocketAddr, TestDbGuard) {
    let local = TEST_DB_LOCK.lock().await;
    let url = test_database_url();
    let mut lock_conn = PgConnection::connect(&url)
        .await
        .expect("connect advisory lock conn");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(TEST_DB_ADVISORY_LOCK_KEY)
        .execute(&mut lock_conn)
        .await
        .expect("acquire postgres test lock");

    let db = Db::connect(&url)
        .await
        .expect("connect to local PostgreSQL test database");
    db.migrate().await.expect("run migrations");
    sqlx::query(
        "TRUNCATE TABLE audit_logs, admin_sessions, shell_jobs, device_update_status, devices, enrollment_tokens, admins CASCADE",
    )
    .execute(db.pool())
    .await
    .expect("clean test tables");

    let mut state = AppState::new(db, false);
    if let Some(t) = idle_timeout {
        state = state.with_remote_idle_timeout(t);
    }
    let app = build_app(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server_app = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            server_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    (
        app,
        state,
        addr,
        TestDbGuard {
            _lock_conn: lock_conn,
            _local: local,
        },
    )
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("parse JSON body")
}

async fn login_cookie(app: &axum::Router, email: &str, password: &str) -> String {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    res.headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn create_user(
    app: &axum::Router,
    super_cookie: &str,
    email: &str,
    role: AdminRole,
) -> String {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": email,
                        "display_name": email,
                        "password": "StrongPassword!2026",
                        "role": role
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    login_cookie(app, email, "StrongPassword!2026").await
}

async fn enroll_mock_device(
    app: &axum::Router,
    cookie: &str,
    hostname: &str,
) -> (Uuid, SigningKey) {
    let tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/enrollment-tokens")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "label": "Relay Test", "max_uses": 5, "expires_in_hours": 24 })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_res.status(), StatusCode::CREATED);
    let tok = body_json(tok_res).await["token"].as_str().unwrap().to_string();

    let (sk, pk) = generate_keypair();
    let pk_b64 = STANDARD.encode(pk.to_bytes());
    let enroll_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent/enroll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "enrollment_token": tok,
                        "hostname": hostname,
                        "public_key_b64": pk_b64,
                        "hardware_fingerprint": format!("BIOS-{hostname}|GUID-{hostname}"),
                        "agent_version": "0.1.0"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enroll_res.status(), StatusCode::CREATED);
    let id = Uuid::parse_str(body_json(enroll_res).await["device_id"].as_str().unwrap()).unwrap();
    (id, sk)
}

async fn connect_agent_ws(
    addr: SocketAddr,
    device_id: Uuid,
    sk: &SigningKey,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let url = format!("ws://{addr}/ws/agent?device_id={device_id}");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("agent ws connect");

    let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let nonce = match first {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::AuthChallenge { nonce } => nonce,
            other => panic!("expected AuthChallenge, got {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    };

    let sig_b64 = STANDARD.encode(sign_bytes(sk, &STANDARD.decode(nonce).unwrap()));
    let auth_resp = serde_json::to_string(&AgentMessage::AuthResponse {
        device_id,
        signature_b64: sig_b64,
    })
    .unwrap();
    ws.send(WsMessage::Text(auth_resp.into())).await.unwrap();

    let second = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match second {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::AuthOk { .. } => ws,
            other => panic!("expected AuthOk, got {other:?}"),
        },
        other => panic!("unexpected second frame: {other:?}"),
    }
}

async fn connect_admin_remote(
    addr: SocketAddr,
    device_id: Uuid,
    mode: &str,
    cookie: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    u16,
> {
    let url = format!("ws://{addr}/ws/admin/remote/{device_id}?mode={mode}");
    let mut req = url.into_client_request().expect("build ws request");
    req.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(err) => panic!("unexpected ws connect error: {err:?}"),
    }
}

#[tokio::test]
async fn admin_disconnect_sends_stop_capture_and_writes_audit_log() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-RELAY-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let mut admin_ws = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("admin remote ws upgrade");

    // Agent must receive StartCapture in LiveView mode.
    let start_frame = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .expect("StartCapture timeout")
        .unwrap()
        .unwrap();
    let session_id = match start_frame {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::StartCapture {
                session_id, mode, ..
            } => {
                assert_eq!(mode, RemoteMode::LiveView);
                session_id
            }
            other => panic!("expected StartCapture, got {other:?}"),
        },
        other => panic!("expected text StartCapture, got {other:?}"),
    };

    // Device presence reports live_view while session is active.
    assert!(
        state
            .hub
            .presence(device_id)
            .is_some_and(|p| p.live_view_active)
    );

    // Relay raw TileFrame binary bytes untouched (zero-transcode).
    let raw_tile = encode_tile_frame(&TileFrame {
        seq: 99,
        monitor_id: 0,
        screen_w: 1920,
        screen_h: 1080,
        encoding: TileEncoding::Jpeg,
        tiles: vec![DirtyTile {
            x: 0,
            y: 64,
            w: 64,
            h: 64,
            data: vec![0xFF, 0xD8, 0x11, 0x22, 0x33, 0xFF, 0xD9],
        }],
    })
    .unwrap();
    agent_ws
        .send(WsMessage::Binary(raw_tile.clone().into()))
        .await
        .unwrap();

    // Admin may receive session_ready text before the binary TileFrame.
    let mut got_binary = false;
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
            .await
            .expect("admin tile timeout")
            .unwrap()
            .unwrap();
        match frame {
            WsMessage::Binary(bytes) => {
                assert_eq!(bytes.as_ref(), raw_tile.as_slice());
                got_binary = true;
                break;
            }
            WsMessage::Text(_) => continue,
            other => panic!("unexpected admin frame: {other:?}"),
        }
    }
    assert!(got_binary, "did not receive zero-transcode TileFrame");

    // Abruptly drop admin WS (simulating crashed browser tab).
    drop(admin_ws);

    // Review Focus #5: agent must receive StopCapture within 1s.
    let stop_frame = tokio::time::timeout(Duration::from_secs(1), agent_ws.next())
        .await
        .expect("StopCapture must arrive within 1s of admin disconnect")
        .unwrap()
        .unwrap();
    match stop_frame {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::StopCapture { session_id: sid } => assert_eq!(sid, session_id),
            other => panic!("expected StopCapture, got {other:?}"),
        },
        other => panic!("expected text StopCapture, got {other:?}"),
    }

    // Wait briefly for DB commit if cleanup runs right after StopCapture send.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        state
            .hub
            .presence(device_id)
            .is_some_and(|p| !p.live_view_active)
    );

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_logs WHERE action IN ('remote_session_start', 'remote_session_end') ORDER BY created_at ASC",
    )
    .fetch_all(state.db.pool())
    .await
    .unwrap();
    assert_eq!(actions, vec!["remote_session_start", "remote_session_end"]);
}

#[tokio::test]
async fn live_view_drops_input_packets_and_control_forwards_them_plus_audit() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-GATE-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let mut admin_ws = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("admin remote ws upgrade");

    // Consume StartCapture.
    let _ = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Consume session_ready.
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Send binary input and JSON special_key while in LiveView; both must be blocked.
    let click = encode_input_event(&RemoteInputEvent::MouseButton {
        button: MouseButtonKind::Left,
        pressed: true,
    })
    .unwrap();
    admin_ws
        .send(WsMessage::Binary(click.clone().into()))
        .await
        .unwrap();
    admin_ws
        .send(WsMessage::Text(
            json!({ "type": "special_key", "key": "ctrl_alt_del" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

    let err_msg = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .expect("expected error reply for special_key in LiveView")
        .unwrap()
        .unwrap();
    match err_msg {
        WsMessage::Text(t) => assert!(t.contains("error"), "expected error json, got {t}"),
        other => panic!("unexpected reply: {other:?}"),
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(200), agent_ws.next())
            .await
            .is_err(),
        "agent must NOT receive input while in LiveView"
    );

    // Escalate to RemoteControl.
    admin_ws
        .send(WsMessage::Text(
            json!({ "type": "set_mode", "mode": "remote_control" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let mode_msg = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match mode_msg {
        WsMessage::Text(t) => match serde_json::from_str::<ServerMessage>(&t).unwrap() {
            ServerMessage::SetRemoteMode { mode, .. } => {
                assert_eq!(mode, RemoteMode::RemoteControl)
            }
            other => panic!("expected SetRemoteMode, got {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    }

    // Now binary input and special_key must forward untouched.
    admin_ws
        .send(WsMessage::Binary(click.clone().into()))
        .await
        .unwrap();
    let agent_click = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(agent_click, WsMessage::Binary(click.into()));

    admin_ws
        .send(WsMessage::Text(
            json!({ "type": "special_key", "key": "ctrl_alt_del" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let cad = encode_input_event(&RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel)).unwrap();
    let agent_cad = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(agent_cad, WsMessage::Binary(cad.into()));

    let changed_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'remote_mode_changed'",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(changed_count, 1);

    let _ = admin_ws.close(None).await;
}

#[tokio::test]
async fn second_admin_gets_conflict_and_idle_timeout_sends_stop_capture() {
    let (app, state, addr, _guard) = setup_server(Some(Duration::from_millis(350))).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-IDLE-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let _admin_1 = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("first admin connects");

    // Second admin trying to open same device must receive 409 Conflict.
    let err = connect_admin_remote(addr, device_id, "control", &cookie)
        .await
        .expect_err("second admin must be blocked");
    assert_eq!(err, StatusCode::CONFLICT.as_u16());

    // Consume StartCapture.
    let _ = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Even if agent keeps sending TileFrames, idle timeout must still fire.
    let stop_frame = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .expect("idle timeout StopCapture expected")
        .unwrap()
        .unwrap();
    match stop_frame {
        WsMessage::Text(t) => assert!(
            matches!(
                serde_json::from_str::<ServerMessage>(&t).unwrap(),
                ServerMessage::StopCapture { .. }
            ),
            "expected StopCapture, got {t}"
        ),
        other => panic!("unexpected frame: {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let end_detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit_logs WHERE action = 'remote_session_end' LIMIT 1",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert!(
        end_detail.contains("idle_timeout"),
        "expected idle_timeout in detail, got {end_detail}"
    );
}

#[tokio::test]
async fn auditor_role_is_blocked_from_remote_and_shell() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let aud_cookie = create_user(
        &app,
        &super_cookie,
        "auditor@xentinel.local",
        AdminRole::Auditor,
    )
    .await;
    let (device_id, sk) = enroll_mock_device(&app, &super_cookie, "LAPTOP-RBAC-1").await;
    let _agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    // Unauthenticated -> 401
    let unauth_remote = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ws/admin/remote/{device_id}?mode=live"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_remote.status(), StatusCode::UNAUTHORIZED);

    // Auditor -> 403 on /ws/admin/remote/{id}
    let aud_remote = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/ws/admin/remote/{device_id}?mode=live"))
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_remote.status(), StatusCode::FORBIDDEN);

    // Auditor -> 403 on POST /api/v1/admin/devices/{id}/shell
    let aud_shell = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/devices/{device_id}/shell"))
                .header(header::COOKIE, &aud_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "shell": "powershell", "command": "whoami", "timeout_secs": 30 })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_shell.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn shell_job_roundtrip_streams_chunks_and_completes() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-PS-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/devices/{device_id}/shell"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "shell": "powershell",
                        "command": "Write-Output 'halo'",
                        "timeout_secs": 30
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = body_json(res).await;
    let job_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    assert_eq!(created["shell"], "powershell");
    assert_eq!(created["status"], "running");
    assert_eq!(created["created_by"], "root@xentinel.local");

    // Agent receives RunShell.
    let run_frame = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match run_frame {
        WsMessage::Text(t) => match serde_json::from_str::<ServerMessage>(&t).unwrap() {
            ServerMessage::RunShell {
                job_id: jid,
                shell,
                command,
                timeout_secs,
            } => {
                assert_eq!(jid, job_id);
                assert_eq!(shell, ShellKind::PowerShell);
                assert_eq!(command, "Write-Output 'halo'");
                assert_eq!(timeout_secs, 30);
            }
            other => panic!("expected RunShell, got {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    }

    // Stream chunk then completion.
    let chunk = serde_json::to_string(&AgentMessage::ShellOutputChunk {
        job_id,
        is_stderr: false,
        chunk: "ha".into(),
    })
    .unwrap();
    agent_ws.send(WsMessage::Text(chunk.into())).await.unwrap();
    let done = serde_json::to_string(&AgentMessage::ShellCompleted(ShellResult {
        job_id,
        exit_code: Some(0),
        stdout: "halo\r\n".into(),
        stderr: String::new(),
        timed_out: false,
        truncated: false,
        completed_at: Utc::now(),
    }))
    .unwrap();
    agent_ws.send(WsMessage::Text(done.into())).await.unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;

    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/admin/devices/{device_id}/shell-jobs"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let jobs_val = body_json(list_res).await;
    let jobs = jobs_val.as_array().expect("bare ShellJob[] array");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0]["id"], job_id.to_string());
    assert_eq!(jobs[0]["status"], "completed");
    assert_eq!(jobs[0]["exit_code"], 0);
    assert_eq!(jobs[0]["stdout"], "halo\r\n");
    assert!(jobs[0]["completed_at"].is_string());

    let shell_audits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'shell_executed'")
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(shell_audits, 1);
}

#[tokio::test]
async fn agent_disconnect_clears_session_and_writes_audit_log() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-DROP-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let mut admin_ws = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("admin connects");

    // Consume StartCapture & session_ready.
    let _ = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Agent drops unexpectedly.
    let _ = agent_ws.close(None).await;
    drop(agent_ws);

    // Admin WS must receive session_ended and close promptly.
    let ended = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .expect("admin notified of agent disconnect")
        .unwrap()
        .unwrap();
    match ended {
        WsMessage::Text(t) => assert!(
            t.contains("agent_disconnected"),
            "expected agent_disconnected, got {t}"
        ),
        WsMessage::Close(_) => {}
        other => panic!("unexpected frame: {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let end_detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit_logs WHERE action = 'remote_session_end' LIMIT 1",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert!(
        end_detail.contains("agent_disconnected"),
        "expected agent_disconnected in detail, got {end_detail}"
    );
}

#[tokio::test]
async fn capture_stopped_releases_device_slot_and_writes_audit_log() {
    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-STOP-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let mut admin_1 = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("first admin connects");

    let start_frame = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let session_id = match start_frame {
        WsMessage::Text(t) => match serde_json::from_str::<ServerMessage>(&t).unwrap() {
            ServerMessage::StartCapture { session_id, .. } => session_id,
            other => panic!("expected StartCapture, got {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    };
    // Consume session_ready.
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let stopped = serde_json::to_string(&AgentMessage::CaptureStopped {
        session_id,
        reason: "helper_disconnected".into(),
    })
    .unwrap();
    agent_ws.send(WsMessage::Text(stopped.into())).await.unwrap();

    // First admin receives capture_stopped and relay closes.
    let ev_frame = tokio::time::timeout(Duration::from_secs(2), admin_1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match ev_frame {
        WsMessage::Text(t) => assert!(t.contains("capture_stopped"), "got {t}"),
        other => panic!("expected capture_stopped text, got {other:?}"),
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    let end_detail: String = sqlx::query_scalar(
        "SELECT detail FROM audit_logs WHERE action = 'remote_session_end' LIMIT 1",
    )
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert!(
        end_detail.contains("capture_stopped"),
        "expected capture_stopped in detail, got {end_detail}"
    );

    // Slot must now be free so a second remote session succeeds immediately (not 409).
    let mut admin_2 = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("second admin must succeed after CaptureStopped");
    let _ = admin_2.close(None).await;
}

#[tokio::test]
async fn shell_job_completion_enforces_combined_2mib_cap() {
    use xentinel_server::db::{
        append_shell_job_chunk, complete_shell_job, insert_shell_job, MAX_SHELL_OUTPUT_BYTES,
    };

    let (app, state, _addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, _sk) = enroll_mock_device(&app, &cookie, "LAPTOP-CAP-1").await;
    let admin_id: Uuid = sqlx::query_scalar("SELECT id FROM admins LIMIT 1")
        .fetch_one(state.db.pool())
        .await
        .unwrap();

    let job = insert_shell_job(
        state.db.pool(),
        device_id,
        admin_id,
        ShellKind::PowerShell,
        "big-output",
        30,
    )
    .await
    .unwrap();

    // Stream full 2 MiB stdout chunk.
    let big_out = "a".repeat(MAX_SHELL_OUTPUT_BYTES);
    append_shell_job_chunk(
        state.db.pool(),
        device_id,
        job.id,
        false,
        &big_out,
        MAX_SHELL_OUTPUT_BYTES,
    )
    .await
    .unwrap();

    // Complete with empty stdout (keeps streamed 2 MiB stdout) and 2 MiB stderr.
    let big_err = "e".repeat(MAX_SHELL_OUTPUT_BYTES);
    complete_shell_job(
        state.db.pool(),
        device_id,
        &ShellResult {
            job_id: job.id,
            exit_code: Some(1),
            stdout: String::new(),
            stderr: big_err,
            timed_out: false,
            truncated: false,
            completed_at: Utc::now(),
        },
        MAX_SHELL_OUTPUT_BYTES,
    )
    .await
    .unwrap();

    let (stdout, stderr, truncated): (Option<String>, Option<String>, bool) =
        sqlx::query_as("SELECT stdout, stderr, truncated FROM shell_jobs WHERE id = $1")
            .bind(job.id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    let combined = stdout.as_deref().map_or(0, str::len) + stderr.as_deref().map_or(0, str::len);
    assert!(
        combined <= MAX_SHELL_OUTPUT_BYTES,
        "combined output {combined} exceeded cap {MAX_SHELL_OUTPUT_BYTES}"
    );
    assert_eq!(combined, MAX_SHELL_OUTPUT_BYTES);
    assert!(truncated);
}

#[tokio::test]
async fn monitors_and_agent_error_messages_relay_to_admin_remote_ws() {
    use xentinel_protocol::messages::MonitorInfo;

    let (app, state, addr, _guard) = setup_server(None).await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let (device_id, sk) = enroll_mock_device(&app, &cookie, "LAPTOP-MON-1").await;
    let mut agent_ws = connect_agent_ws(addr, device_id, &sk).await;

    let mut admin_ws = connect_admin_remote(addr, device_id, "live", &cookie)
        .await
        .expect("admin remote ws upgrade");

    // Consume StartCapture & session_ready.
    let _ = tokio::time::timeout(Duration::from_secs(2), agent_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Send AgentMessage::Monitors matching remoteProtocol.ts MonitorInfo fields.
    let mons_msg = AgentMessage::Monitors {
        monitors: vec![
            MonitorInfo {
                id: 0,
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
            MonitorInfo {
                id: 1,
                left: 1920,
                top: 0,
                width: 1280,
                height: 720,
            },
        ],
    };
    agent_ws
        .send(WsMessage::Text(serde_json::to_string(&mons_msg).unwrap().into()))
        .await
        .unwrap();

    let mons_frame = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .expect("admin receives monitors event")
        .unwrap()
        .unwrap();
    let mons_json: Value = match mons_frame {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected text monitors event, got {other:?}"),
    };
    assert_eq!(
        mons_json,
        json!({
            "type": "monitors",
            "monitors": [
                { "id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080 },
                { "id": 1, "left": 1920, "top": 0, "width": 1280, "height": 720 }
            ]
        })
    );

    // Send AgentMessage::Error -> relayed with type="error" (not "agent_error").
    let err_msg = AgentMessage::Error {
        code: "helper_error".into(),
        message: "capture failed: access lost".into(),
    };
    agent_ws
        .send(WsMessage::Text(serde_json::to_string(&err_msg).unwrap().into()))
        .await
        .unwrap();

    let err_frame = tokio::time::timeout(Duration::from_secs(2), admin_ws.next())
        .await
        .expect("admin receives error event")
        .unwrap()
        .unwrap();
    let err_json: Value = match err_frame {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected text error event, got {other:?}"),
    };
    assert_eq!(
        err_json,
        json!({
            "type": "error",
            "code": "helper_error",
            "message": "capture failed: access lost"
        })
    );

    let _ = admin_ws.close(None).await;
    let _ = agent_ws.close(None).await;
}


