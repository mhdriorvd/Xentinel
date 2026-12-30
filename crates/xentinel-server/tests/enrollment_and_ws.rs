use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{Connection, PgConnection};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;
use uuid::Uuid;

use xentinel_protocol::auth::{generate_keypair, sign_bytes};
use xentinel_protocol::messages::{AgentMessage, ServerMessage};
use xentinel_server::auth::AdminRole;
use xentinel_server::db::Db;
use xentinel_server::ws_hub::WS_CLOSE_REVOKED;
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

async fn setup_server() -> (axum::Router, AppState, SocketAddr, TestDbGuard) {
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

    let state = AppState::new(db, false);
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

async fn create_enrollment_token(
    app: &axum::Router,
    cookie: &str,
    label: &str,
    max_uses: Option<i32>,
    expires_in_hours: Option<i64>,
) -> Value {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/enrollment-tokens")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "label": label,
                        "max_uses": max_uses,
                        "expires_in_hours": expires_in_hours
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    body_json(res).await
}

async fn enroll_device(
    app: &axum::Router,
    token: &str,
    hostname: &str,
    fingerprint: &str,
    public_key_b64: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agent/enroll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "enrollment_token": token,
                        "hostname": hostname,
                        "public_key_b64": public_key_b64,
                        "hardware_fingerprint": fingerprint,
                        "agent_version": "0.1.0"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn connect_ws_and_auth(
    addr: SocketAddr,
    device_id: Uuid,
    sk: &xentinel_protocol::auth::SigningKey,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Option<u16>,
> {
    let url = format!("ws://{addr}/ws/agent?device_id={device_id}");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("ws connect");

    let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("wait challenge")
        .expect("ws message")
        .expect("ws ok");

    let nonce = match first {
        WsMessage::Text(text) => {
            let msg: ServerMessage = serde_json::from_str(&text).expect("parse ServerMessage");
            match msg {
                ServerMessage::AuthChallenge { nonce } => nonce,
                other => panic!("expected AuthChallenge, got {other:?}"),
            }
        }
        WsMessage::Close(frame) => {
            return Err(frame.map(|f| u16::from(f.code)));
        }
        other => panic!("unexpected ws frame: {other:?}"),
    };

    let nonce_bytes = STANDARD.decode(&nonce).expect("decode nonce");
    let sig_b64 = STANDARD.encode(sign_bytes(sk, &nonce_bytes));
    let resp = serde_json::to_string(&AgentMessage::AuthResponse {
        device_id,
        signature_b64: sig_b64,
    })
    .unwrap();
    ws.send(WsMessage::Text(resp.into())).await.expect("send auth");

    let second = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("wait AuthOk")
        .expect("ws message")
        .expect("ws ok");

    match second {
        WsMessage::Text(text) => {
            let msg: ServerMessage = serde_json::from_str(&text).expect("parse AuthOk");
            match msg {
                ServerMessage::AuthOk {
                    heartbeat_interval_secs,
                } => {
                    assert_eq!(heartbeat_interval_secs, 30);
                    Ok(ws)
                }
                other => panic!("expected AuthOk, got {other:?}"),
            }
        }
        WsMessage::Close(frame) => Err(frame.map(|f| u16::from(f.code))),
        other => panic!("unexpected second ws frame: {other:?}"),
    }
}

#[tokio::test]
async fn enroll_deduplicates_by_hardware_fingerprint_and_rotates_pubkey() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;

    let created = create_enrollment_token(&app, &cookie, "Batch Kantor", Some(5), Some(24)).await;
    let token = created["token"].as_str().unwrap();
    assert!(created["active"].as_bool().unwrap());
    assert_eq!(created["used_count"], 0);
    assert_eq!(created["created_by"], "root@xentinel.local");

    // GET /api/v1/admin/enrollment-tokens returns bare array and never leaks plaintext token.
    let list_tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/enrollment-tokens")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_tok_res.status(), StatusCode::OK);
    let tokens_arr = body_json(list_tok_res).await;
    let tokens = tokens_arr.as_array().expect("bare array of tokens");
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].get("token").is_none());
    assert!(tokens[0].get("token_hash").is_none());

    // First enroll with pk1.
    let (sk1, pk1) = generate_keypair();
    let pk1_b64 = STANDARD.encode(pk1.to_bytes());
    let res1 = enroll_device(&app, token, "LAPTOP-01", "BIOS-123|GUID-AAA", &pk1_b64).await;
    assert_eq!(res1.status(), StatusCode::CREATED);
    let body1 = body_json(res1).await;
    let device_id_1 = Uuid::parse_str(body1["device_id"].as_str().unwrap()).unwrap();
    assert_eq!(body1["rotated_existing"], false);
    assert_eq!(body1["heartbeat_interval_secs"], 30);

    // Re-enroll same fingerprint with pk2 and valid token.
    let (sk2, pk2) = generate_keypair();
    let pk2_b64 = STANDARD.encode(pk2.to_bytes());
    let res2 = enroll_device(
        &app,
        token,
        "LAPTOP-01-NEW",
        "BIOS-123|GUID-AAA",
        &pk2_b64,
    )
    .await;
    assert_eq!(res2.status(), StatusCode::OK);
    let body2 = body_json(res2).await;
    let device_id_2 = Uuid::parse_str(body2["device_id"].as_str().unwrap()).unwrap();
    assert_eq!(device_id_1, device_id_2);
    assert_eq!(body2["rotated_existing"], true);

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);

    let stored_pk: String = sqlx::query_scalar("SELECT public_key FROM devices WHERE id = $1")
        .bind(device_id_1)
        .fetch_one(state.db.pool())
        .await
        .unwrap();
    assert_eq!(stored_pk, pk2_b64);

    // Old sk1 is now rejected on WS challenge; new sk2 succeeds and appears online.
    assert!(connect_ws_and_auth(addr, device_id_1, &sk1).await.is_err());
    let mut ws = connect_ws_and_auth(addr, device_id_1, &sk2)
        .await
        .expect("sk2 auth succeeds");

    let dev_list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/devices")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dev_list_res.status(), StatusCode::OK);
    let dev_arr = body_json(dev_list_res).await;
    let devices = dev_arr.as_array().expect("bare array of devices");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["id"], device_id_1.to_string());
    assert_eq!(devices[0]["hostname"], "LAPTOP-01-NEW");
    assert_eq!(devices[0]["status"], "online");
    assert_eq!(devices[0]["hardware_fingerprint"], "BIOS-123|GUID-AAA");
    assert_eq!(devices[0]["revoked"], false);
    assert!(devices[0]["last_seen"].is_string());

    let enroll_logs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'device_enrolled'")
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(enroll_logs, 2);

    let _ = ws.close(None).await;
}

#[tokio::test]
async fn revoked_device_cannot_complete_ws_challenge_handshake_and_live_ws_drops() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let tok = create_enrollment_token(&app, &cookie, "Revoke Test", Some(2), Some(24)).await;

    let (sk, pk) = generate_keypair();
    let pk_b64 = STANDARD.encode(pk.to_bytes());
    let enroll_res = enroll_device(
        &app,
        tok["token"].as_str().unwrap(),
        "LAPTOP-REV",
        "BIOS-REV|GUID-REV",
        &pk_b64,
    )
    .await;
    let device_id = Uuid::parse_str(body_json(enroll_res).await["device_id"].as_str().unwrap())
        .unwrap();

    let mut ws = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect("initial WS connect succeeds");
    assert!(state.hub.is_online(device_id));

    // Admin revokes device while WS is active.
    let revoke_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/devices/{device_id}/revoke"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "reason": "laptop hilang" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_res.status(), StatusCode::OK);
    let revoked_dev = body_json(revoke_res).await;
    assert_eq!(revoked_dev["revoked"], true);
    assert_eq!(revoked_dev["status"], "offline");
    assert!(!state.hub.is_online(device_id));

    // Live WS must drop with close code 4403 promptly (may receive Revoke text first).
    let mut got_4403 = false;
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("expected live WS drop on revoke")
            .expect("stream item")
            .expect("ws ok");
        match frame {
            WsMessage::Close(Some(cf)) => {
                assert_eq!(u16::from(cf.code), WS_CLOSE_REVOKED);
                got_4403 = true;
                break;
            }
            WsMessage::Text(_) => continue,
            other => panic!("unexpected frame during revoke drop: {other:?}"),
        }
    }
    assert!(got_4403, "expected WS close code 4403 on active revoke");

    // Reconnect attempt with valid old key must immediately get close code 4403 before challenge.
    let err = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect_err("revoked device must be rejected");
    assert_eq!(err, Some(WS_CLOSE_REVOKED));

    let revoke_logs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'device_revoked'")
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(revoke_logs, 1);
}

#[tokio::test]
async fn enrollment_token_max_uses_concurrent_lock_and_auditor_rbac() {
    let (app, state, _addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let op_cookie = create_user(
        &app,
        &super_cookie,
        "op@xentinel.local",
        AdminRole::ItOperator,
    )
    .await;
    let aud_cookie = create_user(
        &app,
        &super_cookie,
        "auditor@xentinel.local",
        AdminRole::Auditor,
    )
    .await;

    // ItOperator can create tokens.
    let tok = create_enrollment_token(&app, &op_cookie, "Strict Cap", Some(2), Some(24)).await;
    let tok_id = tok["id"].as_str().unwrap();
    let tok_plain = tok["token"].as_str().unwrap().to_string();

    // Auditor gets 403 on all enrollment-token routes.
    for (method, uri) in [
        (Method::GET, "/api/v1/admin/enrollment-tokens".to_string()),
        (Method::POST, "/api/v1/admin/enrollment-tokens".to_string()),
        (
            Method::DELETE,
            format!("/api/v1/admin/enrollment-tokens/{tok_id}"),
        ),
    ] {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(header::COOKIE, &aud_cookie);
        let body = if method == Method::POST {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(json!({ "label": "Forbidden" }).to_string())
        } else {
            Body::empty()
        };
        let res = app.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    // Concurrent enrollment burst of 5 distinct laptops against max_uses=2 -> exactly 2 succeed.
    let mut handles = Vec::new();
    for i in 0..5 {
        let app = app.clone();
        let tok_plain = tok_plain.clone();
        handles.push(tokio::spawn(async move {
            let (_, pk) = generate_keypair();
            let pk_b64 = STANDARD.encode(pk.to_bytes());
            enroll_device(
                &app,
                &tok_plain,
                &format!("PC-{i}"),
                &format!("BIOS-{i}|GUID-{i}"),
                &pk_b64,
            )
            .await
            .status()
        }));
    }

    let mut created_count = 0usize;
    let mut rejected_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::CREATED => created_count += 1,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => rejected_count += 1,
            other => panic!("unexpected status in max_uses race: {other}"),
        }
    }
    assert_eq!(created_count, 2);
    assert_eq!(rejected_count, 3);

    // Grab one enrolled device ID to test Auditor read access (200) and revoke (403).
    let list_dev = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/devices")
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_dev.status(), StatusCode::OK);
    let dev_id = body_json(list_dev).await[0]["id"].as_str().unwrap().to_string();

    let aud_detail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/admin/devices/{dev_id}"))
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_detail.status(), StatusCode::OK);

    let aud_revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/devices/{dev_id}/revoke"))
                .header(header::COOKIE, &aud_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_revoke.status(), StatusCode::FORBIDDEN);

    // Invalid public key rejected with 400.
    let tok2 = create_enrollment_token(&app, &op_cookie, "BadKey", Some(2), Some(24)).await;
    let bad_key = enroll_device(
        &app,
        tok2["token"].as_str().unwrap(),
        "PC-BAD",
        "BIOS-B|GUID-B",
        "bm90LWEta2V5",
    )
    .await;
    assert_eq!(bad_key.status(), StatusCode::BAD_REQUEST);

    // Deleting a token blocks subsequent enrollments.
    let del_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/enrollment-tokens/{}", tok2["id"].as_str().unwrap()))
                .header(header::COOKIE, &op_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

    let (_, pk) = generate_keypair();
    let after_del = enroll_device(
        &app,
        tok2["token"].as_str().unwrap(),
        "PC-AFTER-DEL",
        "BIOS-D|GUID-D",
        &STANDARD.encode(pk.to_bytes()),
    )
    .await;
    assert_eq!(after_del.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn superseded_ws_connection_cannot_overwrite_device_state_and_exits() {
    use chrono::Utc;
    use xentinel_protocol::messages::HardwareInventory;

    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let tok = create_enrollment_token(&app, &cookie, "Supersede Test", Some(2), Some(24)).await;

    let (sk, pk) = generate_keypair();
    let enroll_res = enroll_device(
        &app,
        tok["token"].as_str().unwrap(),
        "LAPTOP-LIVE",
        "BIOS-SUP|GUID-SUP",
        &STANDARD.encode(pk.to_bytes()),
    )
    .await;
    let device_id = Uuid::parse_str(body_json(enroll_res).await["device_id"].as_str().unwrap())
        .unwrap();

    // Connect ws_old and establish baseline state.
    let mut ws_old = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect("ws_old auth");
    let hb_initial = serde_json::to_string(&AgentMessage::Heartbeat {
        agent_version: "1.0.0".into(),
        active_user: Some("alice".into()),
        screen_locked: false,
        idle_seconds: 5,
        uptime_seconds: 60,
        timestamp: Utc::now(),
    })
    .unwrap();
    ws_old
        .send(WsMessage::Text(hb_initial.into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Connect ws_mid to supersede ws_old without trailing client writes; ws_old must
    // receive CloseFrame(1000) cleanly (proving writer flushed before exiting).
    let mut ws_mid = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect("ws_mid auth");
    let old_close = tokio::time::timeout(Duration::from_secs(3), ws_old.next())
        .await
        .expect("ws_old must close promptly when superseded")
        .expect("ws_old close item")
        .expect("ws_old close ok");
    match old_close {
        WsMessage::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 1000),
        other => panic!("expected ws_old close code 1000, got {other:?}"),
    }

    // Now connect ws_new to supersede ws_mid, and send stale frames from ws_mid while
    // it may still be open on the client side; DB state must stay owned by ws_new.
    let mut ws_new = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect("ws_new auth");
    let hb_new = serde_json::to_string(&AgentMessage::Heartbeat {
        agent_version: "2.0.0".into(),
        active_user: Some("bob".into()),
        screen_locked: false,
        idle_seconds: 1,
        uptime_seconds: 120,
        timestamp: Utc::now(),
    })
    .unwrap();
    ws_new.send(WsMessage::Text(hb_new.into())).await.unwrap();

    let hb_stale = serde_json::to_string(&AgentMessage::Heartbeat {
        agent_version: "9.9.9-stale".into(),
        active_user: Some("mallory".into()),
        screen_locked: true,
        idle_seconds: 999,
        uptime_seconds: 1,
        timestamp: Utc::now(),
    })
    .unwrap();
    let _ = ws_mid.send(WsMessage::Text(hb_stale.into())).await;
    let inv_stale = serde_json::to_string(&AgentMessage::Inventory(Box::new(HardwareInventory {
        hostname: "STALE-HOST".into(),
        last_user: Some("mallory".into()),
        os_edition: "FakeOS".into(),
        os_build: "0".into(),
        agent_version: "9.9.9-stale".into(),
        bios_serial: "STALE".into(),
        hardware_fingerprint: "BIOS-SUP|GUID-SUP".into(),
        manufacturer: "Stale".into(),
        model: "Stale".into(),
        cpu: "Stale".into(),
        ram_mb: 1,
        disks: vec![],
        ip_address: None,
        mac_address: None,
        uptime_seconds: 0,
    })))
    .unwrap();
    let _ = ws_mid.send(WsMessage::Text(inv_stale.into())).await;

    // On Windows Winsock, sending stale bytes into a server-closed socket may surface
    // either Close(1000) or TCP abort/EOF; in all cases ws_mid must terminate promptly.
    match tokio::time::timeout(Duration::from_secs(3), ws_mid.next()).await {
        Ok(Some(Ok(WsMessage::Close(Some(cf))))) => assert_eq!(u16::from(cf.code), 1000),
        Ok(Some(Ok(WsMessage::Close(None)))) | Ok(None) | Ok(Some(Err(_))) => {}
        Ok(Some(Ok(other))) => panic!("unexpected frame on superseded ws_mid: {other:?}"),
        Err(_) => panic!("superseded ws_mid did not terminate promptly"),
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let (hostname, last_user, agent_version): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT hostname, last_user, agent_version FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(hostname, "LAPTOP-LIVE");
    assert_eq!(last_user.as_deref(), Some("bob"));
    assert_eq!(agent_version.as_deref(), Some("2.0.0"));

    let _ = ws_new.close(None).await;
}

#[tokio::test]
async fn revoke_with_oversized_reason_still_delivers_ws_close_4403() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let tok = create_enrollment_token(&app, &cookie, "Long Reason", Some(2), Some(24)).await;

    let (sk, pk) = generate_keypair();
    let enroll_res = enroll_device(
        &app,
        tok["token"].as_str().unwrap(),
        "LAPTOP-LONG",
        "BIOS-LNG|GUID-LNG",
        &STANDARD.encode(pk.to_bytes()),
    )
    .await;
    let device_id = Uuid::parse_str(body_json(enroll_res).await["device_id"].as_str().unwrap())
        .unwrap();

    let mut ws = connect_ws_and_auth(addr, device_id, &sk)
        .await
        .expect("ws auth");

    // 240+ bytes with a multi-byte UTF-8 character straddling byte 123.
    let long_reason = format!("{}🔒{}", "r".repeat(122), "x".repeat(120));
    assert!(long_reason.len() > 200);

    let revoke_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/devices/{device_id}/revoke"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "reason": long_reason }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_res.status(), StatusCode::OK);

    let mut got_4403 = false;
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("expected live WS close on long revoke reason")
            .expect("stream item")
            .expect("ws ok");
        match frame {
            WsMessage::Close(Some(cf)) => {
                assert_eq!(u16::from(cf.code), WS_CLOSE_REVOKED);
                assert!(cf.reason.len() <= xentinel_server::ws_hub::MAX_WS_CLOSE_REASON_BYTES);
                assert_eq!(cf.reason.len(), 122);
                got_4403 = true;
                break;
            }
            WsMessage::Text(_) => continue,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(got_4403, "expected WS close code 4403 even with >200-byte reason");

    let stored_reason: Option<String> =
        sqlx::query_scalar("SELECT revoked_reason FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(stored_reason.as_deref(), Some(long_reason.as_str()));
}

#[tokio::test]
async fn enrollment_token_auto_assign_division_groups_reenroll_and_manual_update() {
    let (app, state, _addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;

    // Create an Auditor account to verify RBAC on group mutation endpoints.
    let aud_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "aud@xentinel.local",
                        "display_name": "Auditor",
                        "password": "AuditorPassword!2026",
                        "role": "Auditor"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_res.status(), StatusCode::CREATED);
    let auditor_cookie = login_cookie(&app, "aud@xentinel.local", "AuditorPassword!2026").await;

    // 1. Token with auto_assign_group=false enrolls new device as Unassigned (null).
    let unassigned_tok =
        create_enrollment_token(&app, &super_cookie, "Generic Batch", Some(5), Some(24)).await;
    assert!(unassigned_tok["group_id"].is_null());
    assert!(unassigned_tok["group_name"].is_null());

    let (_sk1, pk1) = generate_keypair();
    let enroll1 = enroll_device(
        &app,
        unassigned_tok["token"].as_str().unwrap(),
        "LAP-UNASSIGNED",
        "BIOS-GRP-01|GUID-GRP-01",
        &STANDARD.encode(pk1.to_bytes()),
    )
    .await;
    assert_eq!(enroll1.status(), StatusCode::CREATED);
    let dev1_id = body_json(enroll1).await["device_id"].as_str().unwrap().to_string();

    let dev1_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/admin/devices/{dev1_id}"))
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dev1_res.status(), StatusCode::OK);
    let dev1 = body_json(dev1_res).await;
    assert!(dev1["group_id"].is_null());
    assert!(dev1["group_name"].is_null());

    // 2. Token with auto_assign_group=true + new_group_name creates division inline and auto-assigns.
    let fin_tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/enrollment-tokens")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "label": "Rollout Finance",
                        "max_uses": 5,
                        "expires_in_hours": 24,
                        "auto_assign_group": true,
                        "new_group_name": "Finance"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fin_tok_res.status(), StatusCode::CREATED);
    let fin_tok = body_json(fin_tok_res).await;
    assert_eq!(fin_tok["group_name"], "Finance");
    let finance_group_id = fin_tok["group_id"].as_str().unwrap().to_string();

    // Case-insensitive duplicate group creation is rejected with 409 Conflict.
    let dup_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "finance" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_grp.status(), StatusCode::CONFLICT);

    // Enrolling dev1 with Finance token (re-enroll) moves it into Finance.
    let (_sk2, pk2) = generate_keypair();
    let enroll2 = enroll_device(
        &app,
        fin_tok["token"].as_str().unwrap(),
        "LAP-UNASSIGNED",
        "BIOS-GRP-01|GUID-GRP-01",
        &STANDARD.encode(pk2.to_bytes()),
    )
    .await;
    assert_eq!(enroll2.status(), StatusCode::OK);

    let dev1_fin = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/devices/{dev1_id}"))
                    .header(header::COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(dev1_fin["group_name"], "Finance");
    assert_eq!(dev1_fin["group_id"], finance_group_id);

    // 3. Create Operasional group via Settings endpoint + token selecting group_id -> re-enroll moves device.
    let ops_grp_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "Operasional", "description": "Tim Ops" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops_grp_res.status(), StatusCode::CREATED);
    let ops_grp = body_json(ops_grp_res).await;
    let ops_group_id = ops_grp["id"].as_str().unwrap().to_string();

    let ops_tok_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/enrollment-tokens")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "label": "Rollout Ops",
                        "max_uses": 5,
                        "expires_in_hours": 24,
                        "auto_assign_group": true,
                        "group_id": ops_group_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops_tok_res.status(), StatusCode::CREATED);
    let ops_tok = body_json(ops_tok_res).await;

    let (_sk3, pk3) = generate_keypair();
    let enroll3 = enroll_device(
        &app,
        ops_tok["token"].as_str().unwrap(),
        "LAP-UNASSIGNED",
        "BIOS-GRP-01|GUID-GRP-01",
        &STANDARD.encode(pk3.to_bytes()),
    )
    .await;
    assert_eq!(enroll3.status(), StatusCode::OK);

    let dev1_ops = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/devices/{dev1_id}"))
                    .header(header::COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(dev1_ops["group_name"], "Operasional");

    // 4. Re-enrolling with unassigned token preserves existing Operasional group.
    let (_sk4, pk4) = generate_keypair();
    let enroll4 = enroll_device(
        &app,
        unassigned_tok["token"].as_str().unwrap(),
        "LAP-UNASSIGNED",
        "BIOS-GRP-01|GUID-GRP-01",
        &STANDARD.encode(pk4.to_bytes()),
    )
    .await;
    assert_eq!(enroll4.status(), StatusCode::OK);

    let dev1_kept = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/devices/{dev1_id}"))
                    .header(header::COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(dev1_kept["group_name"], "Operasional");

    // 5. Auditor can GET /groups but gets 403 on POST/DELETE /groups and PATCH /devices/{id}/group.
    let aud_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_list.status(), StatusCode::OK);

    let aud_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/devices/{dev1_id}/group"))
                .header(header::COOKIE, &auditor_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "group_id": finance_group_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(aud_patch.status(), StatusCode::FORBIDDEN);

    // 6. Manual PATCH moves device to Finance, and deleting custom group resets device to null (system groups protected).
    let patch_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/devices/{dev1_id}/group"))
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "group_id": finance_group_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_res.status(), StatusCode::OK);
    assert_eq!(body_json(patch_res).await["group_name"], "Finance");

    let del_sys = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!(
                    "/api/v1/admin/groups/{}",
                    xentinel_server::db::DEFAULT_DEVICE_GROUP_ID
                ))
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_sys.status(), StatusCode::BAD_REQUEST);

    let del_fin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/groups/{finance_group_id}"))
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_fin.status(), StatusCode::NO_CONTENT);

    let dev1_after_del = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/admin/devices/{dev1_id}"))
                    .header(header::COOKIE, &super_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(dev1_after_del["group_id"].is_null());
    assert!(dev1_after_del["group_name"].is_null());
}
