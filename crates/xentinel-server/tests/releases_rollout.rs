use std::net::SocketAddr;
use std::path::PathBuf;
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
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;
use uuid::Uuid;

use xentinel_protocol::auth::{generate_keypair, sha256_hex, sign_bytes, ReleaseManifest, SigningKey};
use xentinel_protocol::messages::{AgentMessage, ServerMessage, UpdateState, UpdateStatus};
use xentinel_server::auth::AdminRole;
use xentinel_server::db::Db;
use xentinel_server::{build_app, AppState};

const TEST_DB_ADVISORY_LOCK_KEY: i64 = 88_421_005;
const CANARY_GROUP_ID: Uuid = Uuid::from_u128(2);

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:5432/xentinel_test".into())
}

struct TestServerGuard {
    _lock_conn: PgConnection,
    _local: tokio::sync::MutexGuard<'static, ()>,
    releases_dir: PathBuf,
}

impl Drop for TestServerGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.releases_dir);
    }
}

static TEST_DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn setup_server() -> (axum::Router, AppState, SocketAddr, TestServerGuard) {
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
        "TRUNCATE TABLE audit_logs, admin_sessions, shell_jobs, device_update_status, agent_releases, devices, enrollment_tokens, admins CASCADE",
    )
    .execute(db.pool())
    .await
    .expect("clean test tables");

    let releases_dir = std::env::temp_dir().join(format!("xentinel-rel-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&releases_dir).expect("create temp releases dir");

    let state = AppState::new(db, false).with_releases_dir(releases_dir.clone());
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
        TestServerGuard {
            _lock_conn: lock_conn,
            _local: local,
            releases_dir,
        },
    )
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes()
        .to_vec()
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = body_bytes(response).await;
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

async fn enroll_device(
    app: &axum::Router,
    cookie: &str,
    hostname: &str,
    fingerprint: &str,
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
                    json!({ "label": format!("tok-{hostname}"), "max_uses": 5, "expires_in_hours": 24 })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let tok = body_json(tok_res).await["token"].as_str().unwrap().to_string();

    let (sk, pk) = generate_keypair();
    let res = app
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
                        "public_key_b64": STANDARD.encode(pk.to_bytes()),
                        "hardware_fingerprint": fingerprint,
                        "agent_version": "0.1.0"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let device_id = Uuid::parse_str(body_json(res).await["device_id"].as_str().unwrap()).unwrap();
    (device_id, sk)
}

async fn connect_ws(
    addr: SocketAddr,
    device_id: Uuid,
    sk: &SigningKey,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (mut ws, _) =
        tokio_tungstenite::connect_async(format!("ws://{addr}/ws/agent?device_id={device_id}"))
            .await
            .expect("ws connect");

    let challenge = match ws.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str::<ServerMessage>(&t).unwrap(),
        other => panic!("expected challenge, got {other:?}"),
    };
    let nonce = match challenge {
        ServerMessage::AuthChallenge { nonce } => STANDARD.decode(nonce).unwrap(),
        other => panic!("unexpected challenge msg: {other:?}"),
    };

    let auth = AgentMessage::AuthResponse {
        device_id,
        signature_b64: STANDARD.encode(sign_bytes(sk, &nonce)),
    };
    ws.send(WsMessage::Text(serde_json::to_string(&auth).unwrap().into()))
        .await
        .unwrap();

    match ws.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => {
            assert!(matches!(
                serde_json::from_str::<ServerMessage>(&t).unwrap(),
                ServerMessage::AuthOk { .. }
            ));
        }
        other => panic!("expected AuthOk, got {other:?}"),
    }
    ws
}

#[tokio::test]
async fn super_admin_upload_canary_rollout_status_tracking_and_promote_all() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;

    let (canary_id, canary_sk) =
        enroll_device(&app, &super_cookie, "LAP-CANARY-01", "FP-CANARY-01").await;
    let (default_id, default_sk) =
        enroll_device(&app, &super_cookie, "LAP-DEFAULT-01", "FP-DEFAULT-01").await;

    // Assign first device to Canary group.
    sqlx::query("UPDATE devices SET group_id = $2 WHERE id = $1")
        .bind(canary_id)
        .bind(CANARY_GROUP_ID)
        .execute(state.db.pool())
        .await
        .unwrap();

    let mut canary_ws = connect_ws(addr, canary_id, &canary_sk).await;
    let mut default_ws = connect_ws(addr, default_id, &default_sk).await;

    // Sign a fake release binary payload.
    let (rel_sk, _) = generate_keypair();
    let payload = b"MZ-xentinel-service-v0.2.0-signed-payload";
    let sha = sha256_hex(payload);
    let manifest = ReleaseManifest::signed("0.2.0", &sha, payload.len() as u64, &rel_sk);

    let upload_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "version": "0.2.0",
                        "sha256": sha,
                        "signature_b64": manifest.signature,
                        "binary_b64": STANDARD.encode(payload),
                        "notes": "Canary build 0.2.0"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_res.status(), StatusCode::CREATED);
    let uploaded = body_json(upload_res).await;
    assert_eq!(uploaded["version"], "0.2.0");
    assert_eq!(uploaded["channel"], "canary");
    assert_eq!(uploaded["size_bytes"], payload.len());

    // Agent binary download endpoint streams identical bytes and sha256 header.
    let dl_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/releases/0.2.0/binary")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert_eq!(
        dl_res.headers().get("x-xentinel-sha256").unwrap().to_str().unwrap(),
        sha
    );
    assert_eq!(body_bytes(dl_res).await, payload);

    // Rollout to Canary pushes TriggerUpdate ONLY to Canary device.
    let canary_rollout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases/0.2.0/rollout")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target": "canary" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(canary_rollout.status(), StatusCode::OK);
    let canary_summary = body_json(canary_rollout).await;
    assert_eq!(canary_summary["channel"], "canary");
    assert_eq!(canary_summary["counts"]["pending"], 1);
    assert_eq!(canary_summary["counts"]["total"], 1);

    // Canary receives TriggerUpdate.
    let canary_frame = tokio::time::timeout(Duration::from_secs(3), canary_ws.next())
        .await
        .expect("canary receives TriggerUpdate")
        .unwrap()
        .unwrap();
    match canary_frame {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::TriggerUpdate {
                manifest: got_manifest,
                download_url,
            } => {
                assert_eq!(got_manifest.version, "0.2.0");
                assert_eq!(got_manifest.sha256, sha);
                assert_eq!(got_manifest.size_bytes, payload.len() as u64);
                assert_eq!(download_url, "/api/v1/agent/releases/0.2.0/binary");
            }
            other => panic!("expected TriggerUpdate for canary, got {other:?}"),
        },
        other => panic!("unexpected frame: {other:?}"),
    }

    // Default device MUST NOT receive TriggerUpdate during canary rollout.
    let default_unexpected = tokio::time::timeout(Duration::from_millis(250), default_ws.next()).await;
    assert!(
        default_unexpected.is_err(),
        "default device must not receive canary TriggerUpdate"
    );

    // Canary reports Downloading then Updated via WSS.
    for state_val in [UpdateState::Downloading, UpdateState::Updated] {
        let msg = AgentMessage::UpdateStatus(UpdateStatus {
            version: "0.2.0".into(),
            state: state_val,
            detail: Some(format!("state={state_val:?}")),
            timestamp: Utc::now(),
        });
        canary_ws
            .send(WsMessage::Text(serde_json::to_string(&msg).unwrap().into()))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (canary_ver,): (Option<String>,) =
        sqlx::query_as("SELECT agent_version FROM devices WHERE id = $1")
            .bind(canary_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(canary_ver.as_deref(), Some("0.2.0"));

    // Promote to All: channel becomes "stable", Default receives TriggerUpdate,
    // already-updated Canary does NOT get downgraded or re-notified.
    let promote_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases/0.2.0/rollout")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target": "all" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promote_res.status(), StatusCode::OK);
    let promoted = body_json(promote_res).await;
    assert_eq!(promoted["channel"], "stable");
    assert_eq!(promoted["counts"]["updated"], 1);
    assert_eq!(promoted["counts"]["pending"], 1);
    assert_eq!(promoted["counts"]["total"], 2);

    let default_frame = tokio::time::timeout(Duration::from_secs(3), default_ws.next())
        .await
        .expect("default receives TriggerUpdate on promote all")
        .unwrap()
        .unwrap();
    assert!(matches!(
        default_frame,
        WsMessage::Text(ref t) if matches!(serde_json::from_str::<ServerMessage>(t).unwrap(), ServerMessage::TriggerUpdate { .. })
    ));

    let canary_repeat = tokio::time::timeout(Duration::from_millis(200), canary_ws.next()).await;
    assert!(
        canary_repeat.is_err(),
        "already-updated canary device must not be re-pushed on promote all"
    );

    // Default reports RolledBack -> agent_version MUST remain "0.1.0".
    let rb = AgentMessage::UpdateStatus(UpdateStatus {
        version: "0.2.0".into(),
        state: UpdateState::RolledBack,
        detail: Some("60s health check timeout".into()),
        timestamp: Utc::now(),
    });
    default_ws
        .send(WsMessage::Text(serde_json::to_string(&rb).unwrap().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (default_ver,): (Option<String>,) =
        sqlx::query_as("SELECT agent_version FROM devices WHERE id = $1")
            .bind(default_id)
            .fetch_one(state.db.pool())
            .await
            .unwrap();
    assert_eq!(default_ver.as_deref(), Some("0.1.0"));

    // GET /api/v1/admin/releases returns bare array with counts and device entries.
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/releases")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list = body_json(list_res).await;
    let arr = list.as_array().expect("bare array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["counts"]["updated"], 1);
    assert_eq!(arr[0]["counts"]["rolled_back"], 1);
    assert_eq!(arr[0]["devices"].as_array().unwrap().len(), 2);

    let audit_actions: Vec<(String,)> = sqlx::query_as(
        "SELECT action FROM audit_logs WHERE action IN ('release_uploaded', 'release_rollout') ORDER BY created_at ASC",
    )
    .fetch_all(state.db.pool())
    .await
    .unwrap();
    assert_eq!(audit_actions.len(), 3);
    assert_eq!(audit_actions[0].0, "release_uploaded");
    assert_eq!(audit_actions[1].0, "release_rollout");
    assert_eq!(audit_actions[2].0, "release_rollout");

    let _ = canary_ws.close(None).await;
    let _ = default_ws.close(None).await;
}

#[tokio::test]
async fn releases_rbac_and_validation_reject_non_super_admin_and_traversal() {
    let (app, state, _addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;
    let op_cookie = create_user(&app, &super_cookie, "op@xentinel.local", AdminRole::ItOperator).await;
    let aud_cookie = create_user(&app, &super_cookie, "aud@xentinel.local", AdminRole::Auditor).await;

    let (rel_sk, _) = generate_keypair();
    let payload = b"binary-bytes";
    let sha = sha256_hex(payload);
    let manifest = ReleaseManifest::signed("0.2.0", &sha, payload.len() as u64, &rel_sk);

    // ItOperator and Auditor can GET releases, but get 403 on upload and rollout.
    for role_cookie in [&op_cookie, &aud_cookie] {
        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, role_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);

        let post_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, role_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "version": "0.2.0",
                            "sha256": sha,
                            "signature_b64": manifest.signature,
                            "binary_b64": STANDARD.encode(payload)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_res.status(), StatusCode::FORBIDDEN);

        let rollout_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases/0.2.0/rollout")
                    .header(header::COOKIE, role_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "target": "canary" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rollout_res.status(), StatusCode::FORBIDDEN);

        // SuperAdminUser extractor runs in FromRequestParts before body parsing/limits,
        // so non-JSON or oversized payloads from non-SuperAdmin return 403 (not 400/413/415/422).
        let bad_body_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, role_cookie)
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(Body::from("not-json-at-all"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_body_res.status(), StatusCode::FORBIDDEN);

        let oversized_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, role_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 25 * 1024 * 1024]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized_res.status(), StatusCode::FORBIDDEN);
    }

    // Path traversal & bad version rejected on upload and download.
    for bad_ver in ["../evil", "1..2", ".hidden", "v1/2", r"v1\2"] {
        let bad_upload = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, &super_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "version": bad_ver,
                            "sha256": sha,
                            "signature_b64": manifest.signature,
                            "binary_b64": STANDARD.encode(payload)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bad_upload.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for version {bad_ver}"
        );
    }

    let bad_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/releases/..secret/binary")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_dl.status(), StatusCode::BAD_REQUEST);

    // SHA-256 mismatch rejected.
    let bad_sha = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "version": "0.2.1",
                        "sha256": "0".repeat(64),
                        "signature_b64": manifest.signature,
                        "binary_b64": STANDARD.encode(payload)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sha.status(), StatusCode::BAD_REQUEST);

    // Invalid signature length rejected.
    let bad_sig = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "version": "0.2.2",
                        "sha256": sha,
                        "signature_b64": STANDARD.encode(b"too-short"),
                        "binary_b64": STANDARD.encode(payload)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sig.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn offline_pending_device_receives_trigger_update_on_reconnect_and_failure_clears_downloading() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;

    // Enroll a device that stays OFFLINE during rollout.
    let (offline_id, offline_sk) =
        enroll_device(&app, &super_cookie, "LAP-OFFLINE-01", "FP-OFFLINE-01").await;
    sqlx::query("UPDATE devices SET group_id = $2 WHERE id = $1")
        .bind(offline_id)
        .bind(CANARY_GROUP_ID)
        .execute(state.db.pool())
        .await
        .unwrap();

    // Upload a 200 KiB payload (> 64 KiB stream chunk) to verify multi-chunk streaming too.
    let (rel_sk, _) = generate_keypair();
    let large_payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    let sha = sha256_hex(&large_payload);
    let manifest = ReleaseManifest::signed("0.3.0", &sha, large_payload.len() as u64, &rel_sk);

    let upload_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "version": "0.3.0",
                        "sha256": sha,
                        "signature_b64": manifest.signature,
                        "binary_b64": STANDARD.encode(&large_payload)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_res.status(), StatusCode::CREATED);

    // Streamed download returns exact bytes, Content-Length, and x-xentinel-sha256.
    let dl_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/agent/releases/0.3.0/binary")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert_eq!(
        dl_res.headers().get(header::CONTENT_LENGTH).unwrap().to_str().unwrap(),
        large_payload.len().to_string()
    );
    assert_eq!(
        dl_res.headers().get("x-xentinel-sha256").unwrap().to_str().unwrap(),
        sha
    );
    assert_eq!(body_bytes(dl_res).await, large_payload);

    // Trigger canary rollout while device is offline.
    let rollout_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases/0.3.0/rollout")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target": "canary" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rollout_res.status(), StatusCode::OK);

    // When the device later connects and finishes AuthOk, it immediately gets TriggerUpdate.
    let mut ws = connect_ws(addr, offline_id, &offline_sk).await;
    let frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("reconnected pending device must receive TriggerUpdate")
        .unwrap()
        .unwrap();
    match frame {
        WsMessage::Text(text) => match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::TriggerUpdate {
                manifest: got,
                download_url,
            } => {
                assert_eq!(got.version, "0.3.0");
                assert_eq!(got.sha256, sha);
                assert_eq!(download_url, "/api/v1/agent/releases/0.3.0/binary");
            }
            other => panic!("expected TriggerUpdate on reconnect, got {other:?}"),
        },
        other => panic!("unexpected ws frame: {other:?}"),
    }

    // Device reports Downloading, then update_failed (bad signature).
    let downloading = AgentMessage::UpdateStatus(UpdateStatus {
        version: "0.3.0".into(),
        state: UpdateState::Downloading,
        detail: None,
        timestamp: Utc::now(),
    });
    ws.send(WsMessage::Text(serde_json::to_string(&downloading).unwrap().into()))
        .await
        .unwrap();
    let failed = AgentMessage::Error {
        code: "update_failed".into(),
        message: "version=0.3.0; signature verification failed".into(),
    };
    ws.send(WsMessage::Text(serde_json::to_string(&failed).unwrap().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (db_state, db_detail): (String, Option<String>) = sqlx::query_as(
        "SELECT state, detail FROM device_update_status WHERE device_id = $1 AND version = '0.3.0'",
    )
    .bind(offline_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(db_state, "pending", "must leave downloading state after failure");
    assert_eq!(
        db_detail.as_deref(),
        Some("failed: signature verification failed")
    );

    let fail_audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE device_id = $1 AND action = 'device_update_failed'",
    )
    .bind(offline_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(fail_audit_count, 1);

    let _ = ws.close(None).await;

    // Reconnecting after failure must NOT auto-retry the failed release in a loop.
    let mut ws2 = connect_ws(addr, offline_id, &offline_sk).await;
    let retry_push = tokio::time::timeout(Duration::from_millis(250), ws2.next()).await;
    assert!(
        retry_push.is_err(),
        "failed release must not auto-retry infinitely on reconnect"
    );
    let _ = ws2.close(None).await;
}

#[tokio::test]
async fn release_rollout_prevents_stale_fallback_unscoped_failure_channel_downgrade_and_updated_overwrite() {
    let (app, state, addr, _guard) = setup_server().await;
    state
        .db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root")
        .await
        .unwrap();
    let super_cookie = login_cookie(&app, "root@xentinel.local", "RootPass!2026").await;

    let (dev_id, dev_sk) =
        enroll_device(&app, &super_cookie, "LAP-REG-01", "FP-REG-01").await;
    sqlx::query("UPDATE devices SET group_id = $2 WHERE id = $1")
        .bind(dev_id)
        .bind(CANARY_GROUP_ID)
        .execute(state.db.pool())
        .await
        .unwrap();

    let (rel_sk, _) = generate_keypair();
    for ver in ["0.2.0", "0.3.0"] {
        let payload = format!("payload-{ver}");
        let sha = sha256_hex(payload.as_bytes());
        let manifest = ReleaseManifest::signed(ver, &sha, payload.len() as u64, &rel_sk);
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/releases")
                    .header(header::COOKIE, &super_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "version": ver,
                            "sha256": sha,
                            "signature_b64": manifest.signature,
                            "binary_b64": STANDARD.encode(payload.as_bytes())
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    // Make sure 0.3.0 sorts strictly after 0.2.0 by created_at.
    sqlx::query("UPDATE agent_releases SET created_at = NOW() - INTERVAL '10 minutes' WHERE version = '0.2.0'")
        .execute(state.db.pool())
        .await
        .unwrap();

    // 1. Both 0.2.0 and 0.3.0 are pending; 0.3.0 fails -> reconnect must NOT fall back to 0.2.0.
    sqlx::query(
        "INSERT INTO device_update_status (device_id, version, state, detail, updated_at)
         VALUES ($1, '0.2.0', 'pending', 'queued for rollout', NOW()),
                ($1, '0.3.0', 'pending', 'failed: bad signature', NOW())",
    )
    .bind(dev_id)
    .execute(state.db.pool())
    .await
    .unwrap();

    assert!(
        xentinel_server::db::find_pending_release_for_device(state.db.pool(), dev_id)
            .await
            .unwrap()
            .is_none(),
        "must not fall back to older pending release 0.2.0 after newer 0.3.0 failed"
    );

    // 2. Unscoped update_invalid_version (no valid version) must NOT disturb unrelated downloading row.
    sqlx::query(
        "UPDATE device_update_status SET state = 'downloading', detail = NULL
         WHERE device_id = $1 AND version = '0.3.0'",
    )
    .bind(dev_id)
    .execute(state.db.pool())
    .await
    .unwrap();

    let mut ws = connect_ws(addr, dev_id, &dev_sk).await;
    let invalid_err = AgentMessage::Error {
        code: "update_invalid_version".into(),
        message: "version=../bad; invalid release version".into(),
    };
    ws.send(WsMessage::Text(serde_json::to_string(&invalid_err).unwrap().into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (still_state, still_detail): (String, Option<String>) = sqlx::query_as(
        "SELECT state, detail FROM device_update_status WHERE device_id = $1 AND version = '0.3.0'",
    )
    .bind(dev_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(still_state, "downloading", "unrelated downloading row must stay untouched");
    assert!(still_detail.is_none());

    let invalid_audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE device_id = $1 AND action = 'device_update_failed'",
    )
    .bind(dev_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(invalid_audit, 1, "audit log must still be written for update_invalid_version");

    // 3. Stale pending/downloading with skewed client clock must NOT overwrite existing updated row,
    //    and server NOW() must be used for updated_at.
    let stale_clock = Utc::now() - chrono::Duration::days(365);
    let recorded_upd = xentinel_server::db::record_device_update_status(
        state.db.pool(),
        dev_id,
        "0.3.0",
        UpdateState::Updated,
        Some("verified"),
        stale_clock,
    )
    .await
    .unwrap();
    assert!(recorded_upd);

    let (upd_state, upd_ts): (String, chrono::DateTime<Utc>) = sqlx::query_as(
        "SELECT state, updated_at FROM device_update_status WHERE device_id = $1 AND version = '0.3.0'",
    )
    .bind(dev_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(upd_state, "updated");
    assert!(
        (Utc::now() - upd_ts).num_seconds().abs() < 60,
        "updated_at must come from server NOW(), got {upd_ts}"
    );

    for stale_state in [UpdateState::Pending, UpdateState::Downloading] {
        let ok = xentinel_server::db::record_device_update_status(
            state.db.pool(),
            dev_id,
            "0.3.0",
            stale_state,
            Some("stale"),
            Utc::now(),
        )
        .await
        .unwrap();
        assert!(!ok, "{stale_state:?} must not overwrite updated state");
    }

    let (after_state,): (String,) = sqlx::query_as(
        "SELECT state FROM device_update_status WHERE device_id = $1 AND version = '0.3.0'",
    )
    .bind(dev_id)
    .fetch_one(state.db.pool())
    .await
    .unwrap();
    assert_eq!(after_state, "updated");

    // 4. Promote 0.3.0 to stable, then trigger canary again -> channel must remain stable.
    let promote = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases/0.3.0/rollout")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target": "all" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promote.status(), StatusCode::OK);
    assert_eq!(body_json(promote).await["channel"], "stable");

    let canary_again = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/releases/0.3.0/rollout")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target": "canary" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(canary_again.status(), StatusCode::OK);
    assert_eq!(
        body_json(canary_again).await["channel"],
        "stable",
        "canary rollout must not downgrade stable channel"
    );

    let _ = ws.close(None).await;
}
