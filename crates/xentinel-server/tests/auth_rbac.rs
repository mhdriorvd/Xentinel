use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use xentinel_server::auth::{hash_password, verify_password, AdminRole};
use xentinel_server::db::{append_audit_log, Db, NewAuditLog};
use xentinel_server::{build_app, AppState};

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:5432/xentinel_test".into())
}

static TEST_DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TEST_DB_ADVISORY_LOCK_KEY: i64 = 88_421_005;

struct TestDbGuard {
    _lock_conn: sqlx::PgConnection,
    _local: tokio::sync::MutexGuard<'static, ()>,
}

async fn setup_app() -> (axum::Router, Db, TestDbGuard) {
    use sqlx::Connection;

    let local = TEST_DB_LOCK.lock().await;
    let url = test_database_url();
    let mut lock_conn = sqlx::PgConnection::connect(&url)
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

    let state = AppState::new(db.clone(), false);
    let app = build_app(state);
    (
        app,
        db,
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

fn extract_session_cookie(response: &axum::response::Response) -> String {
    let raw = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("expected Set-Cookie header")
        .to_str()
        .expect("valid header string");
    assert!(raw.contains("HttpOnly"), "cookie must be HttpOnly: {raw}");
    assert!(
        raw.contains("SameSite=Lax"),
        "cookie must be SameSite=Lax: {raw}"
    );
    raw.split(';')
        .next()
        .expect("cookie pair")
        .to_string()
}

async fn login(
    app: &axum::Router,
    email: &str,
    password: &str,
    ip: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", ip)
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[test]
fn argon2id_password_hash_and_verify() {
    let hash = hash_password("StrongPass!2026").expect("hash password");
    assert!(hash.starts_with("$argon2id$"), "expected Argon2id hash: {hash}");
    assert!(verify_password("StrongPass!2026", &hash));
    assert!(!verify_password("WrongPass!2026", &hash));
    assert!(!verify_password("StrongPass!2026", "not-a-valid-phc-hash"));
}

#[tokio::test]
async fn auth_rbac_rate_limit_audit_logs_and_vps_health() {
    let (app, db, _db_guard) = setup_app().await;

    // 1. Seed initial SuperAdmin when admins table is empty.
    let bootstrapped = db
        .bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root Admin")
        .await
        .expect("bootstrap super admin");
    assert!(bootstrapped);
    let second_bootstrap = db
        .bootstrap_super_admin("other@xentinel.local", "OtherPass!2026", "Other Admin")
        .await
        .expect("second bootstrap is no-op");
    assert!(!second_bootstrap);

    // Confirm seeded device groups exist.
    let groups: Vec<String> =
        sqlx::query_scalar("SELECT name FROM device_groups ORDER BY name ASC")
            .fetch_all(db.pool())
            .await
            .expect("query device_groups");
    assert_eq!(groups, vec!["Canary".to_string(), "Default".to_string()]);

    // 2. SuperAdmin login, /me, cookie flags, and creating an Auditor account.
    let login_res = login(&app, "root@xentinel.local", "RootPass!2026", "10.0.0.1").await;
    assert_eq!(login_res.status(), StatusCode::OK);
    let super_cookie = extract_session_cookie(&login_res);
    let super_user = body_json(login_res).await;
    assert_eq!(super_user["email"], "root@xentinel.local");
    assert_eq!(super_user["display_name"], "Root Admin");
    assert_eq!(super_user["role"], "SuperAdmin");
    assert_eq!(super_user["active"], true);
    assert!(super_user["last_login_at"].is_string());

    let me_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_res.status(), StatusCode::OK);
    let me_json = body_json(me_res).await;
    assert_eq!(me_json["role"], "SuperAdmin");

    // Reject weak password (< 10 chars) on POST /api/v1/admin/users.
    let weak_pw_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "short@xentinel.local",
                        "display_name": "Short",
                        "password": "short",
                        "role": "Auditor"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(weak_pw_res.status(), StatusCode::BAD_REQUEST);
    assert!(body_json(weak_pw_res).await["error"].is_string());

    // Create Auditor user as SuperAdmin.
    let create_auditor = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &super_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "auditor@xentinel.local",
                        "display_name": "Security Auditor",
                        "password": "AuditorPass!2026",
                        "role": AdminRole::Auditor
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_auditor.status(), StatusCode::CREATED);
    let auditor_json = body_json(create_auditor).await;
    assert_eq!(auditor_json["role"], "Auditor");

    let list_users_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_users_res.status(), StatusCode::OK);
    let users_arr = body_json(list_users_res).await;
    assert_eq!(users_arr.as_array().unwrap().len(), 2);

    // 3. Auditor session receives 403 Forbidden on POST /api/v1/admin/users and GET /api/v1/admin/users.
    let auditor_login = login(&app, "auditor@xentinel.local", "AuditorPass!2026", "10.0.0.2").await;
    assert_eq!(auditor_login.status(), StatusCode::OK);
    let auditor_cookie = extract_session_cookie(&auditor_login);

    let auditor_create_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &auditor_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "evil@xentinel.local",
                        "display_name": "Evil",
                        "password": "EvilPassword!2026",
                        "role": "SuperAdmin"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auditor_create_user.status(), StatusCode::FORBIDDEN);
    assert!(body_json(auditor_create_user).await["error"].is_string());

    let auditor_list_users = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auditor_list_users.status(), StatusCode::FORBIDDEN);

    // 4. Six rapid failed logins from the same IP -> 429 Too Many Requests on the 6th.
    for attempt in 1..=5 {
        let res = login(&app, "root@xentinel.local", "wrong-password", "203.0.113.9").await;
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should return 401"
        );
    }
    let blocked = login(&app, "root@xentinel.local", "RootPass!2026", "203.0.113.9").await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(body_json(blocked).await["error"].is_string());

    // Different IP is unaffected.
    let other_ip = login(&app, "root@xentinel.local", "RootPass!2026", "203.0.113.10").await;
    assert_eq!(other_ip.status(), StatusCode::OK);

    // 5. Append-only audit logs and no DELETE/UPDATE endpoint on /api/v1/admin/audit-logs.
    let super_id = Uuid::parse_str(super_user["id"].as_str().unwrap()).unwrap();
    let audit_id = append_audit_log(
        db.pool(),
        NewAuditLog {
            admin_id: Some(super_id),
            device_id: None,
            action: "policy.checked",
            target_type: Some("system"),
            target_id: Some("phase-1"),
            target_label: Some("Phase 1 MVP"),
            detail: Some("manual audit verification"),
            ip_address: Some("10.0.0.1"),
            details_json: json!({ "ok": true }),
        },
    )
    .await
    .expect("append_audit_log");

    let logs_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs")
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_res.status(), StatusCode::OK);
    let logs = body_json(logs_res).await;
    let logs_arr = logs.as_array().expect("audit-logs must return bare JSON array");
    let inserted = logs_arr
        .iter()
        .find(|row| row["id"].as_str() == Some(&audit_id.to_string()))
        .expect("inserted audit log present");
    assert_eq!(inserted["action"], "policy.checked");
    assert_eq!(inserted["actor_email"], "root@xentinel.local");
    assert_eq!(inserted["actor_role"], "SuperAdmin");
    assert_eq!(inserted["target_type"], "system");
    assert_eq!(inserted["target_label"], "Phase 1 MVP");
    assert_eq!(inserted["detail"], "manual audit verification");
    assert_eq!(inserted["ip_address"], "10.0.0.1");
    assert!(inserted["timestamp"].is_string());

    let delete_logs = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/admin/audit-logs")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete_logs.status(), StatusCode::METHOD_NOT_ALLOWED);

    let patch_logs = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/audit-logs")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_logs.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 6. VPS health returns real non-zero metrics matching client.ts VpsHealth.
    let health_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/health/vps")
                .header(header::COOKIE, &auditor_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_res.status(), StatusCode::OK);
    let health = body_json(health_res).await;
    assert_eq!(health["status"], "ok");
    assert!(health["ram_total_mb"].as_u64().unwrap() > 0);
    assert!(health["ram_used_mb"].as_u64().unwrap() > 0);
    assert!(health["disk_total_gb"].as_f64().unwrap() > 0.0);
    assert!(health["server_version"].is_string());
    assert!(health["uptime_seconds"].as_u64().is_some());
    assert_eq!(health["online_devices"], 0);
    assert_eq!(health["total_devices"], 0);

    // 7. Logout invalidates the session cookie immediately.
    let logout_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/logout")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::NO_CONTENT);
    let clear_cookie = logout_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(clear_cookie.contains("Max-Age=0"));

    let after_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .header(header::COOKIE, &super_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn concurrent_login_burst_cannot_exceed_rate_limit() {
    let (app, db, _db_guard) = setup_app().await;
    db.bootstrap_super_admin("root@xentinel.local", "RootPass!2026", "Root Admin")
        .await
        .expect("bootstrap super admin");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
            login(&app, "root@xentinel.local", "wrong-password", "198.51.100.7")
                .await
                .status()
        }));
    }

    let mut unauthorized = 0usize;
    let mut too_many = 0usize;
    for handle in handles {
        match handle.await.expect("join login task") {
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            StatusCode::TOO_MANY_REQUESTS => too_many += 1,
            other => panic!("unexpected status during burst: {other}"),
        }
    }

    assert!(
        unauthorized <= 5,
        "at most 5 concurrent failures allowed, got {unauthorized}"
    );
    assert!(
        too_many >= 3,
        "at least 3 concurrent requests must be rate-limited, got {too_many}"
    );
}
