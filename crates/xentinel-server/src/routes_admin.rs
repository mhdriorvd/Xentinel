use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sysinfo::{Disks, System};
use uuid::Uuid;

use crate::auth::{
    build_clear_session_cookie, build_session_cookie, dummy_password_hash, extract_client_ip,
    extract_session_token, generate_session_token, hash_password, hash_session_token, require_role,
    verify_password, AdminRole, AdminUserResponse, AuthAdmin, SESSION_TTL_SECS,
};
use crate::db::{self, append_audit_log, NewAuditLog};
use crate::{ApiError, AppState};

const MIN_ADMIN_PASSWORD_LEN: usize = 10;
const DEFAULT_AUDIT_LIMIT: i64 = 200;
const MAX_AUDIT_LIMIT: i64 = 500;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateAdminUserRequest {
    pub email: String,
    pub display_name: String,
    pub password: String,
    pub role: AdminRole,
}

#[derive(Debug, Deserialize)]
pub struct AuditLogQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct AuditLogResponse {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub actor_email: Option<String>,
    pub actor_role: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_label: Option<String>,
    pub detail: Option<String>,
    pub ip_address: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct VpsHealthResponse {
    pub status: &'static str,
    pub cpu_percent: f32,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub online_devices: i64,
    pub total_devices: i64,
    pub server_version: &'static str,
    pub uptime_seconds: u64,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/login", post(login_handler))
        .route("/api/v1/admin/logout", post(logout_handler))
        .route("/api/v1/admin/me", get(me_handler))
        .route("/api/v1/admin/audit-logs", get(list_audit_logs_handler))
        .route("/api/v1/admin/health/vps", get(vps_health_handler))
        .route(
            "/api/v1/admin/users",
            get(list_users_handler).post(create_user_handler),
        )
}

async fn login_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    login_with_ip(state, client_ip, payload).await
}

async fn login_with_ip(
    state: AppState,
    client_ip: String,
    payload: LoginRequest,
) -> Result<Response, ApiError> {
    let Some(attempt_guard) = state.login_limiter.try_acquire_attempt(&client_ip) else {
        return Err(ApiError::too_many_requests(
            "Terlalu banyak percobaan login. Tunggu beberapa saat lalu coba lagi.",
        ));
    };

    let email = payload.email.trim().to_ascii_lowercase();
    let admin_opt = db::find_admin_by_email(state.db.pool(), &email).await?;

    let valid_admin = match admin_opt {
        Some(row) if row.active => {
            let password = payload.password;
            let hash = row.password_hash.clone();
            if verify_password_blocking(password, hash).await? {
                Some(row)
            } else {
                None
            }
        }
        Some(_) => None,
        None => {
            let password = payload.password;
            let dummy = dummy_password_hash().to_string();
            let _ = verify_password_blocking(password, dummy).await?;
            None
        }
    };

    let Some(mut admin_row) = valid_admin else {
        attempt_guard.complete(false);
        let _ = append_audit_log(
            state.db.pool(),
            NewAuditLog {
                admin_id: None,
                device_id: None,
                action: "admin.login_failed",
                target_type: Some("admin"),
                target_id: None,
                target_label: Some(&email),
                detail: Some("invalid credentials"),
                ip_address: Some(&client_ip),
                details_json: json!({ "email": email }),
            },
        )
        .await;
        return Err(ApiError::unauthorized("Email atau password tidak valid."));
    };

    attempt_guard.complete(true);

    let last_login = db::mark_admin_login(state.db.pool(), admin_row.id).await?;
    admin_row.last_login_at = Some(last_login);

    let token = generate_session_token();
    let token_hash = hash_session_token(&token);
    let expires_at = Utc::now() + Duration::seconds(SESSION_TTL_SECS);
    db::create_admin_session(state.db.pool(), &token_hash, admin_row.id, expires_at).await?;

    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin_row.id),
            device_id: None,
            action: "admin.login",
            target_type: Some("admin"),
            target_id: Some(&admin_row.id.to_string()),
            target_label: Some(&admin_row.email),
            detail: Some("session created"),
            ip_address: Some(&client_ip),
            details_json: json!({}),
        },
    )
    .await?;

    let body = AdminUserResponse::try_from(admin_row)?;
    let cookie = HeaderValue::from_str(&build_session_cookie(&token, state.cookie_secure))
        .map_err(|_| ApiError::internal("Gagal membentuk cookie sesi."))?;

    let mut response = (StatusCode::OK, Json(body)).into_response();
    response.headers_mut().insert(SET_COOKIE, cookie);
    Ok(response)
}

async fn logout_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    if let Some(token) = extract_session_token(&headers) {
        let token_hash = hash_session_token(&token);
        if let Some(admin_id) = db::delete_admin_session(state.db.pool(), &token_hash).await? {
            let _ = append_audit_log(
                state.db.pool(),
                NewAuditLog {
                    admin_id: Some(admin_id),
                    device_id: None,
                    action: "admin.logout",
                    target_type: Some("admin"),
                    target_id: Some(&admin_id.to_string()),
                    target_label: None,
                    detail: Some("session cleared"),
                    ip_address: Some(&client_ip),
                    details_json: json!({}),
                },
            )
            .await;
        }
    }

    let clear = HeaderValue::from_str(&build_clear_session_cookie(state.cookie_secure))
        .map_err(|_| ApiError::internal("Gagal menghapus cookie sesi."))?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(SET_COOKIE, clear);
    Ok(response)
}

async fn me_handler(admin: AuthAdmin) -> Json<AdminUserResponse> {
    Json(admin.to_response())
}

async fn list_audit_logs_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<Vec<AuditLogResponse>>, ApiError> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .clamp(1, MAX_AUDIT_LIMIT);
    let rows = db::list_audit_logs(state.db.pool(), limit).await?;
    let out = rows
        .into_iter()
        .map(|row| {
            let actor_role = row
                .actor_role
                .as_deref()
                .and_then(|r| AdminRole::from_db_str(r).ok())
                .map(|r| r.as_api_str().to_string());
            AuditLogResponse {
                id: row.id,
                timestamp: row.timestamp,
                actor_email: row.actor_email,
                actor_role,
                action: row.action,
                target_type: row.target_type,
                target_id: row.target_id,
                target_label: row.target_label,
                detail: row.detail,
                ip_address: row.ip_address,
            }
        })
        .collect();
    Ok(Json(out))
}

async fn vps_health_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
) -> Result<Json<VpsHealthResponse>, ApiError> {
    let (cpu_percent, ram_used_mb, ram_total_mb) = {
        let mut sys = state
            .system_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        let cpu = (sys.global_cpu_usage() * 10.0).round() / 10.0;
        let used = sys.used_memory() / BYTES_PER_MIB;
        let total = sys.total_memory() / BYTES_PER_MIB;
        (cpu, used, total)
    };

    let (disk_used_gb, disk_total_gb) = read_primary_disk_gb();
    let (online_devices, total_devices) = db::device_counts(state.db.pool()).await?;

    Ok(Json(VpsHealthResponse {
        status: "ok",
        cpu_percent,
        ram_used_mb,
        ram_total_mb,
        disk_used_gb,
        disk_total_gb,
        online_devices,
        total_devices,
        server_version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: System::uptime(),
    }))
}

fn read_primary_disk_gb() -> (f64, f64) {
    let disks = Disks::new_with_refreshed_list();
    let preferred_mount = if cfg!(windows) { "C:\\" } else { "/" };
    let selected = disks
        .list()
        .iter()
        .find(|d| d.mount_point().to_string_lossy().eq_ignore_ascii_case(preferred_mount))
        .or_else(|| disks.list().iter().max_by_key(|d| d.total_space()));

    match selected {
        Some(disk) => {
            let total = disk.total_space() as f64;
            let used = (total - disk.available_space() as f64).max(0.0);
            (round_1_decimal(used / BYTES_PER_GIB), round_1_decimal(total / BYTES_PER_GIB))
        }
        None => (0.0, 0.0),
    }
}

fn round_1_decimal(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

async fn list_users_handler(
    State(state): State<AppState>,
    admin: AuthAdmin,
) -> Result<Json<Vec<AdminUserResponse>>, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin])?;
    let rows = db::list_admins(state.db.pool()).await?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(AdminUserResponse::try_from(row)?);
    }
    Ok(Json(users))
}

async fn create_user_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Json(payload): Json<CreateAdminUserRequest>,
) -> Result<(StatusCode, Json<AdminUserResponse>), ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin])?;

    let email = payload.email.trim().to_ascii_lowercase();
    let display_name = payload.display_name.trim();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError::bad_request("Format email admin tidak valid."));
    }
    if display_name.is_empty() {
        return Err(ApiError::bad_request("Nama tampilan wajib diisi."));
    }
    if payload.password.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(
            "Password minimal harus 10 karakter.",
        ));
    }

    let password_hash = hash_password_blocking(payload.password).await?;

    let inserted = match db::insert_admin(
        state.db.pool(),
        &email,
        display_name,
        &password_hash,
        payload.role,
    )
    .await
    {
        Ok(row) => row,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
            return Err(ApiError::conflict("Email admin sudah terdaftar."));
        }
        Err(err) => return Err(err.into()),
    };

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "admin.user_created",
            target_type: Some("admin"),
            target_id: Some(&inserted.id.to_string()),
            target_label: Some(&inserted.email),
            detail: Some(&format!("role={}", payload.role.as_api_str())),
            ip_address: Some(&client_ip),
            details_json: json!({
                "role": payload.role.as_db_str(),
                "display_name": inserted.display_name
            }),
        },
    )
    .await?;

    Ok((StatusCode::CREATED, Json(AdminUserResponse::try_from(inserted)?)))
}

async fn verify_password_blocking(password: String, phc_hash: String) -> Result<bool, ApiError> {
    tokio::task::spawn_blocking(move || verify_password(&password, &phc_hash))
        .await
        .map_err(|_| ApiError::internal("Gagal memverifikasi password admin."))
}

async fn hash_password_blocking(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| ApiError::internal("Gagal memproses password admin."))?
        .map_err(|_| ApiError::internal("Gagal memproses password admin."))
}
