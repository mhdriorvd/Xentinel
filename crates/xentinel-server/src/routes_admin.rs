use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, FromRequestParts, Path, Query, State};
use axum::http::header::SET_COOKIE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sysinfo::{Disks, System};
use uuid::Uuid;
use xentinel_protocol::auth::{sha256_hex, ReleaseManifest};
use xentinel_protocol::messages::{DiskInfo, ServerMessage, ShellKind};

use crate::auth::{
    build_clear_session_cookie, build_session_cookie, dummy_password_hash, extract_client_ip,
    extract_session_token, generate_session_token, hash_password, hash_session_token, require_role,
    verify_password, AdminRole, AdminUserResponse, AuthAdmin, SESSION_TTL_SECS,
};
use crate::db::{
    self, append_audit_log, AgentReleaseRow, DeviceGroupRow, DeviceRow, DeviceUpdateStatusRow,
    EnrollmentTokenRow, NewAuditLog, ShellJobRow,
};
use crate::ws_hub::AgentPresence;
use crate::{validate_release_version, ApiError, AppState};

const MIN_ADMIN_PASSWORD_LEN: usize = 10;
const DEFAULT_AUDIT_LIMIT: i64 = 200;
const MAX_AUDIT_LIMIT: i64 = 500;
const DEFAULT_SHELL_JOBS_LIMIT: i64 = 50;
const DEFAULT_SHELL_TIMEOUT_SECS: i32 = 60;
const MAX_SHELL_TIMEOUT_SECS: i32 = 300;
const MAX_SHELL_COMMAND_BYTES: usize = 64 * 1024;
const MAX_TOKEN_EXPIRY_HOURS: i64 = 87_600;
const IDLE_STATUS_THRESHOLD_SECS: u64 = 300;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const RELEASE_UPLOAD_BODY_LIMIT: usize = 24 * 1024 * 1024;
const MAX_RELEASE_BINARY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RELEASE_NOTES_LEN: usize = 2000;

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

#[derive(Debug, Deserialize)]
pub struct CreateDeviceGroupRequest {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceGroupResponse {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub device_count: i64,
    pub token_count: i64,
    pub created_at: DateTime<Utc>,
}

impl From<DeviceGroupRow> for DeviceGroupResponse {
    fn from(row: DeviceGroupRow) -> Self {
        Self {
            is_system: db::is_system_device_group(row.id),
            id: row.id,
            name: row.name,
            description: row.description,
            device_count: row.device_count,
            token_count: row.token_count,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateDeviceGroupRequest {
    pub group_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct CreateEnrollmentTokenRequest {
    pub label: String,
    pub max_uses: Option<i32>,
    pub expires_in_hours: Option<i64>,
    #[serde(default)]
    pub auto_assign_group: bool,
    pub group_id: Option<Uuid>,
    pub new_group_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EnrollmentTokenResponse {
    pub id: Uuid,
    pub label: String,
    pub token_prefix: String,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub max_uses: Option<i32>,
    pub used_count: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub active: bool,
}

impl From<EnrollmentTokenRow> for EnrollmentTokenResponse {
    fn from(row: EnrollmentTokenRow) -> Self {
        let unexpired = row.expires_at.map(|e| e > Utc::now()).unwrap_or(true);
        let under_cap = row.max_uses.map(|m| row.used_count < m).unwrap_or(true);
        Self {
            id: row.id,
            label: row.label,
            token_prefix: row.token_prefix,
            group_id: row.group_id,
            group_name: row.group_name,
            max_uses: row.max_uses,
            used_count: row.used_count,
            expires_at: row.expires_at,
            created_by: row.created_by,
            created_at: row.created_at,
            active: !row.revoked && unexpired && under_cap,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EnrollmentTokenCreatedResponse {
    #[serde(flatten)]
    pub metadata: EnrollmentTokenResponse,
    pub token: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeDeviceRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceResponse {
    pub id: Uuid,
    pub hostname: String,
    pub last_user: Option<String>,
    pub status: &'static str,
    pub idle_minutes: Option<u64>,
    pub last_seen: Option<DateTime<Utc>>,
    pub os_edition: Option<String>,
    pub os_build: Option<String>,
    pub agent_version: Option<String>,
    pub bios_serial: Option<String>,
    pub hardware_fingerprint: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub cpu: Option<String>,
    pub ram_mb: Option<u64>,
    pub disks: Vec<DiskInfo>,
    pub ip_address: Option<String>,
    pub mac_address: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub group_id: Option<Uuid>,
    pub group_name: Option<String>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
}

impl DeviceResponse {
    fn from_row(row: DeviceRow, presence: Option<&AgentPresence>) -> Self {
        let inv = &row.inventory_json;
        let connected = presence.is_some_and(|p| p.connected);
        let screen_locked = presence
            .map(|p| p.screen_locked)
            .unwrap_or(row.screen_locked);
        let idle_seconds = presence
            .map(|p| p.idle_seconds)
            .or_else(|| row.idle_seconds.and_then(|s| u64::try_from(s).ok()));
        let status = if row.revoked || !connected {
            "offline"
        } else if presence.is_some_and(|p| p.live_view_active) {
            "live_view"
        } else if screen_locked {
            "locked"
        } else if idle_seconds.is_some_and(|s| s >= IDLE_STATUS_THRESHOLD_SECS) {
            "idle"
        } else {
            "online"
        };

        let last_seen = presence.map(|p| p.last_seen_at).or(row.last_seen_at);
        let agent_version = presence
            .and_then(|p| p.agent_version.clone())
            .or(row.agent_version);
        let last_user = presence
            .and_then(|p| p.active_user.clone())
            .or(row.last_user);
        let disks = inv
            .get("disks")
            .and_then(|v| serde_json::from_value::<Vec<DiskInfo>>(v.clone()).ok())
            .unwrap_or_default();

        Self {
            id: row.id,
            hostname: row.hostname,
            last_user,
            status,
            idle_minutes: idle_seconds.map(|s| s / 60),
            last_seen,
            os_edition: row.os_edition,
            os_build: row.os_build,
            agent_version,
            bios_serial: inv_str(inv, "bios_serial"),
            hardware_fingerprint: Some(row.hardware_fingerprint),
            manufacturer: inv_str(inv, "manufacturer"),
            model: inv_str(inv, "model"),
            cpu: inv_str(inv, "cpu"),
            ram_mb: inv.get("ram_mb").and_then(Value::as_u64),
            disks,
            ip_address: inv_str(inv, "ip_address"),
            mac_address: inv_str(inv, "mac_address"),
            uptime_seconds: inv.get("uptime_seconds").and_then(Value::as_u64),
            group_id: row.group_id,
            group_name: row.group_name,
            revoked: row.revoked,
            created_at: row.created_at,
        }
    }
}

fn inv_str(inv: &Value, key: &str) -> Option<String> {
    inv.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Deserialize)]
pub struct ShellRequest {
    pub shell: String,
    pub command: String,
    pub timeout_secs: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct ShellJobResponse {
    pub id: Uuid,
    pub device_id: Uuid,
    pub shell: String,
    pub command: String,
    pub status: String,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit_code: Option<i32>,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

impl From<ShellJobRow> for ShellJobResponse {
    fn from(row: ShellJobRow) -> Self {
        Self {
            id: row.id,
            device_id: row.device_id,
            shell: row.shell,
            command: row.command,
            status: row.status,
            stdout: row.stdout,
            stderr: row.stderr,
            exit_code: row.exit_code,
            created_by: row.created_by,
            created_at: row.created_at,
            completed_at: row.completed_at,
        }
    }
}

fn parse_shell_kind(raw: &str) -> Result<ShellKind, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "powershell" => Ok(ShellKind::PowerShell),
        "cmd" => Ok(ShellKind::Cmd),
        _ => Err(ApiError::bad_request(
            "Jenis shell tidak valid (gunakan 'powershell' atau 'cmd').",
        )),
    }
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
        .route("/api/v1/admin/devices", get(list_devices_handler))
        .route("/api/v1/admin/devices/{id}", get(get_device_handler))
        .route(
            "/api/v1/admin/devices/{id}/group",
            patch(update_device_group_handler),
        )
        .route(
            "/api/v1/admin/devices/{id}/revoke",
            post(revoke_device_handler),
        )
        .route(
            "/api/v1/admin/groups",
            get(list_groups_handler).post(create_group_handler),
        )
        .route(
            "/api/v1/admin/groups/{id}",
            delete(delete_group_handler),
        )
        .route(
            "/api/v1/admin/devices/{id}/shell",
            post(run_device_shell_handler),
        )
        .route(
            "/api/v1/admin/devices/{id}/shell-jobs",
            get(list_device_shell_jobs_handler),
        )
        .route(
            "/api/v1/admin/enrollment-tokens",
            get(list_enrollment_tokens_handler).post(create_enrollment_token_handler),
        )
        .route(
            "/api/v1/admin/enrollment-tokens/{id}",
            delete(delete_enrollment_token_handler),
        )
        .route("/api/v1/admin/releases", get(list_releases_handler))
        .route(
            "/api/v1/admin/releases/{version}/rollout",
            post(rollout_release_handler),
        )
        .merge(
            Router::new()
                .route("/api/v1/admin/releases", post(upload_release_handler))
                .layer(DefaultBodyLimit::max(RELEASE_UPLOAD_BODY_LIMIT)),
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
    let (_, total_devices) = db::device_counts(state.db.pool()).await?;
    let online_devices = state.hub.online_count();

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

async fn list_devices_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
) -> Result<Json<Vec<DeviceResponse>>, ApiError> {
    let rows = db::list_devices(state.db.pool()).await?;
    let presence = state.hub.all_presence();
    let out = rows
        .into_iter()
        .map(|row| {
            let p = presence.get(&row.id);
            DeviceResponse::from_row(row, p)
        })
        .collect();
    Ok(Json(out))
}

async fn get_device_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
    Path(id): Path<Uuid>,
) -> Result<Json<DeviceResponse>, ApiError> {
    let row = db::find_device(state.db.pool(), id)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;
    let p = state.hub.presence(id);
    Ok(Json(DeviceResponse::from_row(row, p.as_ref())))
}

async fn update_device_group_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateDeviceGroupRequest>,
) -> Result<Json<DeviceResponse>, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;

    let target_group_name = match payload.group_id {
        Some(gid) => {
            let grp = db::find_device_group(state.db.pool(), gid)
                .await?
                .ok_or_else(|| ApiError::bad_request("Grup divisi tidak ditemukan."))?;
            Some(grp.name)
        }
        None => None,
    };

    let updated = db::update_device_group(state.db.pool(), id, payload.group_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    let detail_msg = match target_group_name.as_deref() {
        Some(name) => format!("group={name}"),
        None => "group=Tanpa Grup".to_string(),
    };
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: Some(updated.id),
            action: "device.group_updated",
            target_type: Some("device"),
            target_id: Some(&updated.id.to_string()),
            target_label: Some(&updated.hostname),
            detail: Some(&detail_msg),
            ip_address: Some(&client_ip),
            details_json: json!({
                "group_id": updated.group_id,
                "group_name": updated.group_name,
            }),
        },
    )
    .await?;

    let p = state.hub.presence(updated.id);
    Ok(Json(DeviceResponse::from_row(updated, p.as_ref())))
}

async fn list_groups_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
) -> Result<Json<Vec<DeviceGroupResponse>>, ApiError> {
    let rows = db::list_device_groups(state.db.pool()).await?;
    Ok(Json(
        rows.into_iter().map(DeviceGroupResponse::from).collect(),
    ))
}

async fn create_group_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Json(payload): Json<CreateDeviceGroupRequest>,
) -> Result<(StatusCode, Json<DeviceGroupResponse>), ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;

    let name = payload.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::bad_request(
            "Nama grup divisi wajib diisi (maks 80 karakter).",
        ));
    }
    let description = payload
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if description.is_some_and(|d| d.len() > 240) {
        return Err(ApiError::bad_request(
            "Deskripsi grup maksimal 240 karakter.",
        ));
    }

    if db::find_device_group_by_name_ci(state.db.pool(), name)
        .await?
        .is_some()
    {
        return Err(ApiError::conflict(format!(
            "Grup divisi '{name}' sudah ada."
        )));
    }

    let inserted = match db::insert_device_group(state.db.pool(), name, description).await {
        Ok(row) => row,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
            return Err(ApiError::conflict(format!(
                "Grup divisi '{name}' sudah ada."
            )));
        }
        Err(err) => return Err(ApiError::from(err)),
    };

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "device_group.created",
            target_type: Some("device_group"),
            target_id: Some(&inserted.id.to_string()),
            target_label: Some(&inserted.name),
            detail: description,
            ip_address: Some(&client_ip),
            details_json: json!({
                "name": inserted.name,
                "description": inserted.description,
            }),
        },
    )
    .await?;

    Ok((StatusCode::CREATED, Json(DeviceGroupResponse::from(inserted))))
}

async fn delete_group_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;
    if db::is_system_device_group(id) {
        return Err(ApiError::bad_request(
            "Grup sistem bawaan (Default / Canary) tidak dapat dihapus.",
        ));
    }

    let deleted_name = db::delete_device_group(state.db.pool(), id)
        .await?
        .ok_or_else(|| ApiError::not_found("Grup divisi tidak ditemukan."))?;

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "device_group.deleted",
            target_type: Some("device_group"),
            target_id: Some(&id.to_string()),
            target_label: Some(&deleted_name),
            detail: Some("device group deleted"),
            ip_address: Some(&client_ip),
            details_json: json!({}),
        },
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_device_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Result<Json<DeviceResponse>, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;

    let req: RevokeDeviceRequest = if body.is_empty() {
        RevokeDeviceRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::bad_request("Body JSON revoke tidak valid."))?
    };
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Update DB first, then drop live WS session (pairs with ws_hub double-check barrier).
    let updated = db::revoke_device(state.db.pool(), id, reason)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;
    state
        .hub
        .disconnect_device(id, reason.unwrap_or("device revoked by admin"));

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: Some(id),
            action: "device_revoked",
            target_type: Some("device"),
            target_id: Some(&id.to_string()),
            target_label: Some(&updated.hostname),
            detail: reason.or(Some("revoked by admin")),
            ip_address: Some(&client_ip),
            details_json: json!({ "reason": reason }),
        },
    )
    .await?;

    Ok(Json(DeviceResponse::from_row(updated, None)))
}

async fn run_device_shell_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Path(id): Path<Uuid>,
    Json(payload): Json<ShellRequest>,
) -> Result<(StatusCode, Json<ShellJobResponse>), ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;

    let shell_kind = parse_shell_kind(&payload.shell)?;
    let command = payload.command.trim();
    if command.is_empty() {
        return Err(ApiError::bad_request("Command tidak boleh kosong."));
    }
    if command.len() > MAX_SHELL_COMMAND_BYTES {
        return Err(ApiError::bad_request("Command melebihi batas maksimum 64 KiB."));
    }
    let timeout_secs = payload.timeout_secs.unwrap_or(DEFAULT_SHELL_TIMEOUT_SECS);
    if !(1..=MAX_SHELL_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(ApiError::bad_request("timeout_secs harus antara 1 sampai 300."));
    }

    let device = db::find_device(state.db.pool(), id)
        .await?
        .ok_or_else(|| ApiError::not_found("Perangkat tidak ditemukan."))?;
    if device.revoked {
        return Err(ApiError::conflict("Perangkat sudah di-revoke."));
    }
    if !state.hub.is_online(id) {
        return Err(ApiError::conflict("Perangkat sedang offline."));
    }

    let job = db::insert_shell_job(
        state.db.pool(),
        id,
        admin.id,
        shell_kind,
        command,
        timeout_secs,
    )
    .await?;

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: Some(id),
            action: "shell_executed",
            target_type: Some("device"),
            target_id: Some(&id.to_string()),
            target_label: Some(&device.hostname),
            detail: Some(&format!("shell={} job_id={}", job.shell, job.id)),
            ip_address: Some(&client_ip),
            details_json: json!({
                "job_id": job.id,
                "shell": job.shell,
                "timeout_secs": timeout_secs,
                "command": command,
            }),
        },
    )
    .await?;

    let msg = ServerMessage::RunShell {
        job_id: job.id,
        shell: shell_kind,
        command: command.to_string(),
        timeout_secs: timeout_secs as u32,
    };
    if state.hub.send_to_device(id, &msg).await.is_err() {
        let _ = db::fail_shell_job(
            state.db.pool(),
            job.id,
            "Perangkat terputus sebelum perintah dapat dikirim.",
        )
        .await;
        return Err(ApiError::conflict(
            "Perangkat terputus sebelum perintah dapat dikirim.",
        ));
    }

    Ok((StatusCode::CREATED, Json(ShellJobResponse::from(job))))
}

async fn list_device_shell_jobs_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ShellJobResponse>>, ApiError> {
    let exists = db::find_device(state.db.pool(), id).await?.is_some();
    if !exists {
        return Err(ApiError::not_found("Perangkat tidak ditemukan."));
    }
    let rows = db::list_shell_jobs_for_device(state.db.pool(), id, DEFAULT_SHELL_JOBS_LIMIT).await?;
    Ok(Json(rows.into_iter().map(ShellJobResponse::from).collect()))
}

async fn list_enrollment_tokens_handler(
    State(state): State<AppState>,
    admin: AuthAdmin,
) -> Result<Json<Vec<EnrollmentTokenResponse>>, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;
    let rows = db::list_enrollment_tokens(state.db.pool()).await?;
    Ok(Json(
        rows.into_iter().map(EnrollmentTokenResponse::from).collect(),
    ))
}

async fn create_enrollment_token_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Json(payload): Json<CreateEnrollmentTokenRequest>,
) -> Result<(StatusCode, Json<EnrollmentTokenCreatedResponse>), ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;

    let label = payload.label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(ApiError::bad_request("Label token wajib diisi (maks 120 karakter)."));
    }
    if let Some(max_uses) = payload.max_uses {
        if max_uses <= 0 {
            return Err(ApiError::bad_request("max_uses harus lebih dari 0."));
        }
    }
    let expires_at = match payload.expires_in_hours {
        Some(hours) => {
            if !(1..=MAX_TOKEN_EXPIRY_HOURS).contains(&hours) {
                return Err(ApiError::bad_request("expires_in_hours tidak valid."));
            }
            Some(Utc::now() + Duration::hours(hours))
        }
        None => None,
    };

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));

    let resolved_group_id = if payload.auto_assign_group {
        let new_name = payload
            .new_group_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(name) = new_name {
            if name.len() > 80 {
                return Err(ApiError::bad_request(
                    "Nama grup divisi maksimal 80 karakter.",
                ));
            }
            if db::find_device_group_by_name_ci(state.db.pool(), name)
                .await?
                .is_some()
            {
                return Err(ApiError::conflict(format!(
                    "Grup divisi '{name}' sudah ada. Pilih dari daftar grup yang tersedia."
                )));
            }
            let created_group = match db::insert_device_group(state.db.pool(), name, None).await {
                Ok(row) => row,
                Err(sqlx::Error::Database(db_err))
                    if db_err.code().as_deref() == Some("23505") =>
                {
                    return Err(ApiError::conflict(format!(
                        "Grup divisi '{name}' sudah ada. Pilih dari daftar grup yang tersedia."
                    )));
                }
                Err(err) => return Err(ApiError::from(err)),
            };
            append_audit_log(
                state.db.pool(),
                NewAuditLog {
                    admin_id: Some(admin.id),
                    device_id: None,
                    action: "device_group.created",
                    target_type: Some("device_group"),
                    target_id: Some(&created_group.id.to_string()),
                    target_label: Some(&created_group.name),
                    detail: Some("created inline from enrollment token"),
                    ip_address: Some(&client_ip),
                    details_json: json!({
                        "name": created_group.name,
                        "source": "enrollment_token",
                    }),
                },
            )
            .await?;
            Some(created_group.id)
        } else if let Some(gid) = payload.group_id {
            let exists = db::find_device_group(state.db.pool(), gid).await?.is_some();
            if !exists {
                return Err(ApiError::bad_request("Grup divisi yang dipilih tidak ditemukan."));
            }
            Some(gid)
        } else {
            return Err(ApiError::bad_request(
                "Pilih grup divisi atau masukkan nama grup divisi baru.",
            ));
        }
    } else {
        None
    };

    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let plaintext = format!("xtk_{}", URL_SAFE_NO_PAD.encode(raw));
    let token_prefix: String = plaintext.chars().take(12).collect();
    let token_hash = sha256_hex(plaintext.as_bytes());

    let row = db::insert_enrollment_token(
        state.db.pool(),
        label,
        &token_prefix,
        &token_hash,
        resolved_group_id,
        payload.max_uses,
        expires_at,
        admin.id,
    )
    .await?;

    let detail = match row.group_name.as_deref() {
        Some(g) => format!("prefix={}, group={g}", row.token_prefix),
        None => format!("prefix={}, group=Tanpa Grup", row.token_prefix),
    };
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "enrollment_token.created",
            target_type: Some("enrollment_token"),
            target_id: Some(&row.id.to_string()),
            target_label: Some(&row.label),
            detail: Some(&detail),
            ip_address: Some(&client_ip),
            details_json: json!({
                "token_prefix": row.token_prefix,
                "group_id": row.group_id,
                "group_name": row.group_name,
                "max_uses": row.max_uses,
                "expires_at": row.expires_at,
            }),
        },
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(EnrollmentTokenCreatedResponse {
            metadata: EnrollmentTokenResponse::from(row),
            token: plaintext,
        }),
    ))
}

async fn delete_enrollment_token_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    admin: AuthAdmin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_role(&admin, &[AdminRole::SuperAdmin, AdminRole::ItOperator])?;
    let label = db::revoke_enrollment_token(state.db.pool(), id)
        .await?
        .ok_or_else(|| ApiError::not_found("Token enrollment tidak ditemukan."))?;

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "enrollment_token.revoked",
            target_type: Some("enrollment_token"),
            target_id: Some(&id.to_string()),
            target_label: Some(&label),
            detail: Some("enrollment token revoked"),
            ip_address: Some(&client_ip),
            details_json: json!({}),
        },
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct UploadReleaseRequest {
    pub version: String,
    pub sha256: String,
    pub signature_b64: String,
    pub binary_b64: String,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RolloutReleaseRequest {
    pub target: String,
}

#[derive(Debug, Serialize, Default)]
pub struct ReleaseRolloutCounts {
    pub pending: usize,
    pub downloading: usize,
    pub updated: usize,
    pub rolled_back: usize,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct DeviceUpdateStatusResponse {
    pub device_id: Uuid,
    pub hostname: String,
    pub group_name: Option<String>,
    pub state: String,
    pub detail: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct AgentReleaseResponse {
    pub version: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub signature_b64: String,
    pub channel: String,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub counts: ReleaseRolloutCounts,
    pub devices: Vec<DeviceUpdateStatusResponse>,
}

fn build_release_response(
    release: AgentReleaseRow,
    statuses: Vec<DeviceUpdateStatusRow>,
) -> AgentReleaseResponse {
    let mut counts = ReleaseRolloutCounts::default();
    let devices: Vec<DeviceUpdateStatusResponse> = statuses
        .into_iter()
        .map(|s| {
            counts.total += 1;
            match s.state.as_str() {
                "pending" => counts.pending += 1,
                "downloading" => counts.downloading += 1,
                "updated" => counts.updated += 1,
                "rolled_back" => counts.rolled_back += 1,
                _ => {}
            }
            DeviceUpdateStatusResponse {
                device_id: s.device_id,
                hostname: s.hostname,
                group_name: s.group_name,
                state: s.state,
                detail: s.detail,
                updated_at: s.updated_at,
            }
        })
        .collect();

    AgentReleaseResponse {
        version: release.version,
        sha256: release.sha256,
        size_bytes: release.size_bytes,
        signature_b64: release.signature_b64,
        channel: release.channel,
        created_by: release.created_by,
        created_at: release.created_at,
        counts,
        devices,
    }
}

async fn list_releases_handler(
    State(state): State<AppState>,
    _admin: AuthAdmin,
) -> Result<Json<Vec<AgentReleaseResponse>>, ApiError> {
    let releases = db::list_agent_releases(state.db.pool()).await?;
    let statuses = db::list_device_update_statuses(state.db.pool(), None).await?;
    let mut by_version: std::collections::HashMap<String, Vec<DeviceUpdateStatusRow>> =
        std::collections::HashMap::new();
    for status in statuses {
        by_version
            .entry(status.version.clone())
            .or_default()
            .push(status);
    }

    let out = releases
        .into_iter()
        .map(|rel| {
            let dev_rows = by_version.remove(&rel.version).unwrap_or_default();
            build_release_response(rel, dev_rows)
        })
        .collect();
    Ok(Json(out))
}

struct SuperAdminUser(AuthAdmin);

impl FromRequestParts<AppState> for SuperAdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let admin = AuthAdmin::from_request_parts(parts, state).await?;
        require_role(&admin, &[AdminRole::SuperAdmin])?;
        Ok(Self(admin))
    }
}

async fn upload_release_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    SuperAdminUser(admin): SuperAdminUser,
    Json(payload): Json<UploadReleaseRequest>,
) -> Result<(StatusCode, Json<AgentReleaseResponse>), ApiError> {
    let version = payload.version.trim();
    validate_release_version(version).map_err(ApiError::bad_request)?;

    let sha256 = payload.sha256.trim().to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("sha256 harus berupa 64 karakter hex."));
    }

    let sig_trimmed = payload.signature_b64.trim();
    let sig_bytes = STANDARD
        .decode(sig_trimmed)
        .map_err(|_| ApiError::bad_request("signature_b64 bukan base64 valid."))?;
    if sig_bytes.len() != 64 {
        return Err(ApiError::bad_request(
            "signature_b64 harus berukuran tepat 64 byte (Ed25519).",
        ));
    }

    let binary_bytes = STANDARD
        .decode(payload.binary_b64.trim())
        .map_err(|_| ApiError::bad_request("binary_b64 bukan base64 valid."))?;
    if binary_bytes.is_empty() {
        return Err(ApiError::bad_request("Biner rilis tidak boleh kosong."));
    }
    if binary_bytes.len() > MAX_RELEASE_BINARY_BYTES {
        return Err(ApiError::bad_request(
            "Ukuran biner rilis melebihi batas 16 MiB.",
        ));
    }

    let actual_sha = sha256_hex(&binary_bytes);
    if actual_sha != sha256 {
        return Err(ApiError::bad_request(
            "SHA-256 biner tidak cocok dengan nilai sha256 yang dikirim.",
        ));
    }

    let notes = payload
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if notes.is_some_and(|n| n.len() > MAX_RELEASE_NOTES_LEN) {
        return Err(ApiError::bad_request(
            "Catatan rilis maksimal 2000 karakter.",
        ));
    }

    if db::find_agent_release(state.db.pool(), version)
        .await?
        .is_some()
    {
        return Err(ApiError::conflict("Versi rilis sudah terdaftar."));
    }

    tokio::fs::create_dir_all(&state.releases_dir)
        .await
        .map_err(|err| {
            eprintln!("failed to create releases dir: {err}");
            ApiError::internal("Gagal menyiapkan direktori penyimpanan rilis.")
        })?;
    let file_path = state.releases_dir.join(format!("{version}.bin"));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file_path)
        .await
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                ApiError::conflict("File rilis untuk versi ini sudah ada.")
            } else {
                eprintln!("failed to create release file: {err}");
                ApiError::internal("Gagal menyimpan file biner rilis.")
            }
        })?;
    use tokio::io::AsyncWriteExt as _;
    if let Err(err) = file.write_all(&binary_bytes).await {
        drop(file);
        let _ = tokio::fs::remove_file(&file_path).await;
        eprintln!("failed to write release file: {err}");
        return Err(ApiError::internal("Gagal menulis file biner rilis."));
    }
    let _ = file.flush().await;
    drop(file);

    let file_path_str = file_path.to_string_lossy().to_string();
    let inserted = match db::insert_agent_release(
        state.db.pool(),
        version,
        &actual_sha,
        binary_bytes.len() as i64,
        sig_trimmed,
        &file_path_str,
        admin.id,
    )
    .await
    {
        Ok(row) => row,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Err(ApiError::conflict("Versi rilis sudah terdaftar."));
        }
        Err(err) => {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Err(err.into());
        }
    };

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "release_uploaded",
            target_type: Some("agent_release"),
            target_id: Some(version),
            target_label: Some(version),
            detail: notes.or(Some("signed agent release uploaded")),
            ip_address: Some(&client_ip),
            details_json: json!({
                "version": version,
                "sha256": actual_sha,
                "size_bytes": binary_bytes.len(),
                "notes": notes,
            }),
        },
    )
    .await?;

    Ok((StatusCode::CREATED, Json(build_release_response(inserted, vec![]))))
}

async fn rollout_release_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    SuperAdminUser(admin): SuperAdminUser,
    Path(version): Path<String>,
    Json(payload): Json<RolloutReleaseRequest>,
) -> Result<Json<AgentReleaseResponse>, ApiError> {
    validate_release_version(&version).map_err(ApiError::bad_request)?;

    let target = payload.target.trim().to_ascii_lowercase();
    let target_all = match target.as_str() {
        "canary" => false,
        "all" => true,
        _ => {
            return Err(ApiError::bad_request(
                "target rollout tidak valid (gunakan 'canary' atau 'all').",
            ));
        }
    };

    let Some((release, target_ids)) =
        db::prepare_release_rollout(state.db.pool(), &version, target_all).await?
    else {
        return Err(ApiError::not_found("Rilis agen tidak ditemukan."));
    };

    let manifest = ReleaseManifest {
        version: release.version.clone(),
        sha256: release.sha256.clone(),
        size_bytes: release.size_bytes.max(0) as u64,
        signature: release.signature_b64.clone(),
    };
    let download_url = format!("/api/v1/agent/releases/{}/binary", release.version);
    let msg = ServerMessage::TriggerUpdate {
        manifest,
        download_url,
    };

    let mut dispatched_online = 0usize;
    for device_id in &target_ids {
        if state.hub.try_send_to_device(*device_id, &msg).is_ok() {
            dispatched_online += 1;
        }
    }

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    append_audit_log(
        state.db.pool(),
        NewAuditLog {
            admin_id: Some(admin.id),
            device_id: None,
            action: "release_rollout",
            target_type: Some("agent_release"),
            target_id: Some(&release.version),
            target_label: Some(&release.version),
            detail: Some(&format!(
                "target={target} queued={} online_dispatched={dispatched_online}",
                target_ids.len()
            )),
            ip_address: Some(&client_ip),
            details_json: json!({
                "version": release.version,
                "target": target,
                "channel": release.channel,
                "queued_devices": target_ids.len(),
                "dispatched_online": dispatched_online,
            }),
        },
    )
    .await?;

    let statuses = db::list_device_update_statuses(state.db.pool(), Some(&release.version)).await?;
    Ok(Json(build_release_response(release, statuses)))
}
