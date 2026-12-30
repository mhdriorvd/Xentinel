use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng as PwOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::FromRequestParts;
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xentinel_protocol::auth::sha256_hex;

use crate::db::{self, AdminRow};
use crate::{ApiError, AppState};

pub const SESSION_COOKIE_NAME: &str = "xentinel_session";
pub const SESSION_TTL_SECS: i64 = 86_400;

const LOGIN_MAX_FAILED_ATTEMPTS: usize = 5;
const LOGIN_WINDOW: Duration = Duration::from_secs(300);
const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminRole {
    SuperAdmin,
    ItOperator,
    Auditor,
}

impl AdminRole {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::ItOperator => "it_operator",
            Self::Auditor => "auditor",
        }
    }

    pub fn from_db_str(value: &str) -> Result<Self, ApiError> {
        match value {
            "super_admin" => Ok(Self::SuperAdmin),
            "it_operator" => Ok(Self::ItOperator),
            "auditor" => Ok(Self::Auditor),
            _ => Err(ApiError::internal("Role admin tidak dikenali.")),
        }
    }

    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "SuperAdmin",
            Self::ItOperator => "ItOperator",
            Self::Auditor => "Auditor",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminUserResponse {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: AdminRole,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl TryFrom<AdminRow> for AdminUserResponse {
    type Error = ApiError;

    fn try_from(row: AdminRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            email: row.email,
            display_name: row.display_name,
            role: AdminRole::from_db_str(&row.role)?,
            active: row.active,
            created_at: row.created_at,
            last_login_at: row.last_login_at,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AuthAdmin {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: AdminRole,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl AuthAdmin {
    pub fn to_response(&self) -> AdminUserResponse {
        AdminUserResponse {
            id: self.id,
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            role: self.role,
            active: self.active,
            created_at: self.created_at,
            last_login_at: self.last_login_at,
        }
    }
}

impl TryFrom<AdminRow> for AuthAdmin {
    type Error = ApiError;

    fn try_from(row: AdminRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            email: row.email,
            display_name: row.display_name,
            role: AdminRole::from_db_str(&row.role)?,
            active: row.active,
            created_at: row.created_at,
            last_login_at: row.last_login_at,
        })
    }
}

impl FromRequestParts<AppState> for AuthAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = extract_session_token(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("Sesi admin diperlukan."))?;
        let token_hash = hash_session_token(&token);
        let row = db::find_active_admin_by_session_hash(state.db.pool(), &token_hash)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Sesi admin berakhir atau tidak valid."))?;
        AuthAdmin::try_from(row)
    }
}

pub fn require_role(admin: &AuthAdmin, allowed: &[AdminRole]) -> Result<(), ApiError> {
    if allowed.contains(&admin.role) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "Akun Anda tidak memiliki izin untuk aksi ini.",
        ))
    }
}

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut PwOsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
}

pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn dummy_password_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("xentinel-dummy-constant-timing-guard")
            .expect("argon2 dummy hash generation cannot fail")
    })
}

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash_session_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix(SESSION_COOKIE_NAME) {
                if let Some(token) = val.strip_prefix('=') {
                    if !token.is_empty() {
                        return Some(token.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}{secure_attr}"
    )
}

pub fn build_clear_session_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_attr}")
}

/// Extracts client IP for rate limiting and audit logs.
/// shortcut: trusts `X-Forwarded-For` from loopback/private peers (Caddy bridge); configure explicit trusted proxy CIDRs if exposed behind untrusted LAN hops.
pub fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let trust_forwarded = match peer {
        None => true,
        Some(addr) => is_local_or_private(addr.ip()),
    };

    if trust_forwarded {
        if let Some(raw) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = raw.split(',').next().map(str::trim) {
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
    }

    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

fn is_local_or_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

#[derive(Clone)]
pub struct LoginRateLimiter {
    inner: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    max_attempts: usize,
    window: Duration,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new(LOGIN_MAX_FAILED_ATTEMPTS, LOGIN_WINDOW)
    }
}

impl LoginRateLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_attempts,
            window,
        }
    }

    pub fn is_allowed(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.get_mut(ip) else {
            return true;
        };
        prune_deque(entries, now, self.window);
        if entries.is_empty() {
            guard.remove(ip);
            return true;
        }
        entries.len() < self.max_attempts
    }

    pub fn record_failure(&self, ip: &str) {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if guard.len() >= MAX_TRACKED_IPS && !guard.contains_key(ip) {
            guard.retain(|_, entries| {
                prune_deque(entries, now, self.window);
                !entries.is_empty()
            });
            if guard.len() >= MAX_TRACKED_IPS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, entries)| entries.front().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }

        let entries = guard.entry(ip.to_string()).or_default();
        prune_deque(entries, now, self.window);
        entries.push_back(now);
    }

    pub fn reset(&self, ip: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(ip);
    }
}

fn prune_deque(entries: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(ts) = entries.front() {
        if now.duration_since(*ts) >= window {
            entries.pop_front();
        } else {
            break;
        }
    }
}
