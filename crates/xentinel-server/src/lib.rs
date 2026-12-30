pub mod auth;
pub mod db;
pub mod remote_relay;
pub mod routes_admin;
pub mod routes_agent;
pub mod ws_hub;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use sysinfo::System;

use crate::auth::LoginRateLimiter;
use crate::db::Db;
use crate::ws_hub::AgentHub;

pub const MAX_RELEASE_VERSION_LEN: usize = 64;

pub fn validate_release_version(version: &str) -> Result<(), &'static str> {
    if version.is_empty() || version.len() > MAX_RELEASE_VERSION_LEN {
        return Err("Versi rilis harus 1 sampai 64 karakter.");
    }
    if version.starts_with('.') || version.starts_with('-') || version.contains("..") {
        return Err("Format versi rilis tidak valid.");
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("Versi rilis hanya boleh memuat huruf, angka, '.', '_', atau '-'.");
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cookie_secure: bool,
    pub login_limiter: LoginRateLimiter,
    pub system_metrics: Arc<Mutex<System>>,
    pub hub: AgentHub,
    pub remote_idle_timeout: Duration,
    pub releases_dir: PathBuf,
}

impl AppState {
    pub fn new(db: Db, cookie_secure: bool) -> Self {
        let mut system = System::new();
        system.refresh_memory();
        system.refresh_cpu_usage();
        let releases_dir = std::env::var_os("XENTINEL_RELEASES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./releases"));
        Self {
            db,
            cookie_secure,
            login_limiter: LoginRateLimiter::default(),
            system_metrics: Arc::new(Mutex::new(system)),
            hub: AgentHub::new(),
            remote_idle_timeout: remote_relay::DEFAULT_IDLE_TIMEOUT,
            releases_dir,
        }
    }

    pub fn with_remote_idle_timeout(mut self, timeout: Duration) -> Self {
        self.remote_idle_timeout = timeout;
        self
    }

    pub fn with_releases_dir(mut self, dir: PathBuf) -> Self {
        self.releases_dir = dir;
        self
    }
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        eprintln!("database error: {err}");
        Self::internal("Terjadi kesalahan pada database server.")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub fn build_app(state: AppState) -> axum::Router {
    routes_admin::router()
        .merge(routes_agent::router())
        .merge(ws_hub::router())
        .merge(remote_relay::router())
        .with_state(state)
}
