use std::net::SocketAddr;
use std::path::Path;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::io::AsyncReadExt as _;
use xentinel_protocol::auth::sha256_hex;
use xentinel_protocol::messages::{EnrollRequest, EnrollResponse};

use crate::auth::extract_client_ip;
use crate::db::{self, EnrollParams, EnrollTxError};
use crate::ws_hub::{parse_verifying_key_b64, HEARTBEAT_INTERVAL_SECS};
use crate::{validate_release_version, ApiError, AppState};

const MAX_FINGERPRINT_LEN: usize = 256;
const MAX_HOSTNAME_LEN: usize = 255;
const MAX_VERSION_LEN: usize = 64;
const RELEASE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/agent/enroll", post(enroll_handler))
        .route(
            "/api/v1/agent/releases/{version}/binary",
            get(download_release_binary_handler),
        )
}

async fn download_release_binary_handler(
    State(state): State<AppState>,
    AxumPath(version): AxumPath<String>,
) -> Result<Response, ApiError> {
    validate_release_version(&version).map_err(ApiError::bad_request)?;

    let release = db::find_agent_release(state.db.pool(), &version)
        .await?
        .ok_or_else(|| ApiError::not_found("Rilis agen tidak ditemukan."))?;

    let expected_name = format!("{version}.bin");
    let canonical_root = std::fs::canonicalize(&state.releases_dir)
        .map_err(|_| ApiError::not_found("File biner rilis tidak tersedia di server."))?;
    let candidate = Path::new(&release.file_path);
    let resolved = if candidate.is_file() {
        candidate.to_path_buf()
    } else {
        state.releases_dir.join(&expected_name)
    };
    let canonical_file = std::fs::canonicalize(&resolved)
        .map_err(|_| ApiError::not_found("File biner rilis tidak ditemukan di penyimpanan."))?;
    if !canonical_file.starts_with(&canonical_root)
        || canonical_file.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str())
    {
        return Err(ApiError::bad_request("Path file rilis tidak valid."));
    }

    let file = tokio::fs::File::open(&canonical_file)
        .await
        .map_err(|_| ApiError::not_found("Gagal membaca file biner rilis."))?;
    let file_len = file
        .metadata()
        .await
        .map_err(|_| ApiError::not_found("Gagal membaca metadata file biner rilis."))?
        .len();

    let stream = futures_util::stream::try_unfold(file, |mut f| async move {
        let mut buf = vec![0u8; RELEASE_STREAM_CHUNK_BYTES];
        match f.read(&mut buf).await {
            Ok(0) => Ok::<_, std::io::Error>(None),
            Ok(n) => {
                buf.truncate(n);
                Ok(Some((axum::body::Bytes::from(buf), f)))
            }
            Err(err) => Err(err),
        }
    });

    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&file_len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }
    if let Ok(sha_val) = HeaderValue::from_str(&release.sha256) {
        headers.insert("x-xentinel-sha256", sha_val);
    }
    Ok(resp)
}

async fn enroll_handler(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(payload): Json<EnrollRequest>,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let token = payload.enrollment_token.trim();
    let hostname = payload.hostname.trim();
    let fingerprint = payload.hardware_fingerprint.trim();
    let agent_version = payload.agent_version.trim();

    if token.is_empty() {
        return Err(ApiError::bad_request("enrollment_token wajib diisi."));
    }
    if hostname.is_empty() || hostname.len() > MAX_HOSTNAME_LEN {
        return Err(ApiError::bad_request("hostname tidak valid."));
    }
    if fingerprint.is_empty() || fingerprint.len() > MAX_FINGERPRINT_LEN {
        return Err(ApiError::bad_request("hardware_fingerprint tidak valid."));
    }
    if agent_version.is_empty() || agent_version.len() > MAX_VERSION_LEN {
        return Err(ApiError::bad_request("agent_version tidak valid."));
    }

    // Validate Ed25519 verifying key encoding and curve point before hitting DB.
    parse_verifying_key_b64(&payload.public_key_b64)
        .map_err(|_| ApiError::bad_request("public_key_b64 bukan kunci Ed25519 valid."))?;

    let inventory_json = payload
        .inventory
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| ApiError::bad_request("Data inventory tidak valid."))?;

    let client_ip = extract_client_ip(&headers, peer.map(|Extension(c)| c.0));
    let token_hash = sha256_hex(token.as_bytes());

    let outcome = db::enroll_device_tx(
        state.db.pool(),
        EnrollParams {
            token_hash: &token_hash,
            hardware_fingerprint: fingerprint,
            public_key_b64: payload.public_key_b64.trim(),
            hostname,
            agent_version,
            last_user: payload
                .inventory
                .as_ref()
                .and_then(|inv| inv.last_user.as_deref()),
            os_edition: payload
                .inventory
                .as_ref()
                .map(|inv| inv.os_edition.as_str()),
            os_build: payload.inventory.as_ref().map(|inv| inv.os_build.as_str()),
            inventory_json: inventory_json.as_ref(),
            ip_address: &client_ip,
        },
    )
    .await
    .map_err(|err| match err {
        EnrollTxError::InvalidToken(msg) => ApiError::unauthorized(msg),
        EnrollTxError::Db(db_err) => ApiError::from(db_err),
    })?;

    if outcome.rotated_existing {
        state
            .hub
            .disconnect_device(outcome.device_id, "key rotated via re-enrollment");
    }

    let status = if outcome.rotated_existing {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        Json(EnrollResponse {
            device_id: outcome.device_id,
            rotated_existing: outcome.rotated_existing,
            heartbeat_interval_secs: HEARTBEAT_INTERVAL_SECS,
        }),
    ))
}
