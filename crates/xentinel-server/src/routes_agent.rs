use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use xentinel_protocol::auth::sha256_hex;
use xentinel_protocol::messages::{EnrollRequest, EnrollResponse};

use crate::auth::extract_client_ip;
use crate::db::{self, EnrollParams, EnrollTxError};
use crate::ws_hub::{parse_verifying_key_b64, HEARTBEAT_INTERVAL_SECS};
use crate::{ApiError, AppState};

const MAX_FINGERPRINT_LEN: usize = 256;
const MAX_HOSTNAME_LEN: usize = 255;
const MAX_VERSION_LEN: usize = 64;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/agent/enroll", post(enroll_handler))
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
