use axum::http::{HeaderMap, Method, Uri};
use chrono::Utc;
use kurobar_protocol::crypto::{
    b64_to_32, b64_to_64, http_signature_message, verify_ed25519, ws_auth_message,
};
use sqlx::PgPool;

use crate::{error::ApiError, AppState};

#[derive(Debug, Clone)]
pub struct AuthenticatedDevice {
    pub device_id: String,
    pub space_id: String,
    pub ed25519_pub: [u8; 32],
}

const MAX_CLOCK_SKEW_SECS: i64 = 300;
const NONCE_CACHE_LIMIT: usize = 20_000;

pub async fn authenticate_http(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<AuthenticatedDevice, ApiError> {
    let device_id = header(headers, "x-kurobar-device")?;
    let timestamp = header(headers, "x-kurobar-timestamp")?
        .parse::<i64>()
        .map_err(|_| ApiError::unauthorized("invalid timestamp"))?;
    let nonce = header(headers, "x-kurobar-nonce")?;
    let signature = header(headers, "x-kurobar-signature")?;

    check_timestamp(timestamp)?;
    let path_and_query = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| uri.path());
    let message = http_signature_message(method.as_str(), path_and_query, body, timestamp, &nonce);
    let signature = b64_to_64(&signature, "signature").map_err(ApiError::unauthorized)?;

    let device = load_device(&state.db, &device_id).await?;
    verify_ed25519(&device.ed25519_pub, &message, &signature).map_err(ApiError::unauthorized)?;
    register_nonce(state, &device_id, &nonce, timestamp)?;
    touch_device(state, &device.device_id);

    Ok(device)
}

pub async fn authenticate_ws(
    state: &AppState,
    space_id: &str,
    device_id: &str,
    timestamp: i64,
    nonce: &str,
    signature: &str,
) -> Result<AuthenticatedDevice, ApiError> {
    check_timestamp(timestamp)?;
    let signature = b64_to_64(signature, "signature").map_err(ApiError::unauthorized)?;
    let device = load_device(&state.db, device_id).await?;
    if device.space_id != space_id {
        return Err(ApiError::forbidden("device does not belong to this space"));
    }
    let message = ws_auth_message(space_id, device_id, timestamp, nonce);
    verify_ed25519(&device.ed25519_pub, &message, &signature).map_err(ApiError::unauthorized)?;
    register_nonce(state, device_id, nonce, timestamp)?;
    touch_device(state, &device.device_id);
    Ok(device)
}

fn touch_device(state: &AppState, device_id: &str) {
    let pool = state.db.clone();
    let device_id = device_id.to_string();
    tokio::spawn(async move {
        let _ = sqlx::query("UPDATE devices SET last_seen_at = now() WHERE id = $1")
            .bind(device_id)
            .execute(&pool)
            .await;
    });
}

async fn load_device(pool: &PgPool, device_id: &str) -> Result<AuthenticatedDevice, ApiError> {
    let row: Option<(String, Vec<u8>, Option<chrono::DateTime<Utc>>)> =
        sqlx::query_as("SELECT space_id, ed25519_pub, revoked_at FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_optional(pool)
            .await?;

    let Some((space_id, public_key, revoked_at)) = row else {
        return Err(ApiError::unauthorized("unknown device"));
    };
    if revoked_at.is_some() {
        return Err(ApiError::forbidden("device is revoked"));
    }
    let ed25519_pub = public_key
        .try_into()
        .map_err(|_| ApiError::unauthorized("stored device key is invalid"))?;
    Ok(AuthenticatedDevice {
        device_id: device_id.to_string(),
        space_id,
        ed25519_pub,
    })
}

fn header(headers: &HeaderMap, name: &str) -> Result<String, ApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::unauthorized(format!("missing {name}")))
}

fn check_timestamp(timestamp: i64) -> Result<(), ApiError> {
    let now = Utc::now().timestamp();
    if (now - timestamp).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(ApiError::unauthorized("timestamp outside allowed window"));
    }
    Ok(())
}

fn register_nonce(
    state: &AppState,
    device_id: &str,
    nonce: &str,
    timestamp: i64,
) -> Result<(), ApiError> {
    let key = format!("{device_id}:{nonce}");
    if state.nonces.contains_key(&key) {
        return Err(ApiError::unauthorized("replayed nonce"));
    }
    state
        .nonces
        .insert(key, timestamp + MAX_CLOCK_SKEW_SECS * 2);
    if state.nonces.len() > NONCE_CACHE_LIMIT {
        let now = Utc::now().timestamp();
        state.nonces.retain(|_, expiry| *expiry > now);
    }
    Ok(())
}

pub fn public_key_from_b64(value: &str, name: &str) -> Result<[u8; 32], ApiError> {
    b64_to_32(value, name).map_err(ApiError::bad_request)
}
