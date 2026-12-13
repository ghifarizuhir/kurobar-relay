use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, Uri},
    Json,
};
use chrono::{Duration, Utc};
use kurobar_protocol::{
    crypto::{b64_decode, b64_encode, pairing_token, sha256, verify_envelope},
    EntityType, OpEnvelope, OpKind, PROTOCOL_VERSION,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::{authenticate_http, public_key_from_b64},
    error::{ApiError, ApiResult},
    models::*,
    AppState, ServerEvent,
};

type PairingJoinRow = (
    String,
    Vec<u8>,
    chrono::DateTime<Utc>,
    Option<chrono::DateTime<Utc>>,
    Option<chrono::DateTime<Utc>>,
    Option<String>,
    String,
);

type PairingStatusRow = (
    String,
    Vec<u8>,
    chrono::DateTime<Utc>,
    Option<chrono::DateTime<Utc>>,
    Option<chrono::DateTime<Utc>>,
    Option<String>,
    String,
    Option<Vec<u8>>,
    Option<i32>,
);

type PendingDeviceRow = (String, String, String, Vec<u8>, Vec<u8>);

type PairingApproveRow = (
    String,
    String,
    chrono::DateTime<Utc>,
    Option<chrono::DateTime<Utc>>,
    Option<chrono::DateTime<Utc>>,
    Option<String>,
);

fn parse_body<T: DeserializeOwned>(body: &Bytes) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(ApiError::from)
}

fn validate_id(value: &str, name: &str) -> ApiResult<()> {
    if value.trim().is_empty() {
        return Err(ApiError::bad_request(format!("{name} is empty")));
    }
    if value.len() > 128 {
        return Err(ApiError::bad_request(format!("{name} is too long")));
    }
    Ok(())
}

fn validate_device(req_device_id: &str) -> ApiResult<()> {
    validate_id(req_device_id, "device_id")?;
    if !req_device_id.starts_with("dev_") {
        return Err(ApiError::bad_request("device_id must start with dev_"));
    }
    Ok(())
}

pub async fn create_space(
    State(state): State<AppState>,
    body: Bytes,
) -> ApiResult<Json<CreateSpaceResponse>> {
    let req: CreateSpaceRequest = parse_body(&body)?;
    validate_device(&req.device_id)?;
    if req.device_name.trim().is_empty() || req.device_name.len() > 120 {
        return Err(ApiError::bad_request("invalid device_name"));
    }
    if req.platform.trim().is_empty() || req.platform.len() > 32 {
        return Err(ApiError::bad_request("invalid platform"));
    }
    let ed25519 = public_key_from_b64(&req.ed25519_pub, "ed25519_pub")?;
    let x25519 = public_key_from_b64(&req.x25519_pub, "x25519_pub")?;

    let space_id = format!("spc_{}", Uuid::now_v7());
    let mut tx = state.db.begin().await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1)")
        .bind(&req.device_id)
        .fetch_one(&mut *tx)
        .await?;
    if exists {
        return Err(ApiError::conflict("device already exists"));
    }
    sqlx::query("INSERT INTO spaces (id) VALUES ($1)")
        .bind(&space_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO devices
            (id, space_id, name, platform, ed25519_pub, x25519_pub)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&req.device_id)
    .bind(&space_id)
    .bind(req.device_name.trim())
    .bind(req.platform.trim())
    .bind(ed25519.to_vec())
    .bind(x25519.to_vec())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(CreateSpaceResponse {
        space_id,
        device_id: req.device_id,
    }))
}

pub async fn create_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<CreatePairingResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    let req: CreatePairingRequest = if body.is_empty() {
        CreatePairingRequest::default()
    } else {
        parse_body(&body)?
    };
    let ttl = req.ttl_seconds.unwrap_or(120).clamp(30, 300);
    let token = pairing_token();
    let token_hash = sha256(token.as_bytes()).to_vec();
    let pairing_id = format!("pair_{}", Uuid::now_v7());
    let expires_at = Utc::now() + Duration::seconds(ttl);

    sqlx::query(
        "INSERT INTO pairings
            (id, space_id, token_hash, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&pairing_id)
    .bind(&auth.space_id)
    .bind(token_hash)
    .bind(&auth.device_id)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    Ok(Json(CreatePairingResponse {
        pairing_id,
        token,
        expires_at,
    }))
}

pub async fn join_pairing(
    State(state): State<AppState>,
    Path(pairing_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<JoinPairingResponse>> {
    let req: JoinPairingRequest = parse_body(&body)?;
    validate_device(&req.device_id)?;
    if req.device_name.trim().is_empty() || req.device_name.len() > 120 {
        return Err(ApiError::bad_request("invalid device_name"));
    }
    if req.platform.trim().is_empty() || req.platform.len() > 32 {
        return Err(ApiError::bad_request("invalid platform"));
    }
    let ed25519 = public_key_from_b64(&req.ed25519_pub, "ed25519_pub")?;
    let x25519 = public_key_from_b64(&req.x25519_pub, "x25519_pub")?;
    let token_hash = sha256(req.token.as_bytes()).to_vec();

    let row: Option<PairingJoinRow> = sqlx::query_as(
        "SELECT space_id, token_hash, expires_at, used_at, approved_at,
                pending_device_id, created_by
         FROM pairings WHERE id = $1",
    )
    .bind(&pairing_id)
    .fetch_optional(&state.db)
    .await?;

    let Some((space_id, stored_hash, expires_at, used_at, approved_at, pending, created_by)) = row
    else {
        return Err(ApiError::not_found("pairing not found"));
    };
    if Utc::now() > expires_at {
        return Err(ApiError::conflict("pairing expired"));
    }
    if used_at.is_some() || approved_at.is_some() || pending.is_some() {
        return Err(ApiError::conflict("pairing already used"));
    }
    if stored_hash != token_hash {
        return Err(ApiError::unauthorized("invalid pairing token"));
    }

    let peer_x25519: Vec<u8> = sqlx::query_scalar("SELECT x25519_pub FROM devices WHERE id = $1")
        .bind(&created_by)
        .fetch_one(&state.db)
        .await?;

    let mut tx = state.db.begin().await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM devices WHERE id = $1)")
        .bind(&req.device_id)
        .fetch_one(&mut *tx)
        .await?;
    if exists {
        return Err(ApiError::conflict("device already exists"));
    }
    sqlx::query(
        "INSERT INTO devices
            (id, space_id, name, platform, ed25519_pub, x25519_pub)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&req.device_id)
    .bind(&space_id)
    .bind(req.device_name.trim())
    .bind(req.platform.trim())
    .bind(ed25519.to_vec())
    .bind(x25519.to_vec())
    .execute(&mut *tx)
    .await?;
    let updated = sqlx::query(
        "UPDATE pairings SET pending_device_id = $1
         WHERE id = $2 AND pending_device_id IS NULL AND approved_at IS NULL
           AND used_at IS NULL",
    )
    .bind(&req.device_id)
    .bind(&pairing_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::conflict("pairing already used"));
    }
    tx.commit().await?;

    state.publish(
        &space_id,
        ServerEvent::PairingRequested {
            pairing_id: pairing_id.clone(),
            device_id: req.device_id.clone(),
            device_name: req.device_name.clone(),
            platform: req.platform.clone(),
        },
    );

    Ok(Json(JoinPairingResponse {
        device_id: req.device_id,
        space_id,
        peer_x25519_pub: b64_encode(&peer_x25519),
        expires_at,
    }))
}

#[derive(Debug, Deserialize)]
pub struct PairingStatusQuery {
    token: Option<String>,
}

pub async fn pairing_status(
    State(state): State<AppState>,
    Path(pairing_id): Path<String>,
    Query(query): Query<PairingStatusQuery>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<PairingStatusResponse>> {
    let row: Option<PairingStatusRow> = sqlx::query_as(
        "SELECT space_id, token_hash, expires_at, used_at, approved_at,
                pending_device_id, created_by, wrapped_key, wrapped_epoch
         FROM pairings WHERE id = $1",
    )
    .bind(&pairing_id)
    .fetch_optional(&state.db)
    .await?;

    let Some((
        _space_id,
        token_hash,
        expires_at,
        used_at,
        approved_at,
        pending_device_id,
        created_by,
        wrapped_key,
        wrapped_epoch,
    )) = row
    else {
        return Err(ApiError::not_found("pairing not found"));
    };

    let authorized = if let Some(token) = query.token {
        sha256(token.as_bytes()).to_vec() == token_hash
    } else {
        let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
        auth.device_id == created_by
    };
    if !authorized {
        return Err(ApiError::unauthorized(
            "pairing is not visible to this request",
        ));
    }

    let pending_device = if let Some(pending_id) = &pending_device_id {
        let row: Option<PendingDeviceRow> = sqlx::query_as(
            "SELECT id, name, platform, ed25519_pub, x25519_pub
             FROM devices WHERE id = $1",
        )
        .bind(pending_id)
        .fetch_optional(&state.db)
        .await?;
        row.map(
            |(device_id, device_name, platform, ed25519_pub, x25519_pub)| PendingDevice {
                device_id,
                device_name,
                platform,
                ed25519_pub: b64_encode(&ed25519_pub),
                x25519_pub: b64_encode(&x25519_pub),
            },
        )
    } else {
        None
    };

    let peer_x25519: Vec<u8> = sqlx::query_scalar("SELECT x25519_pub FROM devices WHERE id = $1")
        .bind(&created_by)
        .fetch_one(&state.db)
        .await?;

    let status = if approved_at.is_some() {
        "approved"
    } else if used_at.is_some() {
        "used"
    } else if Utc::now() > expires_at {
        "expired"
    } else if pending_device_id.is_some() {
        "pending"
    } else {
        "waiting"
    };

    Ok(Json(PairingStatusResponse {
        pairing_id,
        status: status.to_string(),
        expires_at,
        pending_device,
        wrapped_key: wrapped_key.map(|bytes| b64_encode(&bytes)),
        wrapped_epoch,
        peer_x25519_pub: Some(b64_encode(&peer_x25519)),
    }))
}

pub async fn approve_pairing(
    State(state): State<AppState>,
    Path(pairing_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    let req: ApprovePairingRequest = parse_body(&body)?;
    let wrapped_key = b64_decode(&req.wrapped_key)
        .map_err(|e| ApiError::bad_request(format!("wrapped_key: {e}")))?;
    if wrapped_key.is_empty() {
        return Err(ApiError::bad_request("wrapped_key is empty"));
    }

    let mut tx = state.db.begin().await?;
    let row: Option<PairingApproveRow> = sqlx::query_as(
        "SELECT space_id, created_by, expires_at, used_at, approved_at,
                pending_device_id
         FROM pairings WHERE id = $1 FOR UPDATE",
    )
    .bind(&pairing_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((space_id, created_by, expires_at, used_at, approved_at, pending_device_id)) = row
    else {
        return Err(ApiError::not_found("pairing not found"));
    };
    if auth.device_id != created_by {
        return Err(ApiError::forbidden("only the pairing creator can approve"));
    }
    if used_at.is_some() || approved_at.is_some() {
        return Err(ApiError::conflict("pairing already approved"));
    }
    if Utc::now() > expires_at {
        return Err(ApiError::conflict("pairing expired"));
    }
    let pending_device_id =
        pending_device_id.ok_or_else(|| ApiError::conflict("no device has joined"))?;
    let current_epoch: i32 = sqlx::query_scalar("SELECT current_epoch FROM spaces WHERE id = $1")
        .bind(&space_id)
        .fetch_one(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO device_keys (space_id, device_id, epoch, wrapped_key, from_device_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (space_id, device_id, epoch)
         DO UPDATE SET wrapped_key = excluded.wrapped_key,
                       from_device_id = excluded.from_device_id",
    )
    .bind(&space_id)
    .bind(&pending_device_id)
    .bind(current_epoch)
    .bind(&wrapped_key)
    .bind(&created_by)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE pairings
         SET approved_at = now(), used_at = now(), wrapped_key = $1, wrapped_epoch = $2
         WHERE id = $3",
    )
    .bind(&wrapped_key)
    .bind(current_epoch)
    .bind(&pairing_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    state.publish(
        &space_id,
        ServerEvent::PairingApproved {
            pairing_id,
            device_id: pending_device_id,
        },
    );

    Ok(Json(json!({ "ok": true })))
}

pub async fn get_keys(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<KeysResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let rows = sqlx::query(
        "SELECT epoch, wrapped_key, from_device_id FROM device_keys
         WHERE space_id = $1 AND device_id = $2 ORDER BY epoch",
    )
    .bind(&space_id)
    .bind(&auth.device_id)
    .fetch_all(&state.db)
    .await?;
    let keys = rows
        .iter()
        .map(|row| {
            Ok(WrappedKeyView {
                epoch: row.try_get("epoch")?,
                wrapped_key: b64_encode(row.try_get::<Vec<u8>, _>("wrapped_key")?.as_slice()),
                from_device_id: row.try_get("from_device_id")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(Json(KeysResponse { keys }))
}

pub async fn post_ops(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<UploadOpsResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let req: UploadOpsRequest = parse_body(&body)?;
    if req.ops.len() > 100 {
        return Err(ApiError::too_large("at most 100 ops per request"));
    }

    let mut tx = state.db.begin().await?;
    let mut accepted = Vec::new();
    let mut duplicates = Vec::new();
    let mut broadcasts = Vec::new();

    for op in req.ops {
        if op.space_id != space_id {
            return Err(ApiError::bad_request("op space_id does not match path"));
        }
        if op.device_id != auth.device_id {
            return Err(ApiError::forbidden("op device_id does not match auth"));
        }
        if op.v != PROTOCOL_VERSION {
            return Err(ApiError::bad_request("unsupported op version"));
        }
        op.validate_basic().map_err(ApiError::bad_request)?;
        verify_envelope(&auth.ed25519_pub, &op)
            .map_err(|e| ApiError::unauthorized(format!("op signature: {e}")))?;
        let ciphertext = b64_decode(&op.ciphertext).map_err(ApiError::bad_request)?;
        let signature = b64_decode(&op.sig).map_err(ApiError::bad_request)?;

        let inserted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO ops
                (space_id, op_id, device_id, entity_type, entity_id, kind, epoch,
                 hlc_wall, hlc_counter, hlc_device, created_at, nonce, ciphertext, sig)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (space_id, op_id) DO NOTHING
             RETURNING seq",
        )
        .bind(&space_id)
        .bind(&op.op_id)
        .bind(&op.device_id)
        .bind(op.entity.as_str())
        .bind(&op.entity_id)
        .bind(op.kind.as_str())
        .bind(op.epoch as i32)
        .bind(op.hlc.wall_ms)
        .bind(op.hlc.counter as i32)
        .bind(&op.hlc.device_id)
        .bind(op.created_at)
        .bind(&op.nonce)
        .bind(ciphertext)
        .bind(signature)
        .fetch_optional(&mut *tx)
        .await?;

        let (seq, duplicate) = match inserted {
            Some(seq) => (seq, false),
            None => {
                let seq: i64 =
                    sqlx::query_scalar("SELECT seq FROM ops WHERE space_id = $1 AND op_id = $2")
                        .bind(&space_id)
                        .bind(&op.op_id)
                        .fetch_one(&mut *tx)
                        .await?;
                (seq, true)
            }
        };
        let accepted_op = AcceptedOp {
            op_id: op.op_id.clone(),
            seq,
        };
        if duplicate {
            duplicates.push(accepted_op);
        } else {
            accepted.push(accepted_op);
            broadcasts.push((seq, op));
        }
    }
    tx.commit().await?;

    for (seq, envelope) in broadcasts {
        state.publish(&space_id, ServerEvent::Op { seq, envelope });
    }

    Ok(Json(UploadOpsResponse {
        accepted,
        duplicates,
    }))
}

#[derive(Debug, Deserialize)]
pub struct OpsQuery {
    since: Option<i64>,
    limit: Option<i64>,
}

pub async fn get_ops(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    Query(query): Query<OpsQuery>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<OpsResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let since = query.since.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT seq, op_id, device_id, entity_type, entity_id, kind, epoch,
                hlc_wall, hlc_counter, hlc_device, created_at, nonce, ciphertext, sig
         FROM ops
         WHERE space_id = $1 AND seq > $2
         ORDER BY seq ASC
         LIMIT $3",
    )
    .bind(&space_id)
    .bind(since)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let mut ops = Vec::with_capacity(rows.len());
    for row in &rows {
        let seq: i64 = row.try_get("seq")?;
        let entity_type: String = row.try_get("entity_type")?;
        let kind: String = row.try_get("kind")?;
        let envelope = OpEnvelope {
            v: PROTOCOL_VERSION,
            op_id: row.try_get("op_id")?,
            space_id: space_id.clone(),
            device_id: row.try_get("device_id")?,
            epoch: row.try_get::<i32, _>("epoch")? as u32,
            entity: entity_type
                .parse::<EntityType>()
                .map_err(ApiError::internal)?,
            entity_id: row.try_get("entity_id")?,
            kind: kind.parse::<OpKind>().map_err(ApiError::internal)?,
            hlc: kurobar_protocol::Hlc::new(
                row.try_get("hlc_wall")?,
                row.try_get::<i32, _>("hlc_counter")? as u32,
                row.try_get::<String, _>("hlc_device")?,
            ),
            created_at: row.try_get("created_at")?,
            nonce: row.try_get("nonce")?,
            ciphertext: b64_encode(row.try_get::<Vec<u8>, _>("ciphertext")?.as_slice()),
            sig: b64_encode(row.try_get::<Vec<u8>, _>("sig")?.as_slice()),
        };
        ops.push(SeqEnvelope { seq, envelope });
    }

    let has_more = ops.len() as i64 == limit;
    let next = ops.last().map(|item| item.seq).unwrap_or(since);
    Ok(Json(OpsResponse {
        ops,
        next,
        has_more,
    }))
}

pub async fn list_devices(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<Vec<DeviceView>>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let rows = sqlx::query(
        "SELECT id, name, platform, ed25519_pub, x25519_pub,
                created_at, last_seen_at, revoked_at
         FROM devices WHERE space_id = $1 ORDER BY created_at",
    )
    .bind(&space_id)
    .fetch_all(&state.db)
    .await?;
    let devices = rows
        .iter()
        .map(|row| {
            Ok(DeviceView {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                platform: row.try_get("platform")?,
                ed25519_pub: b64_encode(row.try_get::<Vec<u8>, _>("ed25519_pub")?.as_slice()),
                x25519_pub: b64_encode(row.try_get::<Vec<u8>, _>("x25519_pub")?.as_slice()),
                created_at: row.try_get("created_at")?,
                last_seen_at: row.try_get("last_seen_at")?,
                revoked_at: row.try_get("revoked_at")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(Json(devices))
}

pub async fn revoke_device(
    State(state): State<AppState>,
    Path((space_id, target_device_id)): Path<(String, String)>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let mut tx = state.db.begin().await?;
    let updated = sqlx::query(
        "UPDATE devices SET revoked_at = now()
         WHERE id = $1 AND space_id = $2 AND revoked_at IS NULL",
    )
    .bind(&target_device_id)
    .bind(&space_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found("device not found or already revoked"));
    }
    sqlx::query("DELETE FROM device_status WHERE space_id = $1 AND device_id = $2")
        .bind(&space_id)
        .bind(&target_device_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM remote_commands
         WHERE space_id = $1 AND (target_device_id = $2 OR from_device_id = $2)",
    )
    .bind(&space_id)
    .bind(&target_device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM device_keys WHERE space_id = $1 AND device_id = $2")
        .bind(&space_id)
        .bind(&target_device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    state.publish(
        &space_id,
        ServerEvent::DeviceRevoked {
            device_id: target_device_id.clone(),
        },
    );
    tracing::info!(space = %space_id, device = %target_device_id, "device revoked");
    Ok(Json(json!({ "ok": true })))
}

pub async fn post_keys(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    if !state.rate.allow(&auth.device_id, "keys", 10) {
        return Err(ApiError::rate_limited("key upload rate limit"));
    }
    let req: UploadKeysRequest = parse_body(&body)?;
    if req.epoch == 0 || req.epoch > 1_000_000 {
        return Err(ApiError::bad_request("invalid epoch"));
    }
    if req.keys.len() > 64 {
        return Err(ApiError::bad_request("at most 64 keys per request"));
    }

    let mut tx = state.db.begin().await?;
    for entry in &req.keys {
        validate_device(&entry.device_id)?;
        if entry.device_id == auth.device_id {
            return Err(ApiError::bad_request("cannot wrap a key for this device"));
        }
        let target: Option<Option<chrono::DateTime<Utc>>> =
            sqlx::query_scalar("SELECT revoked_at FROM devices WHERE id = $1 AND space_id = $2")
                .bind(&entry.device_id)
                .bind(&space_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(revoked_at) = target else {
            return Err(ApiError::not_found("target device not found"));
        };
        if revoked_at.is_some() {
            return Err(ApiError::conflict("target device is revoked"));
        }
        let wrapped = b64_decode(&entry.wrapped_key)
            .map_err(|e| ApiError::bad_request(format!("wrapped_key: {e}")))?;
        if wrapped.is_empty() || wrapped.len() > MAX_PRESENCE_BLOB {
            return Err(ApiError::bad_request("wrapped_key has an invalid size"));
        }
        sqlx::query(
            "INSERT INTO device_keys
                (space_id, device_id, epoch, wrapped_key, from_device_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (space_id, device_id, epoch) DO UPDATE SET
                wrapped_key = excluded.wrapped_key,
                from_device_id = excluded.from_device_id",
        )
        .bind(&space_id)
        .bind(&entry.device_id)
        .bind(req.epoch as i32)
        .bind(wrapped)
        .bind(&auth.device_id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE spaces SET current_epoch = GREATEST(current_epoch, $2) WHERE id = $1")
        .bind(&space_id)
        .bind(req.epoch as i32)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(
        space = %space_id,
        from = %auth.device_id,
        epoch = req.epoch,
        targets = req.keys.len(),
        "space keys rotated"
    );
    Ok(Json(json!({ "ok": true, "epoch": req.epoch })))
}

const MAX_PRESENCE_BLOB: usize = 16 * 1024;

fn validate_blob(nonce: &str, ciphertext: &str, sig: &str) -> ApiResult<()> {
    if nonce.is_empty() || ciphertext.is_empty() || sig.is_empty() {
        return Err(ApiError::bad_request(
            "nonce, ciphertext, and sig are required",
        ));
    }
    if ciphertext.len() > MAX_PRESENCE_BLOB {
        return Err(ApiError::too_large("ciphertext is too large"));
    }
    b64_decode(nonce).map_err(ApiError::bad_request)?;
    b64_decode(ciphertext).map_err(ApiError::bad_request)?;
    b64_decode(sig).map_err(ApiError::bad_request)?;
    Ok(())
}

pub async fn put_status(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    if !state.rate.allow(&auth.device_id, "status", 90) {
        return Err(ApiError::rate_limited("status rate limit"));
    }
    let req: PutStatusRequest = parse_body(&body)?;
    validate_id(&req.kind, "kind")?;
    if req.kind.len() > 32 {
        return Err(ApiError::bad_request("kind is too long"));
    }
    validate_blob(&req.nonce, &req.ciphertext, &req.sig)?;
    if req.updated_at <= 0 {
        return Err(ApiError::bad_request("updated_at is required"));
    }
    let ciphertext = b64_decode(&req.ciphertext).map_err(ApiError::bad_request)?;
    let sig = b64_decode(&req.sig).map_err(ApiError::bad_request)?;

    sqlx::query(
        "INSERT INTO device_status
            (space_id, device_id, kind, nonce, ciphertext, sig, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (space_id, device_id, kind) DO UPDATE SET
            nonce = excluded.nonce,
            ciphertext = excluded.ciphertext,
            sig = excluded.sig,
            updated_at = excluded.updated_at,
            received_at = now()
         WHERE excluded.updated_at >= device_status.updated_at",
    )
    .bind(&space_id)
    .bind(&auth.device_id)
    .bind(&req.kind)
    .bind(&req.nonce)
    .bind(ciphertext)
    .bind(sig)
    .bind(req.updated_at)
    .execute(&state.db)
    .await?;
    let _ = sqlx::query(
        "DELETE FROM device_status
         WHERE space_id = $1 AND received_at < now() - interval '5 minutes'",
    )
    .bind(&space_id)
    .execute(&state.db)
    .await;

    Ok(Json(json!({ "ok": true, "updated_at": req.updated_at })))
}

pub async fn get_status(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<Vec<StatusView>>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let rows = sqlx::query(
        "SELECT s.device_id, d.name, d.platform, s.kind, s.nonce,
                s.ciphertext, s.sig, s.updated_at
         FROM device_status s
         JOIN devices d ON d.id = s.device_id
         WHERE s.space_id = $1 AND s.device_id <> $2 AND d.revoked_at IS NULL
         ORDER BY s.updated_at DESC",
    )
    .bind(&space_id)
    .bind(&auth.device_id)
    .fetch_all(&state.db)
    .await?;
    let statuses = rows
        .iter()
        .map(|row| {
            Ok(StatusView {
                device_id: row.try_get("device_id")?,
                device_name: row.try_get("name")?,
                platform: row.try_get("platform")?,
                kind: row.try_get("kind")?,
                nonce: row.try_get("nonce")?,
                ciphertext: b64_encode(row.try_get::<Vec<u8>, _>("ciphertext")?.as_slice()),
                sig: b64_encode(row.try_get::<Vec<u8>, _>("sig")?.as_slice()),
                updated_at: row.try_get("updated_at")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(Json(statuses))
}

pub async fn post_command(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<PostCommandResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let req: PostCommandRequest = parse_body(&body)?;
    validate_device(&req.target_device_id)?;
    validate_id(&req.command_id, "command_id")?;
    validate_blob(&req.nonce, &req.ciphertext, &req.sig)?;
    if req.created_at <= 0 {
        return Err(ApiError::bad_request("created_at is required"));
    }
    if req.target_device_id == auth.device_id {
        return Err(ApiError::bad_request("cannot target this device"));
    }
    if !state.rate.allow(&auth.device_id, "command", 60) {
        return Err(ApiError::rate_limited("command rate limit"));
    }

    let target: Option<Option<chrono::DateTime<Utc>>> =
        sqlx::query_scalar("SELECT revoked_at FROM devices WHERE id = $1 AND space_id = $2")
            .bind(&req.target_device_id)
            .bind(&space_id)
            .fetch_optional(&state.db)
            .await?;
    let Some(revoked_at) = target else {
        return Err(ApiError::not_found("target device not found"));
    };
    if revoked_at.is_some() {
        return Err(ApiError::conflict("target device is revoked"));
    }

    let ciphertext = b64_decode(&req.ciphertext).map_err(ApiError::bad_request)?;
    let sig = b64_decode(&req.sig).map_err(ApiError::bad_request)?;
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO remote_commands
            (space_id, command_id, from_device_id, target_device_id,
             nonce, ciphertext, sig, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (space_id, command_id) DO NOTHING
         RETURNING seq",
    )
    .bind(&space_id)
    .bind(&req.command_id)
    .bind(&auth.device_id)
    .bind(&req.target_device_id)
    .bind(&req.nonce)
    .bind(ciphertext)
    .bind(sig)
    .bind(req.created_at)
    .fetch_optional(&state.db)
    .await?;

    let seq = match inserted {
        Some(seq) => seq,
        None => {
            sqlx::query_scalar(
                "SELECT seq FROM remote_commands WHERE space_id = $1 AND command_id = $2",
            )
            .bind(&space_id)
            .bind(&req.command_id)
            .fetch_one(&state.db)
            .await?
        }
    };

    // Commands are ephemeral; keep at most a day of history for late pollers.
    let _ = sqlx::query(
        "DELETE FROM remote_commands
         WHERE space_id = $1 AND received_at < now() - interval '24 hours'",
    )
    .bind(&space_id)
    .execute(&state.db)
    .await;

    tracing::info!(
        space = %space_id,
        from = %auth.device_id,
        target = %req.target_device_id,
        seq,
        "remote command queued"
    );

    Ok(Json(PostCommandResponse { seq }))
}

#[derive(Debug, Deserialize)]
pub struct CommandsQuery {
    since: Option<i64>,
    limit: Option<i64>,
}

pub async fn get_commands(
    State(state): State<AppState>,
    Path(space_id): Path<String>,
    Query(query): Query<CommandsQuery>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> ApiResult<Json<CommandsResponse>> {
    let auth = authenticate_http(&state, &headers, &method, &uri, &body).await?;
    if auth.space_id != space_id {
        return Err(ApiError::forbidden("wrong space"));
    }
    let since = query.since.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let rows = sqlx::query(
        "SELECT seq, command_id, from_device_id, target_device_id,
                nonce, ciphertext, sig, created_at
         FROM remote_commands
         WHERE space_id = $1 AND target_device_id = $2 AND seq > $3
         ORDER BY seq ASC
         LIMIT $4",
    )
    .bind(&space_id)
    .bind(&auth.device_id)
    .bind(since)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let mut commands = Vec::with_capacity(rows.len());
    for row in &rows {
        commands.push(CommandView {
            seq: row.try_get("seq")?,
            command_id: row.try_get("command_id")?,
            from_device_id: row.try_get("from_device_id")?,
            target_device_id: row.try_get("target_device_id")?,
            nonce: row.try_get("nonce")?,
            ciphertext: b64_encode(row.try_get::<Vec<u8>, _>("ciphertext")?.as_slice()),
            sig: b64_encode(row.try_get::<Vec<u8>, _>("sig")?.as_slice()),
            created_at: row.try_get("created_at")?,
        });
    }
    let has_more = commands.len() as i64 == limit;
    let next = commands.last().map(|item| item.seq).unwrap_or(since);
    Ok(Json(CommandsResponse {
        commands,
        next,
        has_more,
    }))
}
