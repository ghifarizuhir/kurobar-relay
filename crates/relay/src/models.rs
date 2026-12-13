use chrono::{DateTime, Utc};
use kurobar_protocol::OpEnvelope;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
pub struct CreateSpaceRequest {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
}

#[derive(Debug, Serialize)]
pub struct CreateSpaceResponse {
    pub space_id: String,
    pub device_id: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct CreatePairingRequest {
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct CreatePairingResponse {
    pub pairing_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct JoinPairingRequest {
    pub token: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
}

#[derive(Debug, Serialize)]
pub struct JoinPairingResponse {
    pub device_id: String,
    pub space_id: String,
    pub peer_x25519_pub: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct PendingDevice {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
}

#[derive(Debug, Serialize)]
pub struct PairingStatusResponse {
    pub pairing_id: String,
    pub status: String,
    pub expires_at: DateTime<Utc>,
    pub pending_device: Option<PendingDevice>,
    pub wrapped_key: Option<String>,
    pub wrapped_epoch: Option<i32>,
    pub peer_x25519_pub: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApprovePairingRequest {
    pub wrapped_key: String,
}

#[derive(Debug, Deserialize)]
pub struct UploadOpsRequest {
    pub ops: Vec<OpEnvelope>,
}

#[derive(Debug, Serialize)]
pub struct AcceptedOp {
    pub op_id: String,
    pub seq: i64,
}

#[derive(Debug, Serialize)]
pub struct UploadOpsResponse {
    pub accepted: Vec<AcceptedOp>,
    pub duplicates: Vec<AcceptedOp>,
}

#[derive(Debug, Serialize)]
pub struct SeqEnvelope {
    pub seq: i64,
    pub envelope: OpEnvelope,
}

#[derive(Debug, Serialize)]
pub struct OpsResponse {
    pub ops: Vec<SeqEnvelope>,
    pub next: i64,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct WrappedKeyView {
    pub epoch: i32,
    pub wrapped_key: String,
    pub from_device_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UploadKeysRequest {
    pub epoch: u32,
    pub keys: Vec<DeviceWrappedKey>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceWrappedKey {
    pub device_id: String,
    pub wrapped_key: String,
}

#[derive(Debug, Deserialize)]
pub struct PutStatusRequest {
    pub kind: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct StatusView {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub kind: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct PostCommandRequest {
    pub target_device_id: String,
    pub command_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct PostCommandResponse {
    pub seq: i64,
}

#[derive(Debug, Serialize)]
pub struct CommandView {
    pub seq: i64,
    pub command_id: String,
    pub from_device_id: String,
    pub target_device_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub sig: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct CommandsResponse {
    pub commands: Vec<CommandView>,
    pub next: i64,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct KeysResponse {
    pub keys: Vec<WrappedKeyView>,
}
