use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use kurobar_protocol::{
    crypto::{
        b64_encode, b64_to_32, decrypt_payload, encrypt_payload_with_nonce,
        generate_device_keypair, http_signature_message, random_bytes, sas_code, sign_ed25519,
        sign_envelope, unwrap_space_key, verify_envelope, wrap_space_key, ws_auth_message,
        x25519_shared, NONCE_BYTES,
    },
    EntityType, Hlc, OpEnvelope, OpKind, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "kurobar-cli", version, about = "KuroBar relay sync CLI")]
struct Cli {
    /// Directory containing store.json (keys, notes, outbox).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create a new space on the relay.
    Init {
        #[arg(long)]
        relay: String,
        #[arg(long, default_value = "cli-desktop")]
        name: String,
        #[arg(long, default_value = "cli")]
        platform: String,
        #[arg(long)]
        force: bool,
    },
    /// Create a pairing token and wait for a second device to join.
    Pair {
        #[arg(long, default_value_t = 120)]
        ttl_seconds: i64,
        #[arg(long)]
        yes: bool,
    },
    /// Join a space with a pairing URI.
    Join {
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        pairing: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value = "cli-phone")]
        name: String,
        #[arg(long, default_value = "cli")]
        platform: String,
        #[arg(long, default_value_t = 90)]
        timeout_seconds: u64,
    },
    /// Note operations.
    Note {
        #[command(subcommand)]
        command: NoteCommand,
    },
    /// Flush the outbox and pull remote ops.
    Sync,
    /// Connect to the relay and apply incoming ops.
    Watch {
        #[arg(long)]
        timeout_seconds: Option<u64>,
    },
    /// Print local notes.
    Notes,
    /// Print the space devices.
    Devices,
    /// Revoke a device.
    Revoke { device_id: String },
    /// Print local state summary.
    Status,
}

#[derive(Subcommand, Debug)]
enum NoteCommand {
    /// Add a note locally and queue it for sync.
    Add {
        text: String,
        #[arg(long)]
        sync: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct Store {
    relay: String,
    space_id: String,
    device_id: String,
    device_name: String,
    platform: String,
    ed25519_secret: String,
    ed25519_public: String,
    x25519_secret: String,
    x25519_public: String,
    space_key: String,
    epoch: u32,
    cursor: i64,
    hlc_wall: i64,
    hlc_counter: u32,
    notes: BTreeMap<String, LocalNote>,
    outbox: Vec<OpEnvelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalNote {
    content: String,
    created_at: i64,
    updated_at: i64,
    hlc: Hlc,
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct NotePayload {
    content: String,
    created_at: i64,
    updated_at: i64,
    deleted: bool,
}

impl Store {
    fn path(dir: &Path) -> PathBuf {
        dir.join("store.json")
    }

    fn load(dir: &Path) -> Result<Self> {
        let path = Self::path(dir);
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))
    }

    fn save(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let path = Self::path(dir);
        let raw = serde_json::to_string_pretty(self)?;
        fs::write(&path, raw).with_context(|| format!("write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn ed25519_secret(&self) -> Result<[u8; 32]> {
        b64_to_32(&self.ed25519_secret, "ed25519_secret").map_err(anyhow::Error::msg)
    }

    fn x25519_secret(&self) -> Result<[u8; 32]> {
        b64_to_32(&self.x25519_secret, "x25519_secret").map_err(anyhow::Error::msg)
    }

    fn space_key(&self) -> Result<[u8; 32]> {
        b64_to_32(&self.space_key, "space_key").map_err(anyhow::Error::msg)
    }

    fn tick_hlc(&mut self, now_ms: i64) -> Hlc {
        if now_ms > self.hlc_wall {
            self.hlc_wall = now_ms;
            self.hlc_counter = 0;
        } else {
            self.hlc_counter = self.hlc_counter.saturating_add(1);
        }
        Hlc::new(self.hlc_wall, self.hlc_counter, self.device_id.clone())
    }

    fn build_note_op(&mut self, content: &str, now_ts: i64) -> Result<OpEnvelope> {
        let hlc = self.tick_hlc(now_ts.saturating_mul(1000));
        let entity_id = Uuid::now_v7().to_string();
        let mut envelope = OpEnvelope {
            v: PROTOCOL_VERSION,
            op_id: Uuid::now_v7().to_string(),
            space_id: self.space_id.clone(),
            device_id: self.device_id.clone(),
            epoch: self.epoch,
            entity: EntityType::Note,
            entity_id: entity_id.clone(),
            kind: OpKind::Upsert,
            hlc: hlc.clone(),
            created_at: now_ts,
            nonce: String::new(),
            ciphertext: String::new(),
            sig: String::new(),
        };
        let nonce: [u8; NONCE_BYTES] = random_bytes();
        envelope.nonce = b64_encode(&nonce);
        let header = envelope.header_bytes().map_err(anyhow::Error::msg)?;
        let payload = serde_json::json!({
            "content": content,
            "created_at": now_ts,
            "updated_at": now_ts,
            "deleted": false,
        });
        envelope.ciphertext = encrypt_payload_with_nonce(
            &self.space_key()?,
            &header,
            serde_json::to_vec(&payload)?.as_slice(),
            &nonce,
        )
        .map_err(anyhow::Error::msg)?;
        sign_envelope(&self.ed25519_secret()?, &mut envelope).map_err(anyhow::Error::msg)?;

        self.notes.insert(
            entity_id,
            LocalNote {
                content: content.to_string(),
                created_at: now_ts,
                updated_at: now_ts,
                hlc,
                deleted: false,
            },
        );
        Ok(envelope)
    }

    fn apply_envelope(&mut self, envelope: &OpEnvelope, public_key: &[u8; 32]) -> Result<bool> {
        verify_envelope(public_key, envelope).map_err(anyhow::Error::msg)?;
        if envelope.entity != EntityType::Note {
            return Ok(false);
        }
        let header = envelope.header_bytes().map_err(anyhow::Error::msg)?;
        let plaintext = decrypt_payload(
            &self.space_key()?,
            &header,
            &envelope.nonce,
            &envelope.ciphertext,
        )
        .map_err(anyhow::Error::msg)?;
        let payload: NotePayload = serde_json::from_slice(&plaintext)?;
        let is_newer = self
            .notes
            .get(&envelope.entity_id)
            .map(|note| envelope.hlc > note.hlc)
            .unwrap_or(true);
        if !is_newer {
            return Ok(false);
        }
        self.notes.insert(
            envelope.entity_id.clone(),
            LocalNote {
                content: payload.content,
                created_at: payload.created_at,
                updated_at: payload.updated_at,
                hlc: envelope.hlc.clone(),
                deleted: payload.deleted,
            },
        );
        Ok(true)
    }
}

struct Client {
    http: reqwest::Client,
    relay: String,
    device_id: String,
    ed25519_secret: [u8; 32],
}

impl Client {
    fn new(store: &Store) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?,
            relay: store.relay.trim_end_matches('/').to_string(),
            device_id: store.device_id.clone(),
            ed25519_secret: store.ed25519_secret()?,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.relay, path)
    }

    async fn public_post(&self, path: &str, body: Value) -> Result<Value> {
        let response = self.http.post(self.url(path)).json(&body).send().await?;
        decode_response(response).await
    }

    async fn public_get(&self, path: &str) -> Result<Value> {
        let response = self.http.get(self.url(path)).send().await?;
        decode_response(response).await
    }

    async fn auth_get(&self, path: &str) -> Result<Value> {
        self.auth_request(reqwest::Method::GET, path, None).await
    }

    async fn auth_post(&self, path: &str, body: Value) -> Result<Value> {
        self.auth_request(reqwest::Method::POST, path, Some(body))
            .await
    }

    async fn auth_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let body_bytes = match &body {
            Some(value) => serde_json::to_vec(value)?,
            None => Vec::new(),
        };
        let timestamp = Utc::now().timestamp();
        let nonce = b64_encode(&random_bytes::<16>());
        let message = http_signature_message(method.as_str(), path, &body_bytes, timestamp, &nonce);
        let signature =
            b64_encode(&sign_ed25519(&self.ed25519_secret, &message).map_err(anyhow::Error::msg)?);

        let mut request = self
            .http
            .request(method, self.url(path))
            .header("x-kurobar-device", &self.device_id)
            .header("x-kurobar-timestamp", timestamp.to_string())
            .header("x-kurobar-nonce", nonce)
            .header("x-kurobar-signature", signature);
        if !body_bytes.is_empty() {
            request = request
                .header("content-type", "application/json")
                .body(body_bytes);
        }
        let response = request.send().await?;
        decode_response(response).await
    }
}

async fn decode_response(response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let text = response.text().await?;
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or(text);
        bail!("relay error {status}: {message}");
    }
    if text.trim().is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_str(&text)?)
    }
}

fn default_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("KUROBAR_CLI_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".config/kurobar/cli"))
        .unwrap_or_else(|| PathBuf::from(".kurobar-cli"))
}

fn parse_pair_uri(uri: &str) -> Result<(String, String, String)> {
    let rest = uri
        .strip_prefix("kurobar://pair?")
        .ok_or_else(|| anyhow::anyhow!("expected kurobar://pair?... URI"))?;
    let mut values = HashMap::new();
    for part in rest.split('&') {
        if let Some((key, value)) = part.split_once('=') {
            values.insert(key, value);
        }
    }
    let relay = values
        .get("relay")
        .ok_or_else(|| anyhow::anyhow!("pairing URI missing relay"))?
        .to_string();
    let pairing = values
        .get("pair")
        .ok_or_else(|| anyhow::anyhow!("pairing URI missing pair"))?
        .to_string();
    let token = values
        .get("token")
        .ok_or_else(|| anyhow::anyhow!("pairing URI missing token"))?
        .to_string();
    Ok((relay, pairing, token))
}

fn ws_url(relay: &str) -> Result<String> {
    let base = relay.trim_end_matches('/');
    if let Some(rest) = base.strip_prefix("https://") {
        Ok(format!("wss://{rest}/v1/ws"))
    } else if let Some(rest) = base.strip_prefix("http://") {
        Ok(format!("ws://{rest}/v1/ws"))
    } else {
        bail!("relay URL must start with http:// or https://")
    }
}

async fn fetch_device_keys(client: &Client, space_id: &str) -> Result<HashMap<String, [u8; 32]>> {
    let devices = client
        .auth_get(&format!("/v1/spaces/{space_id}/devices"))
        .await?;
    let mut map = HashMap::new();
    if let Some(items) = devices.as_array() {
        for item in items {
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("device without id"))?;
            let public = item
                .get("ed25519_pub")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("device without public key"))?;
            map.insert(
                id.to_string(),
                b64_to_32(public, "ed25519_pub").map_err(anyhow::Error::msg)?,
            );
        }
    }
    Ok(map)
}

async fn flush_outbox(store: &mut Store, client: &Client, dir: &Path) -> Result<usize> {
    if store.outbox.is_empty() {
        return Ok(0);
    }
    let count = store.outbox.len();
    let response = client
        .auth_post(
            &format!("/v1/spaces/{}/ops", store.space_id),
            json!({ "ops": store.outbox }),
        )
        .await?;
    let accepted = response
        .get("accepted")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let duplicates = response
        .get("duplicates")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    store.outbox.clear();
    store.save(dir)?;
    println!("pushed {count} op(s): {accepted} accepted, {duplicates} duplicate");
    Ok(count)
}

async fn sync_once(store: &mut Store, client: &Client, dir: &Path) -> Result<(usize, usize)> {
    let pushed = flush_outbox(store, client, dir).await?;
    let devices = fetch_device_keys(client, &store.space_id).await?;
    let mut pulled = 0usize;
    let mut applied = 0usize;

    loop {
        let path = format!(
            "/v1/spaces/{}/ops?since={}&limit=200",
            store.space_id, store.cursor
        );
        let response = client.auth_get(&path).await?;
        let ops = response
            .get("ops")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if ops.is_empty() {
            break;
        }
        for item in &ops {
            let seq = item
                .get("seq")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow::anyhow!("op without seq"))?;
            let envelope: OpEnvelope = serde_json::from_value(
                item.get("envelope")
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("op without envelope"))?,
            )?;
            let public = devices
                .get(&envelope.device_id)
                .ok_or_else(|| anyhow::anyhow!("unknown device {}", envelope.device_id))?;
            if store.apply_envelope(&envelope, public)? {
                applied += 1;
            }
            store.cursor = seq;
            pulled += 1;
        }
        store.save(dir)?;
        let has_more = response
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_more {
            break;
        }
    }

    println!("pulled {pulled} op(s), applied {applied}");
    Ok((pushed, applied))
}

async fn watch_once(store: &mut Store, client: &Client, dir: &Path) -> Result<()> {
    let timestamp = Utc::now().timestamp();
    let nonce = b64_encode(&random_bytes::<16>());
    let message = ws_auth_message(&store.space_id, &store.device_id, timestamp, &nonce);
    let signature =
        b64_encode(&sign_ed25519(&store.ed25519_secret()?, &message).map_err(anyhow::Error::msg)?);

    let (socket, _) = connect_async(ws_url(&store.relay)?).await?;
    let (mut sender, mut receiver) = socket.split();
    sender
        .send(Message::Text(
            json!({
                "type": "auth",
                "space_id": store.space_id,
                "device_id": store.device_id,
                "timestamp": timestamp,
                "nonce": nonce,
                "signature": signature,
            })
            .to_string()
            .into(),
        ))
        .await?;

    let mut devices = fetch_device_keys(client, &store.space_id).await?;
    println!("watching {}", store.space_id);

    while let Some(message) = receiver.next().await {
        let message = message?;
        let text = match message {
            Message::Text(text) => text,
            Message::Close(_) => break,
            _ => continue,
        };
        let value: Value = match serde_json::from_str(text.as_str()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        match value.get("type").and_then(Value::as_str) {
            Some("auth_ok") => {
                println!(
                    "connected, latest_seq={}",
                    value.get("latest_seq").and_then(Value::as_i64).unwrap_or(0)
                );
            }
            Some("op") => {
                let seq = value.get("seq").and_then(Value::as_i64).unwrap_or(0);
                let Some(envelope_value) = value.get("envelope").cloned() else {
                    continue;
                };
                let envelope: OpEnvelope = serde_json::from_value(envelope_value)?;
                if !devices.contains_key(&envelope.device_id) {
                    devices = fetch_device_keys(client, &store.space_id).await?;
                }
                let Some(public) = devices.get(&envelope.device_id) else {
                    eprintln!("unknown device {}", envelope.device_id);
                    continue;
                };
                if store.apply_envelope(&envelope, public)? {
                    if let Some(note) = store.notes.get(&envelope.entity_id) {
                        if !note.deleted {
                            println!("op seq={seq} note={}", note.content);
                        }
                    }
                }
                if seq > store.cursor {
                    store.cursor = seq;
                }
                store.save(dir)?;
            }
            Some("pairing_requested") => {
                println!(
                    "pairing requested: {} ({})",
                    value
                        .get("device_name")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                    value
                        .get("device_id")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                );
            }
            Some("pairing_approved") => println!("pairing approved"),
            _ => {}
        }
    }
    Ok(())
}

fn print_uri(relay: &str, space_id: &str, pairing_id: &str, token: &str) {
    println!("URI=kurobar://pair?relay={relay}&space={space_id}&pair={pairing_id}&token={token}");
}

fn build_store(
    relay: String,
    space_id: String,
    device_id: String,
    device_name: String,
    platform: String,
    keys: &kurobar_protocol::crypto::DeviceKeypair,
    space_key: &[u8; 32],
) -> Store {
    Store {
        relay,
        space_id,
        device_id,
        device_name,
        platform,
        ed25519_secret: b64_encode(&keys.ed25519_secret),
        ed25519_public: b64_encode(&keys.ed25519_public),
        x25519_secret: b64_encode(&keys.x25519_secret),
        x25519_public: b64_encode(&keys.x25519_public),
        space_key: b64_encode(space_key),
        epoch: 1,
        cursor: 0,
        hlc_wall: 0,
        hlc_counter: 0,
        notes: BTreeMap::new(),
        outbox: Vec::new(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let dir = cli.dir.unwrap_or_else(default_dir);

    match cli.command {
        Command::Init {
            relay,
            name,
            platform,
            force,
        } => {
            let path = Store::path(&dir);
            if path.exists() && !force {
                bail!("{} already exists; pass --force to replace", path.display());
            }
            let keys = generate_device_keypair();
            let device_id = format!("dev_{}", Uuid::now_v7());
            let space_key: [u8; 32] = random_bytes();
            let client = Client {
                http: reqwest::Client::new(),
                relay: relay.clone(),
                device_id: device_id.clone(),
                ed25519_secret: keys.ed25519_secret,
            };
            let response = client
                .public_post(
                    "/v1/spaces",
                    json!({
                        "device_id": device_id,
                        "device_name": name,
                        "platform": platform,
                        "ed25519_pub": b64_encode(&keys.ed25519_public),
                        "x25519_pub": b64_encode(&keys.x25519_public),
                    }),
                )
                .await?;
            let space_id = response
                .get("space_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("create space response missing space_id"))?
                .to_string();
            let store = build_store(
                relay,
                space_id.clone(),
                device_id.clone(),
                name,
                platform,
                &keys,
                &space_key,
            );
            store.save(&dir)?;
            println!("space={space_id}");
            println!("device={device_id}");
            println!("dir={}", dir.display());
        }

        Command::Pair { ttl_seconds, yes } => {
            let store = Store::load(&dir)?;
            let client = Client::new(&store)?;
            let response = client
                .auth_post(
                    &format!("/v1/spaces/{}/pairings", store.space_id),
                    json!({ "ttl_seconds": ttl_seconds }),
                )
                .await?;
            let pairing_id = response
                .get("pairing_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("pairing response missing pairing_id"))?
                .to_string();
            let token = response
                .get("token")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("pairing response missing token"))?
                .to_string();
            println!("PAIRING_ID={pairing_id}");
            println!("TOKEN={token}");
            print_uri(&store.relay, &store.space_id, &pairing_id, &token);
            println!("waiting for a device to join…");

            let status = loop {
                let status = client
                    .public_get(&format!("/v1/pairings/{pairing_id}?token={token}"))
                    .await?;
                match status.get("status").and_then(Value::as_str) {
                    Some("expired") | Some("used") => bail!("pairing expired or used"),
                    _ => {}
                }
                if status.get("pending_device").is_some()
                    && !status.get("pending_device").unwrap().is_null()
                {
                    break status;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            };

            let pending = status
                .get("pending_device")
                .ok_or_else(|| anyhow::anyhow!("missing pending device"))?;
            let pending_name = pending
                .get("device_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let pending_x = pending
                .get("x25519_pub")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing pending x25519 key"))?;
            let peer = b64_to_32(pending_x, "x25519_pub").map_err(anyhow::Error::msg)?;
            let shared = x25519_shared(&store.x25519_secret()?, &peer);
            let sas = sas_code(&shared, &pairing_id);
            println!("SAS={sas}");
            println!("DEVICE={pending_name}");

            if !yes {
                print!("approve this device? [y/N] ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if !matches!(input.trim().to_lowercase().as_str(), "y" | "yes") {
                    bail!("approval cancelled");
                }
            }

            let wrapped = wrap_space_key(&shared, &pairing_id, &store.space_key()?)
                .map_err(anyhow::Error::msg)?;
            client
                .auth_post(
                    &format!("/v1/pairings/{pairing_id}/approve"),
                    json!({ "wrapped_key": wrapped }),
                )
                .await?;
            println!("APPROVED");
        }

        Command::Join {
            uri,
            relay,
            pairing,
            token,
            name,
            platform,
            timeout_seconds,
        } => {
            let (relay, pairing_id, token) = match uri {
                Some(uri) => parse_pair_uri(&uri)?,
                None => (
                    relay.ok_or_else(|| anyhow::anyhow!("--relay or --uri is required"))?,
                    pairing.ok_or_else(|| anyhow::anyhow!("--pairing or --uri is required"))?,
                    token.ok_or_else(|| anyhow::anyhow!("--token or --uri is required"))?,
                ),
            };
            let keys = generate_device_keypair();
            let device_id = format!("dev_{}", Uuid::now_v7());
            let client = Client {
                http: reqwest::Client::new(),
                relay: relay.clone(),
                device_id: device_id.clone(),
                ed25519_secret: keys.ed25519_secret,
            };
            let response = client
                .public_post(
                    &format!("/v1/pairings/{pairing_id}/join"),
                    json!({
                        "token": token,
                        "device_id": device_id,
                        "device_name": name,
                        "platform": platform,
                        "ed25519_pub": b64_encode(&keys.ed25519_public),
                        "x25519_pub": b64_encode(&keys.x25519_public),
                    }),
                )
                .await?;
            let space_id = response
                .get("space_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("join response missing space_id"))?
                .to_string();
            let peer_x = response
                .get("peer_x25519_pub")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("join response missing peer key"))?;
            let peer = b64_to_32(peer_x, "peer_x25519_pub").map_err(anyhow::Error::msg)?;
            let shared = x25519_shared(&keys.x25519_secret, &peer);
            println!("SAS={}", sas_code(&shared, &pairing_id));
            println!("waiting for approval…");

            let deadline =
                tokio::time::Instant::now() + Duration::from_secs(timeout_seconds.max(5));
            let wrapped = loop {
                if tokio::time::Instant::now() > deadline {
                    bail!("timed out waiting for approval");
                }
                let status = client
                    .public_get(&format!("/v1/pairings/{pairing_id}?token={token}"))
                    .await?;
                match status.get("status").and_then(Value::as_str) {
                    Some("approved") => {
                        break status
                            .get("wrapped_key")
                            .and_then(Value::as_str)
                            .ok_or_else(|| anyhow::anyhow!("approved without wrapped key"))?
                            .to_string();
                    }
                    Some("expired") | Some("used") => bail!("pairing expired or used"),
                    _ => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            };
            let space_key =
                unwrap_space_key(&shared, &pairing_id, &wrapped).map_err(anyhow::Error::msg)?;
            let mut store = build_store(
                relay,
                space_id.clone(),
                device_id.clone(),
                name,
                platform,
                &keys,
                &space_key,
            );
            store.save(&dir)?;
            println!("JOINED space={space_id} device={device_id}");
            let client = Client::new(&store)?;
            sync_once(&mut store, &client, &dir).await?;
        }

        Command::Note { command } => {
            let mut store = Store::load(&dir)?;
            match command {
                NoteCommand::Add { text, sync } => {
                    let now = Utc::now().timestamp();
                    let envelope = store.build_note_op(&text, now)?;
                    store.outbox.push(envelope);
                    store.save(&dir)?;
                    println!("queued note: {text}");
                    if sync {
                        let client = Client::new(&store)?;
                        sync_once(&mut store, &client, &dir).await?;
                    }
                }
            }
        }

        Command::Sync => {
            let mut store = Store::load(&dir)?;
            let client = Client::new(&store)?;
            sync_once(&mut store, &client, &dir).await?;
        }

        Command::Watch { timeout_seconds } => {
            let mut store = Store::load(&dir)?;
            let client = Client::new(&store)?;
            sync_once(&mut store, &client, &dir).await?;
            let task = async {
                loop {
                    if let Err(error) = watch_once(&mut store, &client, &dir).await {
                        eprintln!("watch error: {error}");
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            };
            match timeout_seconds {
                Some(seconds) => {
                    let _ = tokio::time::timeout(Duration::from_secs(seconds), task).await;
                }
                None => task.await,
            }
        }

        Command::Notes => {
            let store = Store::load(&dir)?;
            let mut notes: Vec<_> = store.notes.values().filter(|note| !note.deleted).collect();
            notes.sort_by_key(|note| std::cmp::Reverse(note.updated_at));
            for note in notes {
                println!("{}  {}", note.content, note.hlc.wall_ms);
            }
        }

        Command::Devices => {
            let store = Store::load(&dir)?;
            let client = Client::new(&store)?;
            let devices = client
                .auth_get(&format!("/v1/spaces/{}/devices", store.space_id))
                .await?;
            println!("{}", serde_json::to_string_pretty(&devices)?);
        }

        Command::Revoke { device_id } => {
            let store = Store::load(&dir)?;
            let client = Client::new(&store)?;
            let response = client
                .auth_post(
                    &format!("/v1/spaces/{}/devices/{device_id}/revoke", store.space_id),
                    json!({}),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }

        Command::Status => {
            let store = Store::load(&dir)?;
            println!(
                "relay={}\nspace={}\ndevice={}\ncursor={}\noutbox={}\nnotes={}",
                store.relay,
                store.space_id,
                store.device_id,
                store.cursor,
                store.outbox.len(),
                store.notes.len()
            );
        }
    }

    Ok(())
}
