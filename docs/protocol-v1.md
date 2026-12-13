# KuroBar Sync Protocol v1

**Status:** implemented in `kurobar-relay` + `kurobar-cli`  
**Date:** 2026-12-13  
**Wire version:** `PROTOCOL_VERSION = 1`

Protocol v0 is kept in `protocol-v0.md` as the iteration-0 spike. v1 is the
first authenticated, encrypted, persistent relay.

---

## 1. Model

- One **space** per user.
- A space has one or more **devices**.
- A space key (32 bytes) encrypts op payloads. The relay never sees it.
- The relay stores encrypted ops in PostgreSQL and assigns a per-space cursor
  (`seq`).
- Clients merge by HLC; the relay only orders delivery.
- Pairing wraps the space key for a new device using X25519 ECDH.

---

## 2. Crypto choices

| Purpose | Algorithm |
|---|---|
| Device identity / request auth / op signature | Ed25519 |
| Pairing key agreement | X25519 (static keys in v1) |
| Pairing key derivation | HKDF-SHA256, salt `kurobar-pair-v1` |
| Pairing SAS | HKDF info `sas:{pairing_id}`, first 4 bytes mod 1,000,000 |
| Space-key wrapping | XChaCha20-Poly1305, AAD = `pairing_id`, output `nonce || ciphertext` |
| Op payload | XChaCha20-Poly1305, AAD = canonical header, 24-byte nonce |

The wrapped key is stored by the relay but is useless without the recipient's
X25519 private key.

---

## 3. IDs

| ID | Format |
|---|---|
| `space_id` | `spc_` + UUIDv7 |
| `device_id` | `dev_` + UUIDv7 |
| `entity_id` | UUIDv7 |
| `op_id` | UUIDv7 |
| `pairing_id` | `pair_` + UUIDv7 |

---

## 4. HTTP authentication

Headers:

```text
X-Kurobar-Device: dev_...
X-Kurobar-Timestamp: 1797150000
X-Kurobar-Nonce: base64url
X-Kurobar-Signature: base64url(ed25519(message))
```

Message:

```text
METHOD\nPATH_AND_QUERY\nBASE64(SHA256(BODY))\nTIMESTAMP\nNONCE
```

- Timestamp window: ±300 seconds.
- Nonce cache is in memory in v1; a relay restart resets the replay window.
- `POST /v1/spaces` and `POST /v1/pairings/{id}/join` are unauthenticated.
- All other endpoints require auth except pairing status with a token.

---

## 5. Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | no | DB health + protocol version |
| `POST` | `/v1/spaces` | no | Create space + first device |
| `POST` | `/v1/spaces/{space}/pairings` | yes | Create a pairing token |
| `POST` | `/v1/pairings/{id}/join` | token | Join with pubkeys |
| `GET` | `/v1/pairings/{id}` | token or creator | Pairing status / wrapped key |
| `POST` | `/v1/pairings/{id}/approve` | creator | Store wrapped key |
| `GET` | `/v1/spaces/{space}/keys` | yes | Wrapped keys for this device |
| `POST` | `/v1/spaces/{space}/keys` | yes | Upload wrapped keys for an epoch |
| `POST` | `/v1/spaces/{space}/ops` | yes | Upload encrypted ops |
| `GET` | `/v1/spaces/{space}/ops?since=&limit=` | yes | Backfill |
| `GET` | `/v1/spaces/{space}/devices` | yes | Device list |
| `POST` | `/v1/spaces/{space}/devices/{id}/revoke` | yes | Revoke a device |
| `PUT` | `/v1/spaces/{space}/status` | yes | Publish encrypted presence |
| `GET` | `/v1/spaces/{space}/status` | yes | Latest presence of other devices |
| `POST` | `/v1/spaces/{space}/commands` | yes | Queue a remote command |
| `GET` | `/v1/spaces/{space}/commands?since=&limit=` | yes | Commands for this device |
| `GET` | `/v1/ws` | first message | Real-time op/pairing events |

Pairing token: 32 random bytes, base64url, SHA-256 hash stored in Postgres, TTL
30–300 seconds, single use.

Pairing status:

```json
{
  "pairing_id": "pair_...",
  "status": "waiting | pending | approved | used | expired",
  "expires_at": "2026-12-13T09:00:00Z",
  "pending_device": {
    "device_id": "dev_...",
    "device_name": "phone",
    "platform": "android",
    "ed25519_pub": "...",
    "x25519_pub": "..."
  },
  "wrapped_key": "base64...",
  "wrapped_epoch": 3,
  "peer_x25519_pub": "base64..."
}
```

---

## 6. Pairing flow

1. Desktop creates a space with `POST /v1/spaces`.
2. Desktop creates `POST /v1/spaces/{space}/pairings`; receives token.
3. Desktop prints a URI:
   `kurobar://pair?relay=...&space=...&pair=...&token=...`
4. New device calls `POST /v1/pairings/{id}/join` with its Ed25519 + X25519
   public keys and the token.
5. Both sides compute the same X25519 shared secret and 6-digit SAS.
6. Desktop compares SAS and calls `POST /v1/pairings/{id}/approve` with
   `wrapped_key`.
7. New device polls `GET /v1/pairings/{id}?token=...`, receives the wrapped key,
   unwraps it, and backfills `GET /ops?since=0`.

v1 uses static X25519 keys. Ephemeral keys and key epochs are future work.

---

## 7. Operations

Envelope:

```json
{
  "v": 1,
  "op_id": "01J...",
  "space_id": "spc_...",
  "device_id": "dev_...",
  "epoch": 1,
  "entity": "note",
  "entity_id": "019...",
  "kind": "upsert",
  "hlc": { "wall_ms": 1765670400123, "counter": 0, "device_id": "dev_..." },
  "created_at": 1765670400,
  "nonce": "base64-24-bytes",
  "ciphertext": "base64...",
  "sig": "base64-ed25519"
}
```

- AAD: canonical JSON of the header (`v` through `nonce`).
- Signature input: header bytes followed by decoded ciphertext bytes.
- The nonce must be set **before** the header is authenticated.
- Relay validates version, IDs, size, and signature; it does not decrypt.
- `POST /ops` is idempotent on `(space_id, op_id)`. Duplicates return the
  original `seq`.
- Max 100 ops per request; max 64 KiB ciphertext per op.
- `GET /ops` returns `{ops:[{seq,envelope}], next, has_more}`.

Merge semantics stay client-side: HLC + full-state LWW. `due` reminder status is
derived, never transmitted.

---

### 7.1 Key rotation and epochs

The space key is versioned. Pairing starts at epoch 1. `spaces.current_epoch`
tracks the newest epoch, and `pairings.wrapped_epoch` tells the joining device
which epoch its wrapped key belongs to.

- `POST /v1/spaces/{space}/keys` body:

```json
{
  "epoch": 4,
  "keys": [
    { "device_id": "dev_phone", "wrapped_key": "base64..." }
  ]
}
```

- The rotating device generates a random 32-byte key, wraps it for every other
  active device with X25519 (`wrap_epoch_key`, AAD
  `kurobar-epoch-key-v1:{space}:{epoch}:{target}`), uploads the batch, then
  starts encrypting new ops with that epoch.
- `GET /keys` returns `{epoch, wrapped_key, from_device_id}` rows for the
  authenticated device.
- `approve_pairing` stores the wrapped key at `spaces.current_epoch`, and the
  pairing status returns `wrapped_epoch`. The host also uploads wrapped keys
  for older epochs so a new device can read history.
- Ops carry `epoch`; clients keep a key history and decrypt each op with the
  key for its epoch.
- Revoking a device rotates to `current_epoch + 1` and deletes the revoked
  device's wrapped keys.

### 7.2 Presence and remote commands

Status is ephemeral; the relay keeps only the latest row per
`(space, device, kind)`.

```json
PUT /v1/spaces/{space}/status
{
  "kind": "notch",
  "updated_at": 1797165010,
  "nonce": "base64...",
  "ciphertext": "base64...",
  "sig": "base64..."
}
```

- Upsert only when `updated_at` is newer than the stored row.
- `GET /status` returns every other active device in the space with
  `device_id`, `device_name`, `platform`, `kind`, the blob, and `updated_at`.
- Clients seal `NotchPresence` (media + volume) with the space key; the AAD is
  `kurobar-status-v1:{device_id}:{kind}:{updated_at}` and the Ed25519 signature
  covers AAD + nonce + ciphertext.

Commands are queued per target device; the relay assigns a per-space `seq`:

```json
POST /v1/spaces/{space}/commands
{
  "target_device_id": "dev_...",
  "command_id": "cmd_...",
  "created_at": 1797165076,
  "nonce": "base64...",
  "ciphertext": "base64...",
  "sig": "base64..."
}
```

- Idempotent on `command_id`; a duplicate returns the original `seq`.
- Target must belong to the space and must not be revoked.
- `GET /commands?since=&limit=` returns commands targeted at the authenticated
  device, ordered by `seq`, with `next` and `has_more`.
- Commands older than 24 hours are removed opportunistically.
- Client AAD: `kurobar-command-v1:{from}:{target}:{command_id}:{created_at}`.
- The relay cannot read media, volume, or command arguments, and cannot replay
  a command under another id because the AAD binds the id and target.

---

## 8. WebSocket

Connect to `ws://.../v1/ws` (or `wss://`). First message:

```json
{
  "type": "auth",
  "space_id": "spc_...",
  "device_id": "dev_...",
  "timestamp": 1797150000,
  "nonce": "base64url",
  "signature": "base64url(ed25519('ws-auth\\nspace\\ndevice\\ntimestamp\\nnonce'))"
}
```

Server reply:

```json
{ "type": "auth_ok", "latest_seq": 42 }
```

Server events:

```json
{ "type": "op", "seq": 43, "envelope": { } }
{ "type": "pairing_requested", "pairing_id": "...", "device_id": "...", "device_name": "phone", "platform": "android" }
{ "type": "pairing_approved", "pairing_id": "...", "device_id": "..." }
```

Clients should backfill with HTTP after `auth_ok`; the relay does not replay the
whole log over the socket.

---

## 9. Limits and v1 caveats

- Pairing TTL: 30–300 seconds.
- Request rate limiting is not implemented yet.
- Nonce replay cache is in memory; restart resets it.
- Revoking a device blocks new HTTP/WS auth, but an already-open WebSocket is
  not force-closed in v1.
- Static X25519 keys; no key rotation/epochs yet.
- No op snapshot/compaction; the full log is replayed.
- No attachments, presence, or remote commands yet.

---

## 10. CLI mapping

```text
kurobar-cli init --relay URL --name desktop
kurobar-cli pair --yes
kurobar-cli join --uri kurobar://pair?...
kurobar-cli note add "text" --sync
kurobar-cli sync
kurobar-cli watch --timeout-seconds 10
kurobar-cli notes
kurobar-cli devices
kurobar-cli revoke DEVICE_ID
kurobar-cli status
```

Each device stores keys, notes, cursor, HLC, and outbox in `store.json` (0600).
