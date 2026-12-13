# KuroBar Sync Protocol v0

> **Historical.** This is the iteration-0 spike specification. The implemented
> protocol is [`protocol-v1.md`](protocol-v1.md).

**Status:** spike specification, not stable  
**Date:** 2026-12-13  
**Scope:** iteration 0. This document defines the envelope and flows the relay and
clients must agree on before implementation.

---

## 1. Design constraints

1. The relay must never see plaintext notes, reminders, or preferences.
2. Clients must work offline and converge without the relay resolving conflicts.
3. Delivery is at-least-once; every operation is idempotent.
4. The relay may restart or lose in-memory state without corrupting client data.
5. A device can be revoked without rotating every historical op immediately.
6. Protocol changes are versioned; v0 is allowed to break before v1.

Non-goals for v0: accounts, multi-user spaces, push notifications, attachment
blobs, presence persistence, and server-side search.

---

## 2. Identifiers

| ID | Format | Created by | Notes |
|---|---|---|---|
| `space_id` | `spc_` + UUIDv7 | relay or first device | one space per user |
| `device_id` | `dev_` + UUIDv7 | device | stable for the installation |
| `entity_id` | UUIDv7 | device | note/reminder/preference identity |
| `op_id` | UUIDv7 | device | idempotency key |
| `pairing_id` | `pair_` + UUIDv7 | desktop/relay | short-lived |
| `seq` | int64 | relay | delivery order per space |

UUIDv7 is time-ordered and avoids coordination. Local SQLite row ids remain
private to each device; they are never sent over the wire.

---

## 3. Hybrid logical clock

Merge order is determined by `Hlc`:

```json
{ "wall_ms": 1765670400123, "counter": 0, "device_id": "dev_..." }
```

Comparison order:

1. `wall_ms`
2. `counter`
3. `device_id` (deterministic tie-break)

Rules:

- A local event calls `tick(now_ms)`: if `now_ms > wall_ms`, set `wall_ms` and
  reset `counter`; otherwise increment `counter`.
- On receiving a remote HLC, call `observe(remote, now_ms)` before the next local
  event.
- Never use `created_at` or `updated_at` for merge decisions.
- If a device clock drifts more than 24 hours, clients should warn and still
  accept the op; HLC remains monotonic.

---

## 4. Operation envelope

The relay sees this object. `ciphertext` and `sig` are opaque.

```json
{
  "v": 0,
  "op_id": "01JQ8Z6K3M4N5P6Q7R8S9T0V1W",
  "space_id": "spc_01JQ8...",
  "device_id": "dev_01JQ8...",
  "epoch": 1,
  "entity": "note",
  "entity_id": "0192f3a4-0000-7000-8000-000000000001",
  "kind": "upsert",
  "hlc": { "wall_ms": 1765670400123, "counter": 0, "device_id": "dev_01JQ8..." },
  "created_at": 1765670400,
  "nonce": "base64-24-bytes",
  "ciphertext": "base64...",
  "sig": "base64-ed25519..."
}
```

Fields:

| Field | Meaning |
|---|---|
| `entity` | `note`, `reminder`, or `preference` |
| `kind` | `upsert` or `delete` |
| `epoch` | space-key epoch; v0 always `1` |
| `nonce` | 24-byte XChaCha20 nonce, base64 |
| `ciphertext` | encrypted plaintext payload, base64 |
| `sig` | Ed25519 signature over `SHA-256(header || ciphertext)` |

### 4.1 Plaintext payloads

Note:

```json
{
  "content": "ide landing page",
  "created_at": 1765670400,
  "updated_at": 1765670400,
  "deleted": false
}
```

Reminder:

```json
{
  "title": "jemur cucian",
  "due_at": 1765671600,
  "status": "active",
  "created_at": 1765670400,
  "deleted": false
}
```

Preference:

```json
{ "key": "theme", "value": "instrument" }
```

`status = "due"` is **not** transmitted. Each device derives due state from
`due_at <= now && status == "active"`.

### 4.2 Encryption

- Algorithm: XChaCha20-Poly1305.
- Key: 32-byte space key, one per epoch.
- AAD: canonical JSON of the header fields (`v` through `nonce`), excluding
  `ciphertext` and `sig`.
- Nonce: 24 random bytes per op.
- The relay never receives the key.

### 4.3 Signature

- Device identity: Ed25519 keypair.
- Signature input: `SHA-256(header_bytes || ciphertext_bytes)`.
- The relay verifies the signature against the registered device public key.
- Other devices verify it after decrypting; a relay cannot forge an op without
  the device key, and cannot read it without the space key.

---

## 5. Pairing

### 5.1 Create space

`POST /v1/spaces`

```json
{
  "device_id": "dev_...",
  "device_name": "Ghifari's desktop",
  "platform": "linux",
  "ed25519_pub": "base64...",
  "x25519_pub": "base64..."
}
```

The first device becomes the space owner. The relay returns `space_id`.

### 5.2 Create pairing

`POST /v1/spaces/{space}/pairings` (authenticated)

Returns:

```json
{
  "pairing_id": "pair_...",
  "token": "base64url-32-bytes",
  "expires_at": 1765670520,
  "sas": "482913"
}
```

The QR contains:

```text
kurobar://pair?v=0&relay=https%3A%2F%2Frelay.kurobar.app
  &space=spc_...&pair=pair_...&token=...&fp=...
```

Token is single-use, TTL 120 seconds, stored as a hash. The QR must never
contain the space key.

### 5.3 Join

`POST /v1/pairings/{pair}/join`

```json
{
  "device_id": "dev_...",
  "device_name": "Pixel",
  "platform": "android",
  "ed25519_pub": "base64...",
  "x25519_pub": "base64..."
}
```

The relay marks the pairing pending and notifies the desktop over WebSocket.

### 5.4 Approve

The desktop displays the mobile fingerprint and a 6-digit SAS. The user compares
them, then:

`POST /v1/pairings/{pair}/approve` (authenticated)

```json
{
  "wrapped_key": "base64...",
  "ephemeral_pub": "base64..."
}
```

The wrapped key is the space key encrypted with an X25519 shared secret derived
from the desktop's static/ephemeral key and the mobile's `x25519_pub`, using
HKDF-SHA256. The relay stores the wrapped key but cannot unwrap it.

### 5.5 Fetch key

`GET /v1/spaces/{space}/keys` (authenticated)

Returns wrapped keys for the device's epochs. The mobile unwraps and stores the
space key.

---

## 6. HTTP API (v0)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | no | liveness + connection count |
| `POST` | `/v1/spaces` | first device | create space |
| `POST` | `/v1/spaces/{space}/pairings` | yes | create pairing |
| `POST` | `/v1/pairings/{pair}/join` | token | mobile joins |
| `GET` | `/v1/pairings/{pair}` | token | pairing status |
| `POST` | `/v1/pairings/{pair}/approve` | yes | desktop approves + wrapped key |
| `GET` | `/v1/spaces/{space}/keys` | yes | wrapped keys |
| `POST` | `/v1/spaces/{space}/ops` | yes | upload encrypted ops |
| `GET` | `/v1/spaces/{space}/ops?since=&limit=` | yes | backfill |
| `GET` | `/v1/spaces/{space}/devices` | yes | device list |
| `POST` | `/v1/spaces/{space}/devices/{id}/revoke` | yes | revoke |

### 6.1 Authentication headers

```text
X-Kurobar-Device: dev_...
X-Kurobar-Timestamp: 1765670400
X-Kurobar-Nonce: base64...
X-Kurobar-Signature: base64(ed25519(
  method || path || sha256(body) || timestamp || nonce
))
```

Server checks timestamp ±300 seconds, nonce uniqueness, device not revoked, and
signature validity.

### 6.2 Upload ops

`POST /v1/spaces/{space}/ops`

```json
{ "ops": [ /* envelopes */ ] }
```

Response:

```json
{
  "accepted": [
    { "op_id": "01J...", "seq": 42 },
    { "op_id": "01J...", "seq": 43 }
  ],
  "duplicates": [
    { "op_id": "01J...", "seq": 41 }
  ]
}
```

- Max 100 ops per request.
- Max 64 KiB ciphertext per op.
- Duplicate `op_id` returns the original `seq`; it is not an error.
- Server assigns `seq` in a transaction and broadcasts to online devices.

### 6.3 Backfill

`GET /v1/spaces/{space}/ops?since=41&limit=200`

```json
{
  "ops": [ { "seq": 42, "envelope": { /* ... */ } } ],
  "next": 242,
  "has_more": true
}
```

Clients apply ops idempotently, update their cursor only after a successful
transaction, then call again until `has_more` is false.

---

## 7. WebSocket

URL: `wss://relay.kurobar.app/v1/ws`

First client message:

```json
{
  "type": "auth",
  "device_id": "dev_...",
  "timestamp": 1765670400,
  "nonce": "base64...",
  "signature": "base64..."
}
```

Server replies:

```json
{ "type": "auth_ok", "server_time": 1765670401, "latest_seq": 128 }
```

Server push:

```json
{ "type": "op", "seq": 129, "envelope": { /* ... */ } }
```

Client ack:

```json
{ "type": "ack", "seq": 129 }
```

Presence (ephemeral, not persisted):

```json
{
  "type": "presence",
  "device_id": "dev_desktop",
  "snapshot": {
    "online": true,
    "media": { "playing": true, "title": "...", "artist": "..." },
    "volume": { "percent": 40, "muted": false },
    "battery": { "percent": 84, "charging": false },
    "ai_quota": [ { "id": "claude", "used_percent": 32 } ],
    "due_reminders": 1
  }
}
```

Remote command:

```json
{
  "type": "command",
  "target_device": "dev_desktop",
  "command": "media_action",
  "args": { "action": "play_pause" }
}
```

The relay routes the command only if the target is online. It never persists
commands.

---

## 8. Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `unauthorized` | 401 | missing/invalid signature |
| `forbidden` | 403 | device revoked or wrong space |
| `not_found` | 404 | space/pairing/device |
| `pairing_expired` | 410 | token expired/used |
| `rate_limited` | 429 | too many requests |
| `payload_too_large` | 413 | op/batch too large |
| `unsupported_version` | 409 | protocol major mismatch |
| `device_revoked` | 403 | device cannot write |

Error body:

```json
{ "error": "rate_limited", "message": "retry after 2s", "retry_after_ms": 2000 }
```

---

## 9. Sync semantics

- The relay orders ops by `seq`; clients merge by `HLC`.
- Each op carries the full entity state, so applying is commutative under LWW.
- A delete is an upsert with `deleted: true` and a newer HLC (tombstone).
- A remote op is applied only if its HLC is greater than the local entity HLC;
  equal HLC resolves by `device_id`.
- `sync_applied(op_id)` prevents duplicate application.
- Tombstones are retained for at least 30 days; v0 keeps them indefinitely.
- A device joining with `since=0` replays the whole log. Compaction/snapshot is
  a v1 feature.

---

## 10. Limits and retention

| Limit | Value |
|---|---|
| op ciphertext | 64 KiB |
| batch | 100 ops |
| request rate | 10/s per device |
| WS idle | 60 s |
| WS ping | 25 s |
| pairing TTL | 120 s |
| op retention | indefinite in v0 |

---

## 11. Open questions for v1

1. Snapshot/compaction format and schedule.
2. Key epoch rotation and wrapped-key distribution.
3. Account recovery if all devices are lost.
4. FCM wake-up messages (content-free).
5. Multi-user/family spaces.
6. Attachment/blob sync.
