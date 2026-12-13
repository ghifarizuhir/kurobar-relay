# kurobar-relay

Authenticated, encrypted relay for KuroBar sync. Implements spaces, devices,
pairing, an idempotent op log, ephemeral presence, remote media commands,
WebSocket fan-out, and a CLI client.

The relay stores ciphertext and metadata only. It never sees note contents,
media titles, volume, command arguments, or the space key.

## What exists

- `../kurobar-sync/crates/protocol` — wire types, HLC, Ed25519/X25519/XChaCha20 crypto.
- `crates/relay` — axum HTTP + WebSocket server, PostgreSQL op log.
- `crates/cli` — `kurobar-cli` for init/pair/join/note/sync/watch.
- `migrations/0001_init.sql` — spaces, devices, pairings, device keys, ops.
- `migrations/0002_presence.sql` — device status, remote commands.
- `migrations/0003_key_rotation.sql` — wrapped key sender.
- `migrations/0004_pair_epoch.sql` — pairing key epoch.
- `migrations/0005_space_epoch.sql` — current space epoch.
- `docs/protocol-v1.md` — protocol, auth, pairing, ops, status/commands, WS.
- `scripts/iteration2-e2e.sh` — two-device end-to-end test.

## Quick start with Docker

Keep `kurobar-sync` next to this repo (the relay protocol crate is shared):

```bash
docker compose up --build
# relay: http://127.0.0.1:8787
# postgres: 127.0.0.1:55432
```

The migration runs automatically on relay startup.

## Local run

```bash
# Postgres only
docker run -d --name kurobar-pg \
  -e POSTGRES_PASSWORD=kurobar -e POSTGRES_DB=kurobar \
  -p 55432:5432 postgres:16-alpine

export DATABASE_URL=postgres://postgres:kurobar@127.0.0.1:55432/kurobar
export RELAY_BIND=127.0.0.1:8787
cargo run -p kurobar-relay
```

Health:

```bash
curl http://127.0.0.1:8787/health
# {"db":"ok","protocol":1,"status":"ok"}
```

## CLI walkthrough

```bash
# device A creates a space
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-a \
  init --relay http://127.0.0.1:8787 --name desktop

# device A prints a pairing URI and waits
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-a pair --yes

# device B joins with the URI from the line above
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-b \
  join --uri 'kurobar://pair?...' --name phone

# notes
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-a note add "hello" --sync
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-b sync
cargo run -q -p kurobar-cli -- --dir /tmp/kurobar-b notes
```

Other commands:

```text
sync
watch --timeout-seconds 10
notes
devices
revoke DEVICE_ID
status
```

`store.json` holds the device secret keys, space key, local notes, cursor, HLC,
and outbox. It is written with mode 0600 on Unix. Treat it as a secret.

## End-to-end test

```bash
# Postgres must be running on 55432
./scripts/iteration2-e2e.sh
```

The script verifies:

- space creation and pairing with matching SAS;
- A → B and B → A note sync;
- offline outbox while the relay is stopped;
- relay restart and catch-up;
- WebSocket `watch` receiving a live op;
- device listing.

## API

| Method | Path |
|---|---|
| `GET` | `/health` |
| `POST` | `/v1/spaces` |
| `POST` | `/v1/spaces/{space}/pairings` |
| `POST` | `/v1/pairings/{id}/join` |
| `GET` | `/v1/pairings/{id}?token=...` |
| `POST` | `/v1/pairings/{id}/approve` |
| `GET` | `/v1/spaces/{space}/keys` |
| `POST` | `/v1/spaces/{space}/keys` |
| `POST` | `/v1/spaces/{space}/ops` |
| `GET` | `/v1/spaces/{space}/ops?since=&limit=` |
| `GET` | `/v1/spaces/{space}/devices` |
| `POST` | `/v1/spaces/{space}/devices/{id}/revoke` |
| `PUT` | `/v1/spaces/{space}/status` |
| `GET` | `/v1/spaces/{space}/status` |
| `POST` | `/v1/spaces/{space}/commands` |
| `GET` | `/v1/spaces/{space}/commands?since=&limit=` |
| `GET` | `/v1/ws` |

Request signing and payload encryption are documented in
[`docs/protocol-v1.md`](docs/protocol-v1.md).

## Verify

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Security notes (v1)

- Revoking a device deletes its wrapped keys, presence, and queued commands,
  closes its WebSocket, and rotates the space key to a new epoch.
- Rate limits: status 90/min, commands 60/min, key uploads 10/min per device
  (in-memory fixed window).

- Static X25519 keys; no key epochs/rotation yet.
- Nonce replay cache is in memory; relay restart resets the window.
- Revoking a device blocks new HTTP/WS auth, but an already-open WS is not
  force-closed.
- Pairing status with a token can be polled by anyone holding that single-use
  token.
- No rate limiting yet; deploy behind a reverse proxy with limits.
- The relay sees metadata (space/device IDs, entity types, sizes, timing), not
  plaintext.

## Layout

```text
../kurobar-sync/crates/protocol/   wire types + crypto
crates/relay/      axum server, migrations, PostgreSQL
crates/cli/        kurobar-cli
docs/              protocol v0 (historical), protocol v1
scripts/           e2e test
```
