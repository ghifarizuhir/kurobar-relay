# Iteration 2 — Relay v1 + CLI

**Tanggal:** 13 Desember 2026  
**Status:** selesai  
**Ruang lingkup:** relay terautentikasi, pairing, op log PostgreSQL, WebSocket,
CLI dua device, offline/restart.

---

## 1. Hasil

| Item | Status |
|---|---|
| PostgreSQL schema + migrasi | ✅ |
| Space + device registration | ✅ |
| Auth Ed25519 untuk HTTP + WS | ✅ |
| Pairing token + approval | ✅ |
| X25519 ECDH + wrapped space key | ✅ |
| SAS 6 digit di kedua sisi | ✅ |
| Op encryption XChaCha20-Poly1305 | ✅ |
| Op signature Ed25519 | ✅ |
| `POST /ops` idempotent | ✅ |
| `GET /ops?since=&limit=` | ✅ |
| WebSocket `op` / pairing events | ✅ |
| CLI init/pair/join/note/sync/watch/notes/devices/revoke/status | ✅ |
| Dua CLI sync dua arah | ✅ |
| Offline queue + relay restart | ✅ |
| Revoke device | ✅ |

---

## 2. Arsitektur

```text
CLI A ── HTTPS/WS ──┐
                    ├── kurobar-relay ── PostgreSQL (ciphertext ops)
CLI B ── HTTPS/WS ──┘
```

- `crates/protocol` — envelope, HLC, crypto.
- `crates/relay` — axum, auth, pairing, ops, WS.
- `crates/cli` — device store, outbox, sync, watch.
- `migrations/0001_init.sql` — spaces, devices, pairings, device_keys, ops.

Setiap device menyimpan `store.json` (0600) berisi private keys, space key,
notes, cursor, HLC, dan outbox. Relay hanya menyimpan ciphertext + metadata.

---

## 3. Alur pairing

1. Device A membuat space.
2. A membuat pairing token (32 byte, hash SHA-256 di DB, TTL 30–300 detik).
3. A menampilkan `kurobar://pair?relay=...&space=...&pair=...&token=...`.
4. B join dengan Ed25519 + X25519 public keys.
5. A dan B menghitung shared secret X25519 yang sama dan SAS 6 digit.
6. A approve dan mengirim space key yang dibungkus XChaCha20.
7. B unwrap, lalu backfill ops dari relay.

v1 memakai static X25519. Ephemeral key dan rotasi epoch belum.

---

## 4. Verifikasi

```text
cargo test --workspace
→ 11 passed (6 suites)

cargo clippy --workspace --all-targets -- -D warnings
→ No issues found

cargo fmt --all --check
→ bersih

./scripts/iteration2-e2e.sh
→ PASS: iteration 2 e2e
```

E2E script memverifikasi:

- A dan B menghasilkan SAS yang sama.
- A → B note sync.
- B → A note sync.
- Relay dimatikan, A menambah note offline (`outbox=1`), relay dinyalakan
  kembali, A push dan B pull.
- Relay restart tidak kehilangan cursor/op.
- `watch` di B menerima op baru dari A via WebSocket.
- `devices` menampilkan desktop + phone.

Uji manual tambahan:

- Device C join, lalu direvoke dari A.
- `kurobar-cli sync` di C:
  `Error: relay error 403 Forbidden: device is revoked`.

Log E2E: `docs/evidence/iteration2-e2e.log`.

Artefak pendukung:

- `iteration2-pair-a.log` — pairing + SAS + APPROVED.
- `iteration2-join-b.log` — SAS + JOINED + backfill.
- `iteration2-a-notes-phone.log` — A melihat note dari B.
- `iteration2-b-notes-offline.log` — B menerima note offline.
- `iteration2-watch.log` — WebSocket menerima `watch note`.
- `iteration2-devices.log` — desktop + phone.
- `iteration2-offline-status.log` — `outbox=1` saat relay mati.

---

## 5. Keputusan teknis

1. **PostgreSQL, bukan SQLite, untuk relay.** `seq BIGSERIAL`, unique
   `(space_id, op_id)`, dan transaksi batch.
2. **Relay tidak pernah punya space key.** Hanya wrapped key saat pairing.
3. **Auth per request.** Signature menutup method, path+query, hash body,
   timestamp, dan nonce.
4. **Upload via HTTP, realtime via WS.** Retry/idempotency lebih sederhana.
5. **WS hanya push.** Client backfill lewat HTTP setelah `auth_ok`.
6. **CLI memakai JSON store dulu.** Desktop akan memakai `kurobar-store`
   (SQLite) di Iterasi 3; format CLI tidak dipakai production.
7. **Static X25519 di v1.** Cukup untuk membuktikan alur; rotasi key nanti.

---

## 6. Keamanan dan batasan v1

- Nonce cache in-memory; relay restart mereset window replay.
- Revoke memblokir auth HTTP/WS baru, tetapi WS yang sudah terbuka tidak
  diputus paksa.
- Belum ada rate limiting; gunakan reverse proxy.
- Pairing status dengan token bisa dipoll siapa pun yang memegang token
  sekali-pakai itu.
- Static X25519; belum ada key epoch/rotation.
- Op log belum di-compact; backfill masih replay penuh.
- `store.json` CLI plaintext (0600). Desktop nanti memakai SQLite + key storage
  yang lebih baik.
- Relay melihat metadata: space/device ID, entity type, ukuran, waktu.

---

## 7. Yang belum

- Integrasi desktop (`kurobar-core` sync runtime).
- Mobile memakai `kurobar-store` dan protocol client.
- Key rotation/revocation epoch.
- Presence, remote media/volume control.
- Push/FCM.
- Snapshot/compaction.
- Rate limiting dan observability produksi.

---

## 8. Berikutnya — Iterasi 3

Iterasi 3 memasang sync runtime di desktop:

1. Tambah modul `sync/` di `kurobar-core`.
2. Pairing UI + device list di Hub.
3. Outbox pump memakai `sync_outbox` yang sudah ada.
4. Apply remote ops ke `kurobar-store` + event `sync-updated`.
5. Dua instance desktop sync lewat relay.
6. Uji offline, restart, konflik HLC.

Relay dan CLI sudah menjadi oracle untuk menguji desktop.
