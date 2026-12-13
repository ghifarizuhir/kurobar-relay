# Iteration 0 decisions and threat model

**Date:** 2026-12-13  
**Status:** accepted for the iteration-0 spike

These decisions follow `docs/mobile-sync/analysis.md` in the archived monorepo.
They can be revisited after the spikes, but not silently.

---

## 1. Decisions

| ID | Decision | Choice | Why |
|---|---|---|---|
| D1 | Relay stack | Rust `axum` + PostgreSQL (production) | Same language as core, E2E-friendly, self-hostable |
| D2 | Mobile stack | Tauri v2 Android + Svelte 5 | Reuse Rust parser/storage/crypto and Svelte tokens |
| D3 | Sync model | Encrypted op-log + HLC + LWW per entity | Offline, idempotent, no CRDT complexity |
| D4 | E2E | Yes, from the first sync | Relay must not see notes/reminders |
| D5 | Accounts | Pairing-only for v1 | No email/password; personal-first |
| D6 | Push | Local notifications for v1 | Works offline, no Google dependency |
| D7 | Notch on Android | In-app Live Status + notification | No overlay permission/battery/Play risk |
| D8 | Repositories | `kurobar-core`, `kurobar-relay`, `kurobar-mobile`, shared `kurobar-protocol` | Clear deploy/release boundaries |
| D9 | Background | Sync on open/resume + WorkManager; foreground service opt-in | Honest about Android limits |
| D10 | Distribution | GitHub Releases/APK first | Fast iteration; Play Store later |

### D8 detail

For iteration 0, the shared protocol types live in `kurobar-relay/crates/protocol`.
If cross-repo Cargo git dependencies become painful, extract them into a
`kurobar-sync` repository. Do not duplicate the schema or parser in mobile.

---

## 2. Threat model

### Assets

- Note contents and reminder titles/due dates.
- Space key and device private keys.
- Device/space metadata (who synced when).
- OpenRouter API key (desktop only).

### Adversaries

1. **Curious relay operator / compromised relay.** Can read, drop, reorder, or
   replay ops; cannot decrypt them.
2. **Network attacker.** Can intercept TLS if the client is misconfigured;
   cannot break TLS otherwise.
3. **Stolen phone.** Has the unlocked app sandbox and local database.
4. **Malicious paired device.** Holds the space key and is trusted until revoked.
5. **Spammer.** Tries to create spaces or flood ops.

### Mitigations

| Threat | Mitigation |
|---|---|
| Relay reads content | XChaCha20-Poly1305; relay stores ciphertext only |
| Relay injects/forges op | Ed25519 device signature + AEAD AAD |
| Relay MITM during pairing | X25519 ECDH + 6-digit SAS + fingerprint |
| QR photographed | single-use token, 120 s TTL, desktop approval |
| Replay | unique `op_id`, nonce cache, timestamp window |
| Revoked device writes | relay rejects device; epoch rotation in hardening |
| Stolen phone | Android sandbox, device revoke, optional biometric lock later |
| API key leak | never synced; desktop config only |
| Android backup leak | exclude DB/keys from backup; `allowBackup=false` |
| Flood/DoS | auth, rate limits, 64 KiB op limit, 100-op batch |
| Metadata leakage | accepted for v1; padding/batching later |

### Out of scope for v0

- Server-side search or indexing of content.
- Hiding the fact that a space exists.
- Protecting against a compromised desktop or a user who exports their keys.
- Secure deletion from a revoked device that is offline.
- Play Store policy review for a system overlay (we do not use one).

---

## 3. Iteration-0 spike acceptance criteria

- [x] Relay accepts two WebSocket clients in a room and fans out messages.
- [x] Relay has `/health`, a CLI client, and an integration test.
- [x] Protocol v0 document exists.
- [x] Shared protocol crate has HLC/envelope tests.
- [x] Android APK builds and installs on a device/emulator.
- [x] Android app reads/writes SQLite from Rust.
- [x] Android app schedules a local notification that fires after the app is closed.
- [x] Android app accepts a manual pairing code (camera scan deferred to a real device).
- [x] Two-client relay test passes with a real mobile client.

The camera-based QR scan is the only runtime item still pending; the plugin is
compiled and its permissions are merged, but the emulator used for the spike had
no camera. Manual pairing fallback is verified.
