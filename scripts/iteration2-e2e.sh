#!/usr/bin/env bash
# Iteration-2 end-to-end test: two CLI devices through a real relay + Postgres.
#
# Prerequisites:
#   docker run -d --name kurobar-pg \
#     -e POSTGRES_PASSWORD=kurobar -e POSTGRES_DB=kurobar \
#     -p 55432:5432 postgres:16-alpine
#
# Run from the kurobar-relay repo root:
#   ./scripts/iteration2-e2e.sh
#
# Set DATABASE_URL to use a different Postgres.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DATABASE_URL="${DATABASE_URL:-postgres://postgres:kurobar@127.0.0.1:55432/kurobar}"
RELAY_PORT="${RELAY_PORT:-18787}"
RELAY_URL="http://127.0.0.1:${RELAY_PORT}"
WORK="${WORK:-/tmp/opencode/kurobar-e2e}"
CLI="$ROOT/target/debug/kurobar-cli"
RELAY="$ROOT/target/debug/kurobar-relay"
A="$WORK/a"
B="$WORK/b"
RELAY_LOG="$WORK/relay.log"
PAIR_LOG="$WORK/pair.log"
WATCH_LOG="$WORK/watch.log"

rm -rf "$WORK"
mkdir -p "$WORK"

RELAY_PID=""
WATCH_PID=""
cleanup() {
  [ -n "$WATCH_PID" ] && kill "$WATCH_PID" 2>/dev/null || true
  [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  [ -f "$RELAY_LOG" ] && tail -40 "$RELAY_LOG" >&2 || true
  exit 1
}

assert_contains() {
  local needle="$1"
  local file="$2"
  grep -Fq "$needle" "$file" || fail "expected '$needle' in $file"
}

wait_health() {
  for _ in $(seq 1 30); do
    if curl -sf "$RELAY_URL/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  fail "relay health check timed out"
}

start_relay() {
  DATABASE_URL="$DATABASE_URL" RELAY_BIND="127.0.0.1:${RELAY_PORT}" \
    "$RELAY" >>"$RELAY_LOG" 2>&1 &
  RELAY_PID=$!
  wait_health
}

echo "== build =="
cargo build -q -p kurobar-relay -p kurobar-cli

echo "== start relay =="
start_relay

echo "== create device A =="
"$CLI" --dir "$A" init --relay "$RELAY_URL" --name desktop >"$WORK/init-a.log"
assert_contains "space=" "$WORK/init-a.log"

echo "== pair device B =="
"$CLI" --dir "$A" pair --yes >"$PAIR_LOG" 2>&1 &
PAIR_PID=$!
for _ in $(seq 1 30); do
  grep -q '^URI=' "$PAIR_LOG" 2>/dev/null && break
  sleep 1
done
URI="$(grep '^URI=' "$PAIR_LOG" | head -1 | cut -d= -f2-)"
[ -n "$URI" ] || fail "pairing URI missing"
"$CLI" --dir "$B" join --uri "$URI" --name phone >"$WORK/join-b.log" 2>&1
wait "$PAIR_PID" || fail "pair process failed"
assert_contains "APPROVED" "$PAIR_LOG"
assert_contains "SAS=" "$PAIR_LOG"
assert_contains "SAS=" "$WORK/join-b.log"
assert_contains "JOINED" "$WORK/join-b.log"

echo "== A -> B =="
"$CLI" --dir "$A" note add "desktop note" --sync >"$WORK/a-add.log"
"$CLI" --dir "$B" sync >"$WORK/b-sync-1.log"
"$CLI" --dir "$B" notes >"$WORK/b-notes-1.log"
assert_contains "desktop note" "$WORK/b-notes-1.log"

echo "== B -> A =="
"$CLI" --dir "$B" note add "phone note" --sync >"$WORK/b-add.log"
"$CLI" --dir "$A" sync >"$WORK/a-sync-1.log"
"$CLI" --dir "$A" notes >"$WORK/a-notes-1.log"
assert_contains "phone note" "$WORK/a-notes-1.log"

echo "== offline queue + relay restart =="
kill "$RELAY_PID" 2>/dev/null || true
wait "$RELAY_PID" 2>/dev/null || true
RELAY_PID=""
"$CLI" --dir "$A" note add "offline note" >"$WORK/a-offline.log"
"$CLI" --dir "$A" status >"$WORK/a-status-offline.log"
assert_contains "outbox=1" "$WORK/a-status-offline.log"
start_relay
"$CLI" --dir "$A" sync >"$WORK/a-sync-2.log"
"$CLI" --dir "$B" sync >"$WORK/b-sync-2.log"
"$CLI" --dir "$B" notes >"$WORK/b-notes-2.log"
assert_contains "offline note" "$WORK/b-notes-2.log"

echo "== websocket watch =="
"$CLI" --dir "$B" watch --timeout-seconds 8 >"$WATCH_LOG" 2>&1 &
WATCH_PID=$!
sleep 2
"$CLI" --dir "$A" note add "watch note" --sync >"$WORK/a-watch-add.log"
sleep 3
wait "$WATCH_PID" 2>/dev/null || true
WATCH_PID=""
assert_contains "watch note" "$WATCH_LOG"

echo "== devices =="
"$CLI" --dir "$A" devices >"$WORK/devices.log"
assert_contains "desktop" "$WORK/devices.log"
assert_contains "phone" "$WORK/devices.log"

echo
echo "PASS: iteration 2 e2e"
echo "artifacts: $WORK"
