CREATE TABLE IF NOT EXISTS spaces (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    ed25519_pub BYTEA NOT NULL,
    x25519_pub BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS devices_space_idx ON devices(space_id);

CREATE TABLE IF NOT EXISTS pairings (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL,
    created_by TEXT NOT NULL REFERENCES devices(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    approved_at TIMESTAMPTZ,
    pending_device_id TEXT REFERENCES devices(id),
    wrapped_key BYTEA
);

CREATE INDEX IF NOT EXISTS pairings_space_idx ON pairings(space_id);

CREATE TABLE IF NOT EXISTS device_keys (
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    wrapped_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, device_id, epoch)
);

CREATE TABLE IF NOT EXISTS ops (
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    seq BIGSERIAL,
    op_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(id),
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    hlc_wall BIGINT NOT NULL,
    hlc_counter INTEGER NOT NULL,
    hlc_device TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    nonce TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    sig BYTEA NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq),
    UNIQUE (space_id, op_id)
);

CREATE INDEX IF NOT EXISTS ops_space_seq_idx ON ops(space_id, seq);
