-- Ephemeral notch status and remote commands (protocol v1.1).
--
-- Both tables store opaque ciphertext. The relay can route and expire them but
-- never holds the space key, so media titles, volume, and command arguments
-- stay end-to-end encrypted.

CREATE TABLE IF NOT EXISTS device_status (
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    nonce TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    sig BYTEA NOT NULL,
    updated_at BIGINT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, device_id, kind)
);

CREATE INDEX IF NOT EXISTS device_status_space_idx ON device_status(space_id);

CREATE TABLE IF NOT EXISTS remote_commands (
    space_id TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
    seq BIGSERIAL,
    command_id TEXT NOT NULL,
    from_device_id TEXT NOT NULL REFERENCES devices(id),
    target_device_id TEXT NOT NULL REFERENCES devices(id),
    nonce TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    sig BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq),
    UNIQUE (space_id, command_id)
);

CREATE INDEX IF NOT EXISTS remote_commands_target_idx
    ON remote_commands(space_id, target_device_id, seq);

CREATE INDEX IF NOT EXISTS remote_commands_received_idx
    ON remote_commands(space_id, received_at);
