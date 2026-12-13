-- Key rotation: wrapped keys now record which device wrapped them so the
-- target can derive the X25519 shared secret. Rows created by pairing approval
-- backfill from the pairing creator.

ALTER TABLE device_keys
    ADD COLUMN IF NOT EXISTS from_device_id TEXT REFERENCES devices(id);

CREATE INDEX IF NOT EXISTS device_keys_target_idx
    ON device_keys(space_id, device_id);
