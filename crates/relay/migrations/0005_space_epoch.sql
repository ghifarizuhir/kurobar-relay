-- Track the space's current key epoch so pairing after a rotation wraps and
-- labels the right key even when no target devices remain.

ALTER TABLE spaces
    ADD COLUMN IF NOT EXISTS current_epoch INTEGER NOT NULL DEFAULT 1;
