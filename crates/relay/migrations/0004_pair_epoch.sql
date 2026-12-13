-- Pairing after rotation must tell the joining device which epoch the wrapped
-- key belongs to.

ALTER TABLE pairings
    ADD COLUMN IF NOT EXISTS wrapped_epoch INTEGER;
