-- Copyright 2026 Beacon Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Later hearings of a packet by an observer that already heard it, each by a path not yet stored for that pair.
-- packet_observations keeps one row per (packet, observer); these are the rest, written only when
-- packets.store_repeats is on. Rows go with their packet (retention) or observer.
CREATE TABLE IF NOT EXISTS packet_observation_repeats (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    packet_hash bytea NOT NULL REFERENCES packets(packet_hash) ON DELETE CASCADE,
    observer_id uuid NOT NULL REFERENCES observers(id) ON DELETE CASCADE,
    iata bpchar(3) NOT NULL,
    heard_at timestamptz NOT NULL,
    path_length_byte smallint NOT NULL,
    hash_size smallint NOT NULL,
    hop_count smallint NOT NULL,
    path_bytes bytea NOT NULL DEFAULT '\x'::bytea,
    rssi smallint,
    snr real,
    source_broker text,
    UNIQUE (packet_hash, observer_id, path_length_byte, path_bytes)
);
CREATE INDEX IF NOT EXISTS idx_observation_repeats_observer ON packet_observation_repeats (observer_id);
