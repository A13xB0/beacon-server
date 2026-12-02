-- Copyright 2026 Beacon Contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- name: InsertObservationRepeat :exec
-- A later hearing by an observer that already has this packet's observation; a path already stored for the pair
-- writes nothing.
INSERT INTO packet_observation_repeats (
  packet_hash, observer_id, iata, heard_at, path_length_byte, hash_size, hop_count, path_bytes, rssi, snr, source_broker
) VALUES (
  @packet_hash, @observer_id, @iata, @heard_at, @path_length_byte, @hash_size, @hop_count,
  COALESCE(sqlc.narg(path_bytes)::bytea, '\x'::bytea), sqlc.narg(rssi), sqlc.narg(snr), sqlc.narg(source_broker)
)
ON CONFLICT (packet_hash, observer_id, path_length_byte, path_bytes) DO NOTHING;

-- name: ListPacketRepeats :many
-- One packet's repeat hearings, oldest first, capped by row_limit.
SELECT r.id, r.observer_id, o.display_name AS observer_name, r.iata, r.heard_at, r.path_length_byte, r.hash_size,
  r.hop_count, r.path_bytes, r.rssi, r.snr, r.source_broker
FROM packet_observation_repeats r
LEFT JOIN observers o ON o.id = r.observer_id
WHERE r.packet_hash = @packet_hash
ORDER BY r.heard_at, r.id
LIMIT @row_limit;
