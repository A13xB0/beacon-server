-- name: ListReplyCandidates :many
-- The keys a reply to a held key can come from: repeaters and room servers.
SELECT public_key FROM nodes WHERE node_type IN (2, 3) AND octet_length(public_key) = 32;

-- name: ReplyRequester :one
-- The observer that most recently claimed a target under a shared key, by its claim's receive time.
SELECT c.observer_public_key
FROM polling_candidates c
JOIN polling_claims p ON p.observer_public_key = c.observer_public_key
WHERE c.target_public_key = @target_public_key AND c.key_mode = 'shared' AND p.received_at > @since
ORDER BY p.received_at DESC, c.observer_public_key
LIMIT 1;

-- name: InsertReplyReading :execrows
-- A reading the server decoded from a reply to a key it holds. Trusted: the MAC proves the target sent it.
INSERT INTO repeater_readings (
    target_public_key, observer_public_key, observer_id, sampled_at, received_at, method, tag,
    battery_mv, temperature_c, uptime_secs, packets_recv, packets_sent, recv_flood, recv_direct, sent_flood, sent_direct,
    tx_air_secs, rx_air_secs, recv_errors, noise_floor, last_rssi, tx_queue, flood_dups, direct_dups, err_events, last_snr,
    lpp, sensors, packet_hash, client, foreign_source, trusted)
VALUES (
    @target_public_key, @observer_public_key,
    (SELECT id FROM observers WHERE public_key = @observer_public_key),
    @sampled_at, @received_at, @method, @tag,
    sqlc.narg(battery_mv), sqlc.narg(temperature_c), sqlc.narg(uptime_secs), sqlc.narg(packets_recv), sqlc.narg(packets_sent),
    sqlc.narg(recv_flood), sqlc.narg(recv_direct), sqlc.narg(sent_flood), sqlc.narg(sent_direct), sqlc.narg(tx_air_secs),
    sqlc.narg(rx_air_secs), sqlc.narg(recv_errors), sqlc.narg(noise_floor), sqlc.narg(last_rssi), sqlc.narg(tx_queue),
    sqlc.narg(flood_dups), sqlc.narg(direct_dups), sqlc.narg(err_events), sqlc.narg(last_snr),
    sqlc.narg(lpp), sqlc.narg(sensors)::jsonb, sqlc.narg(packet_hash), @client, false, true)
ON CONFLICT (target_public_key, observer_public_key, tag, method) DO NOTHING;
