// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"testing"
	"time"

	sqlc "github.com/MeshCore-Beacon/beacon-server/db/sqlc"
	"github.com/MeshCore-Beacon/beacon-server/internal/ingest"
	"github.com/google/uuid"
)

// A repeat is stored once per (packet, observer, path), listed with the packet only when repeats are on,
// and goes with its packet.
func TestObservationRepeatsPostgres(t *testing.T) {
	ctx, tx := retentionTx(t)
	applyBaseline(t, ctx, tx)
	applyMigrationsTx(t, ctx, tx, "098_packet_observation_repeats.sql")
	mustExec(t, ctx, tx, `
INSERT INTO observers(id,public_key,display_name) VALUES ('00000000-0000-0000-0000-000000000101','\x01','mine');
INSERT INTO packets(packet_hash,payload_type,payload_version,route_type,raw_payload,raw_header,first_heard_at,last_heard_at)
VALUES ('\x01',5,0,1,'\x00','\x00',now(),now());
INSERT INTO packet_observations(packet_hash,observer_id,iata,heard_at,path_length_byte,hash_size,hop_count,path_bytes)
VALUES ('\x01','00000000-0000-0000-0000-000000000101','YVR',now(),1,1,1,'\xaa')`)
	observer := uuid.MustParse("00000000-0000-0000-0000-000000000101")
	store := &Store{q: sqlc.New(tx)}
	snr := float32(-7.5)
	heard := time.Now().UTC().Truncate(time.Millisecond)
	for i, path := range [][]byte{{0xaa, 0xbb}, {0xaa, 0xbb}, {0xaa, 0xcc}, nil} {
		err := store.InsertObservationRepeat(ctx, ingest.InsertObservationParams{
			PacketHash: []byte{0x01}, ObserverID: observer, IATA: "YVR", HeardAt: heard.Add(time.Duration(i) * time.Second),
			PathLengthByte: uint8(len(path)), HashSize: 1, HopCount: uint8(len(path)), PathBytes: path, SNR: &snr, SourceBroker: "b1",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, ctx, tx, `SELECT count(*) FROM packet_observation_repeats`); n != 3 {
		t.Fatalf("stored %d repeats, want 3 (the second aabb is the same path)", n)
	}

	off, err := store.GetPacket(ctx, []byte{0x01})
	if err != nil || len(off.Repeats) != 0 {
		t.Fatalf("repeats off: %+v, %v", off.Repeats, err)
	}
	store.repeats = true
	on, err := store.GetPacket(ctx, []byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	if len(on.Repeats) != 3 || on.Repeats[0].PathBytes != "aabb" || on.Repeats[1].PathBytes != "aacc" || on.Repeats[2].PathBytes != "" {
		t.Fatalf("repeats: %+v", on.Repeats)
	}
	r := on.Repeats[0]
	if r.ObserverID != observer || r.ObserverName == nil || *r.ObserverName != "mine" || r.PathLength.HopCount != 2 ||
		r.SNR == nil || *r.SNR != snr || r.SourceBroker != "b1" || r.HeardAt != heard.UnixMilli() {
		t.Fatalf("first repeat %+v", r)
	}

	mustExec(t, ctx, tx, `DELETE FROM packets WHERE packet_hash = '\x01'`)
	if n := countRows(t, ctx, tx, `SELECT count(*) FROM packet_observation_repeats`); n != 0 {
		t.Fatalf("%d repeats outlived their packet", n)
	}
}
