// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	sqlc "github.com/MeshCore-Beacon/beacon-server/db/sqlc"
	"github.com/MeshCore-Beacon/beacon-server/internal/replies"
)

// Candidates are repeaters and room servers; the requester is the newest shared-key claimant within the window;
// a decoded reading is stored once, trusted, and read back by the node telemetry query.
func TestReplyReadingsPostgres(t *testing.T) {
	ctx, tx := retentionTx(t)
	applyBaseline(t, ctx, tx)
	applyMigrationsTx(t, ctx, tx, migrationsFrom(t, "064_polling.sql")...)
	rpt := bytes.Repeat([]byte{0x57}, 32)
	room := bytes.Repeat([]byte{0x58}, 32)
	obsA := bytes.Repeat([]byte{0xa0}, 32)
	mustExec(t, ctx, tx, `
INSERT INTO nodes(public_key,node_type,name) VALUES (decode(repeat('57',32),'hex'),2,'rpt'), (decode(repeat('58',32),'hex'),3,'room'),
 (decode(repeat('59',32),'hex'),1,'companion');
INSERT INTO observers(public_key,display_name) VALUES (decode(repeat('a0',32),'hex'),'a'), (decode(repeat('b0',32),'hex'),'b');
INSERT INTO polling_claims(observer_public_key, observer_id, claimed_at, received_at)
SELECT public_key, id, now(), now() - CASE WHEN display_name = 'a' THEN interval '10 minutes' ELSE interval '1 minute' END
FROM observers;
INSERT INTO polling_candidates(observer_public_key,target_public_key,key_mode) VALUES
 (decode(repeat('a0',32),'hex'), decode(repeat('57',32),'hex'), 'shared'),
 (decode(repeat('b0',32),'hex'), decode(repeat('57',32),'hex'), 'password')`)
	store := &Store{q: sqlc.New(tx)}

	cands, err := store.ReplyCandidates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 || !slices.ContainsFunc(cands, func(b []byte) bool { return bytes.Equal(b, rpt) }) ||
		!slices.ContainsFunc(cands, func(b []byte) bool { return bytes.Equal(b, room) }) {
		t.Fatalf("candidates %x", cands)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// b claims more recently, but with its own password: a shared-key reply is credited to a.
	if got, err := store.ReplyRequester(ctx, rpt, now.Add(-replies.ClaimWindow)); err != nil || !bytes.Equal(got, obsA) {
		t.Fatalf("requester %x %v", got, err)
	}
	if got, err := store.ReplyRequester(ctx, rpt, now.Add(-5*time.Minute)); err != nil || got != nil {
		t.Fatalf("requester outside window %x %v", got, err)
	}

	mv, noise := 4012, -116
	r := replies.Reading{Target: rpt, Requester: obsA, Method: "status", Tag: uint32(now.Unix()), SampledAt: now,
		ReceivedAt: now, BatteryMV: &mv, PacketHash: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	r.Stats.NoiseFloor = &noise
	for i, want := range []bool{true, false} {
		if stored, err := store.InsertReplyReading(ctx, r); err != nil || stored != want {
			t.Fatalf("insert %d: stored %v err %v", i, stored, err)
		}
	}
	rows, err := store.q.ListNodeReadings(ctx, sqlc.ListNodeReadingsParams{TargetPublicKey: rpt, Since: ts(now.Add(-time.Hour))})
	if err != nil || len(rows) != 1 {
		t.Fatalf("readings %d %v", len(rows), err)
	}
	if !rows[0].Trusted || rows[0].ForeignSource || *rows[0].BatteryMv != 4012 || *rows[0].NoiseFloor != -116 {
		t.Errorf("reading %+v", rows[0])
	}
	var obsID, client string
	if err := tx.QueryRow(ctx, `SELECT coalesce(observer_id::text,''), client FROM repeater_readings`).Scan(&obsID, &client); err != nil {
		t.Fatal(err)
	}
	if obsID == "" || client != replies.Client {
		t.Errorf("observer_id %q client %q", obsID, client)
	}
}

// migrationsFrom lists the migration files from first on, in order.
func migrationsFrom(t *testing.T, first string) []string {
	t.Helper()
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".sql") && n >= first {
			out = append(out, n)
		}
	}
	return out
}
