// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"testing"

	sqlc "github.com/MeshCore-Beacon/beacon-server/db/sqlc"
	"github.com/google/uuid"
)

// Each node is listed once with the scope it last reported: an observer's own scope or a neighbour's answer to an
// OTA scope query, the newest winning. A failed query (NULL scope) keeps the last known scope and its time, and a
// node that never answered is not listed.
func TestListRegionScopesPostgres(t *testing.T) {
	ctx, tx := retentionTx(t)
	applyBaseline(t, ctx, tx)
	applyMigrationsTx(t, ctx, tx, "099_region_scope_reported_at.sql")
	// Nodes 1 and 2 are observers; 3, 4 and 5 are repeaters they hear.
	mustExec(t, ctx, tx, `
INSERT INTO nodes(id,public_key,node_type,name) VALUES
 ('00000000-0000-0000-0000-000000000001','\x01',2,'obs-one'), ('00000000-0000-0000-0000-000000000002','\x02',2,'obs-two'),
 ('00000000-0000-0000-0000-000000000003','\x03',2,'rpt-three'), ('00000000-0000-0000-0000-000000000004','\x04',2,'rpt-four'),
 ('00000000-0000-0000-0000-000000000005','\x05',2,'rpt-five');
INSERT INTO observers(id,public_key,display_name) VALUES
 ('00000000-0000-0000-0000-000000000101','\x01','obs-one'), ('00000000-0000-0000-0000-000000000102','\x02','obs-two')`)
	q := sqlc.New(tx)
	node := func(n byte) uuid.UUID { return uuid.UUID{15: n} }
	str := func(s string) *string { return &s }
	edge := func(from, to byte, scope *string) {
		t.Helper()
		if err := q.UpsertNodeNeighbor(ctx, sqlc.UpsertNodeNeighborParams{NodeID: node(from), NeighborID: node(to), Iata: "YVR", RegionScope: scope}); err != nil {
			t.Fatal(err)
		}
	}
	// Observer 1 heard 3 answer "sco,ioi"; observer 2 later heard it answer "sco"; then a timeout from observer 1.
	edge(1, 3, str("sco,ioi"))
	mustExec(t, ctx, tx, `UPDATE node_neighbors SET region_scope_at = now() - interval '1 hour' WHERE neighbor_id = '00000000-0000-0000-0000-000000000003'`)
	edge(2, 3, str("sco"))
	edge(1, 3, nil)
	// 4 answered "*" (no named region); 5 never answered.
	edge(1, 4, str("*"))
	edge(1, 5, nil)
	// Observer 2's own scope.
	if err := q.UpdateObserverRegionScope(ctx, sqlc.UpdateObserverRegionScopeParams{ID: uuid.MustParse("00000000-0000-0000-0000-000000000102"), RegionScope: str("sco,gla,*")}); err != nil {
		t.Fatal(err)
	}

	store := &Store{q: q}
	items, err := store.ListRegionScopes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, it := range items {
		if _, dup := got[it.PublicKey]; dup {
			t.Fatalf("node %s listed twice", it.PublicKey)
		}
		if it.ReportedAt == 0 {
			t.Errorf("node %s: no reportedAt", it.PublicKey)
		}
		got[it.PublicKey] = it.Source + " " + it.RegionScope + " by " + it.ReportedBy
		if it.PublicKey == "04" && (!it.Wildcard || len(it.Scopes) != 0) {
			t.Errorf("node 04: wildcard %v scopes %q, want wildcard and no scopes", it.Wildcard, it.Scopes)
		}
		if it.PublicKey == "02" && (len(it.Scopes) != 2 || !it.Wildcard) {
			t.Errorf("node 02: scopes %q wildcard %v, want two regions and the wildcard", it.Scopes, it.Wildcard)
		}
		if it.PublicKey == "03" && (len(it.Scopes) != 1 || it.Scopes[0] != "sco" || it.Wildcard) {
			t.Errorf("node 03: scopes %q wildcard %v", it.Scopes, it.Wildcard)
		}
	}
	want := map[string]string{
		"02": "self sco,gla,* by 02",
		"03": "neighbor sco by 02",
		"04": "neighbor * by 01",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("node %s: got %q, want %q", k, got[k], v)
		}
	}
}
