// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"slices"
	"testing"
	"time"

	sqlc "github.com/MeshCore-Beacon/beacon-server/db/sqlc"
	"github.com/MeshCore-Beacon/beacon-server/internal/api"
	"github.com/google/uuid"
)

// One observer's list holds exactly the packets it heard, newest hearing first (ties by hash), pages through
// every limit without a repeat or a gap, and reports the observer's own hearing even when another observer
// heard the packet later.
func TestListObserverPacketsPostgres(t *testing.T) {
	ctx, tx := retentionTx(t)
	applyBaseline(t, ctx, tx)
	mustExec(t, ctx, tx, `
INSERT INTO observers(id,public_key,display_name) VALUES
 ('00000000-0000-0000-0000-000000000101','\x01','mine'), ('00000000-0000-0000-0000-000000000102','\x02','other');
INSERT INTO packets(packet_hash,payload_type,payload_version,route_type,raw_payload,raw_header,first_heard_at,last_heard_at)
SELECT hash,pt,0,1,'\x00','\x00','2026-01-01 00:00:00+00','2026-01-01 01:00:00+00' FROM (VALUES
 ('\x01'::bytea,4), ('\x02',5), ('\x03',5), ('\x04',4), ('\x05',4), ('\x06',5)) v(hash,pt);
INSERT INTO packet_observations(packet_hash,observer_id,iata,heard_at,path_length_byte,hash_size,hop_count,path_bytes)
SELECT hash,('00000000-0000-0000-0000-00000000010' || obs)::uuid,iata,'2026-01-01 00:00:00+00'::timestamptz + mins*INTERVAL '1 minute',
       hops,1,hops,CASE WHEN hops > 0 THEN decode(repeat('aa',hops),'hex') END FROM (VALUES
 ('\x01'::bytea,1,'YVR',10,0), ('\x02',1,'YVR',20,1), ('\x03',1,'YVR',20,2), ('\x04',1,'YVR',30,0), ('\x05',1,'YVR',40,3),
 ('\x01',2,'YYJ',50,2), ('\x05',2,'YYJ',55,0), ('\x06',2,'YYJ',60,0)) v(hash,obs,iata,mins,hops)`)
	store := &Store{q: sqlc.New(tx)}
	mine := uuid.MustParse("00000000-0000-0000-0000-000000000101")
	want := []string{"05", "04", "03", "02", "01"}
	for _, limit := range []int32{1, 2, 3, 5, 6, 50} {
		var got []string
		var cursor *api.PacketCursor
		for page := 0; ; page++ {
			p, err := store.ListObserverPackets(ctx, mine, nil, nil, nil, time.Time{}, time.Time{}, 0, cursor, limit)
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range p.Items {
				got = append(got, it.PacketHash)
				if it.LatestObserver == nil || it.LatestObserver.ID != mine || it.LatestObserver.IATA != "YVR" {
					t.Fatalf("limit %d: %s latestObserver %+v, want this observer's hearing", limit, it.PacketHash, it.LatestObserver)
				}
			}
			if !p.HasMore {
				break
			}
			if page > len(want) || p.NextPageCursor == nil {
				t.Fatalf("limit %d: page %d hasMore without progress", limit, page)
			}
			if cursor, err = api.ParsePacketCursor(*p.NextPageCursor); err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("limit %d: got %v, want %v", limit, got, want)
		}
	}

	// The path is the one this observer received, not the later YYJ hearing's.
	p, err := store.ListObserverPackets(ctx, mine, nil, nil, nil, time.Time{}, time.Time{}, 0, nil, 1)
	if err != nil || len(p.Items) != 1 || p.Items[0].LatestObserver.PathLength == nil || p.Items[0].LatestObserver.PathLength.HopCount != 3 {
		t.Fatalf("own path: %+v, %v", p.Items, err)
	}
	// Types and the hearing-time window filter.
	adverts, err := store.ListObserverPackets(ctx, mine, []int16{4}, nil, nil, time.Time{}, time.Time{}, 0, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashes(adverts.Items); !slices.Equal(got, []string{"05", "04", "01"}) {
		t.Fatalf("payload type 4: %v", got)
	}
	since := time.Date(2026, 1, 1, 0, 20, 0, 0, time.UTC)
	until := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	window, err := store.ListObserverPackets(ctx, mine, nil, nil, nil, since, until, 0, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashes(window.Items); !slices.Equal(got, []string{"04", "03", "02"}) {
		t.Fatalf("window: %v", got)
	}
	// An observer that heard nothing has an empty list.
	none, err := store.ListObserverPackets(ctx, uuid.New(), nil, nil, nil, time.Time{}, time.Time{}, 0, nil, 50)
	if err != nil || len(none.Items) != 0 || none.HasMore {
		t.Fatalf("unknown observer: %+v, %v", none, err)
	}
}

func hashes(items []api.PacketSummary) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.PacketHash
	}
	return out
}
