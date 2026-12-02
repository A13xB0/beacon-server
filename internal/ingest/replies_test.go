// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"context"
	"testing"
	"time"

	meshcore "github.com/meshcore-go/meshcore-go"
)

type recordingReplies struct{ payloads [][]byte }

func (r *recordingReplies) HandleResponse(_ context.Context, _, payload []byte) {
	r.payloads = append(r.payloads, payload)
}

// A RESPONSE goes to the reply decoder once, on its first stored hearing; other payload types never do.
func TestHandlePacket_SendsNewRepliesToDecoder(t *testing.T) {
	w, db := newTestWorker()
	sink := &recordingReplies{}
	w.SetReplies(sink)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go w.hub.Run()

	resp := &meshcore.Packet{
		Header:  meshcore.MakeHeader(meshcore.RouteTypeDirect, meshcore.PayloadTypeResponse, 0),
		Payload: []byte{0xf0, 0x57, 0xaa, 0xbb, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	}
	for _, tc := range []struct {
		isNew, inserted bool
	}{{true, true}, {false, true}, {true, false}, {false, false}} {
		db.packetIsNew, db.observationInserted = tc.isNew, tc.inserted
		w.handlePacket(ctx, "YOW", "0102", packetEnvelope(t, resp))
	}
	db.packetIsNew, db.observationInserted = true, true
	w.handlePacket(ctx, "YOW", "0102", packetEnvelope(t, buildGrpTxtPacket(t, 0x1a, make([]byte, 16))))

	if len(sink.payloads) != 1 || string(sink.payloads[0]) != string(resp.Payload) {
		t.Fatalf("decoder got %x, want the reply once", sink.payloads)
	}
}
