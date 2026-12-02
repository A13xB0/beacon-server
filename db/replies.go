// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	sqlc "github.com/MeshCore-Beacon/beacon-server/db/sqlc"
	"github.com/MeshCore-Beacon/beacon-server/internal/replies"
	"github.com/jackc/pgx/v5"
)

// ReplyCandidates implements [replies.Store].
func (s *Store) ReplyCandidates(ctx context.Context) ([][]byte, error) {
	return s.q.ListReplyCandidates(ctx)
}

// ReplyRequester implements [replies.Store].
func (s *Store) ReplyRequester(ctx context.Context, target []byte, since time.Time) ([]byte, error) {
	obs, err := s.q.ReplyRequester(ctx, sqlc.ReplyRequesterParams{TargetPublicKey: target, Since: ts(since)})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return obs, err
}

// InsertReplyReading implements [replies.Store].
func (s *Store) InsertReplyReading(ctx context.Context, r replies.Reading) (bool, error) {
	st := r.Stats
	i32 := func(v int) int32 { return int32(v) }
	f32 := func(v float64) float32 { return float32(v) }
	params := sqlc.InsertReplyReadingParams{
		TargetPublicKey: r.Target, ObserverPublicKey: r.Requester,
		SampledAt: ts(r.SampledAt), ReceivedAt: ts(r.ReceivedAt), Method: r.Method, Tag: int64(r.Tag),
		BatteryMv: ptrConv(r.BatteryMV, i32), TemperatureC: ptrConv(r.TemperatureC, f32),
		UptimeSecs: st.UptimeSecs, PacketsRecv: st.PacketsRecv, PacketsSent: st.PacketsSent,
		RecvFlood: st.RecvFlood, RecvDirect: st.RecvDirect, SentFlood: st.SentFlood, SentDirect: st.SentDirect,
		TxAirSecs: st.TxAirSecs, RxAirSecs: st.RxAirSecs, RecvErrors: st.RecvErrors,
		NoiseFloor: ptrConv(st.NoiseFloor, i32), LastRssi: ptrConv(st.LastRSSI, i32), TxQueue: ptrConv(st.TxQueue, i32),
		FloodDups: ptrConv(st.FloodDups, i32), DirectDups: ptrConv(st.DirectDups, i32), ErrEvents: ptrConv(st.ErrEvents, i32),
		LastSnr: ptrConv(st.LastSNR, f32),
		Lpp:     r.LPP, PacketHash: r.PacketHash, Client: replies.Client,
	}
	if len(r.Sensors) > 0 {
		b, err := json.Marshal(r.Sensors)
		if err != nil {
			return false, err
		}
		params.Sensors = b
	}
	n, err := s.q.InsertReplyReading(ctx, params)
	return n > 0, err
}
