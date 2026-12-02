// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package replies turns repeater replies sent to a key this server holds into readings.
//
// An observer that polls a repeater logs in under a guest key and asks for its status or telemetry; the repeater
// answers with a RESPONSE packet encrypted to that key. Every observer in range uploads that packet like any other.
// When the server holds the key's private half (a community key whose private half is public by design, or an
// observer's own polling key it was given), it can decrypt the reply itself: no observer has to publish a
// reading, and one that does not run a polling client still contributes the packets.
//
// The secret is the ECDH one MeshCore uses for anything addressed to a key, between the key and the repeater's
// public key, so the repeater is found among the known repeaters and room servers whose key starts with the
// reply's source hash, and the 2-byte MAC tells which one sent it. The plaintext starts with the request's tag,
// the sender's clock when the request was made, and then either a status reply (RepeaterStats) or a CayenneLPP
// telemetry reply.
package replies

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MeshCore-Beacon/beacon-server/internal/polling"
	meshcore "github.com/meshcore-go/meshcore-go"
)

const (
	// A tag is a Unix time; one before this or far from the time the reply was heard is not a reading.
	minTag    = 1_600_000_000
	maxPast   = 2 * time.Hour
	maxFuture = 5 * time.Minute
	// Battery bounds for a reading to count; outside them the plaintext is taken for some other reply.
	minBatteryMV = 1000
	maxBatteryMV = 10000
	// candidateRefresh is how often the repeater keys are reloaded.
	candidateRefresh = 5 * time.Minute
	// ClaimWindow is how recent a claim must be to credit an observer with a reply under a shared key.
	ClaimWindow = 3 * time.Hour
	// Client is the client name stored with a decoded reading.
	Client = "beacon-reply-decoder"
)

// Key is a key replies may be addressed to.
type Key struct {
	Public []byte // 32-byte Ed25519 public key
	Seed   []byte // 32-byte Ed25519 seed (MeshCore's private key)
	// Owner is the observer the key belongs to, nil for a key shared by many observers.
	Owner []byte
}

// NewKey checks a key: the public half must be the one the seed gives.
func NewKey(publicHex, privateHex, ownerHex string) (Key, error) {
	seed, err := hex.DecodeString(privateHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		return Key{}, fmt.Errorf("private key must be %d bytes of hex", ed25519.SeedSize)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if publicHex != "" {
		given, err := hex.DecodeString(publicHex)
		if err != nil || !bytes.Equal(given, pub) {
			return Key{}, fmt.Errorf("public key %.8s is not the private key's", publicHex)
		}
	}
	k := Key{Public: []byte(pub), Seed: seed}
	if ownerHex != "" {
		owner, err := hex.DecodeString(ownerHex)
		if err != nil || len(owner) != 32 {
			return Key{}, fmt.Errorf("owner must be a 32-byte public key in hex")
		}
		k.Owner = owner
	}
	return k, nil
}

// Reading is one decoded reply.
type Reading struct {
	Target []byte
	// Requester is the observer credited with the request: the key's owner, else the newest observer claiming
	// the target under a shared key, else the key itself.
	Requester    []byte
	Method       string // "status" or "telemetry"
	Tag          uint32
	SampledAt    time.Time
	ReceivedAt   time.Time
	BatteryMV    *int
	TemperatureC *float64
	Stats        polling.Stats
	LPP          []byte
	Sensors      []polling.Sensor
	PacketHash   []byte
}

// Store is what the decoder reads and writes.
type Store interface {
	// ReplyCandidates returns the public keys of the known repeaters and room servers.
	ReplyCandidates(ctx context.Context) ([][]byte, error)
	// ReplyRequester returns the observer that most recently claimed target under a shared key since since;
	// nil when none did.
	ReplyRequester(ctx context.Context, target []byte, since time.Time) ([]byte, error)
	// InsertReplyReading stores r; false when it was already stored.
	InsertReplyReading(ctx context.Context, r Reading) (bool, error)
}

// Decoder decodes replies. Safe for concurrent use.
type Decoder struct {
	store Store
	log   *slog.Logger
	now   func() time.Time

	fixed []Key
	keys  atomic.Pointer[map[byte][]Key] // by first byte of the public key

	mu     sync.Mutex
	cand   map[byte][][]byte
	candAt time.Time

	secrets sync.Map // key public + repeater public -> secret
	decoded atomic.Int64
}

// New returns a decoder for keys. now may be nil.
func New(store Store, keys []Key, log *slog.Logger, now func() time.Time) *Decoder {
	if now == nil {
		now = time.Now
	}
	d := &Decoder{store: store, log: log, now: now, fixed: keys}
	d.SetKeys(nil)
	return d
}

// SetKeys replaces the keys loaded from a file; the configured ones stay. A key listed twice counts once.
func (d *Decoder) SetKeys(loaded []Key) {
	idx := map[byte][]Key{}
	seen := map[string]bool{}
	for _, k := range append(append([]Key{}, d.fixed...), loaded...) {
		if len(k.Public) != 32 || seen[string(k.Public)] {
			continue
		}
		seen[string(k.Public)] = true
		idx[k.Public[0]] = append(idx[k.Public[0]], k)
	}
	d.keys.Store(&idx)
	d.secrets.Range(func(id, _ any) bool {
		if !seen[id.(string)[:32]] {
			d.secrets.Delete(id)
		}
		return true
	})
}

// KeyCount is how many keys are in force.
func (d *Decoder) KeyCount() int {
	n := 0
	for _, ks := range *d.keys.Load() {
		n += len(ks)
	}
	return n
}

// Decoded is how many readings this decoder has stored.
func (d *Decoder) Decoded() int64 { return d.decoded.Load() }

// HandleResponse looks at one RESPONSE payload, heard for the first time. Replies to keys this server does not
// hold, and replies that are not a status or telemetry answer (a login reply), are left alone.
func (d *Decoder) HandleResponse(ctx context.Context, packetHash, payload []byte) {
	resp, err := meshcore.ResponseFromBytes(payload)
	if err != nil || len(resp.EncryptedPayload) == 0 {
		return
	}
	keys := (*d.keys.Load())[resp.Destination]
	if len(keys) == 0 {
		return
	}
	now := d.now()
	enc := append(resp.MAC[:], resp.EncryptedPayload...)
	for _, pub := range d.candidates(ctx, resp.Source, now) {
		for _, k := range keys {
			plain, err := meshcore.MACThenDecrypt(d.secret(k, pub), enc)
			if err != nil || len(plain) < 4 {
				continue
			}
			r, ok := Parse(plain, now)
			if !ok {
				continue // authentic, but not a reading
			}
			r.Target = pub
			r.ReceivedAt = now
			r.PacketHash = packetHash
			r.Requester = d.requester(ctx, k, pub, now)
			stored, err := d.store.InsertReplyReading(ctx, r)
			if err != nil {
				d.log.Warn("reply reading store", "component", "replies", "target", hex.EncodeToString(pub[:4]), "error", err)
				return
			}
			if stored {
				d.decoded.Add(1)
				d.log.Debug("decoded reply", "component", "replies", "target", hex.EncodeToString(pub[:4]),
					"method", r.Method, "key", hex.EncodeToString(k.Public[:4]))
			}
			return
		}
	}
}

func (d *Decoder) requester(ctx context.Context, k Key, target []byte, now time.Time) []byte {
	if k.Owner != nil {
		return k.Owner
	}
	if obs, err := d.store.ReplyRequester(ctx, target, now.Add(-ClaimWindow)); err == nil && len(obs) == 32 {
		return obs
	}
	return k.Public
}

func (d *Decoder) secret(k Key, pub []byte) []byte {
	id := string(k.Public) + string(pub)
	if v, ok := d.secrets.Load(id); ok {
		return v.([]byte)
	}
	s, err := meshcore.DeriveSharedSecret(k.Seed, pub)
	if err != nil {
		return nil
	}
	d.secrets.Store(id, s)
	return s
}

func (d *Decoder) candidates(ctx context.Context, b byte, now time.Time) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cand == nil || now.Sub(d.candAt) > candidateRefresh {
		keys, err := d.store.ReplyCandidates(ctx)
		if err != nil {
			d.log.Warn("reply candidates", "component", "replies", "error", err)
			if d.cand == nil {
				return nil
			}
		} else {
			m := map[byte][][]byte{}
			for _, k := range keys {
				if len(k) == 32 {
					m[k[0]] = append(m[k[0]], k)
				}
			}
			d.cand, d.candAt = m, now
		}
	}
	return d.cand[b]
}

// Parse reads a decrypted reply: the 4-byte tag, then a telemetry or a status answer. ok is false for anything
// else, or for a tag too far from now.
func Parse(plain []byte, now time.Time) (Reading, bool) {
	if len(plain) < 4 {
		return Reading{}, false
	}
	tag := binary.LittleEndian.Uint32(plain[:4])
	at := time.Unix(int64(tag), 0).UTC()
	if tag < minTag || at.Before(now.Add(-maxPast)) || at.After(now.Add(maxFuture)) {
		return Reading{}, false
	}
	body := plain[4:]
	r := Reading{Tag: tag, SampledAt: at}
	if mv, temp := polling.DecodeLPP(body); mv != nil && *mv > 0 && *mv <= maxBatteryMV {
		r.Method, r.BatteryMV, r.TemperatureC = "telemetry", mv, temp
		r.LPP = trimLPP(body)
		r.Sensors = polling.DecodeSensors(body)
		return r, true
	}
	if mv, stats, ok := parseStatus(body); ok {
		r.Method, r.BatteryMV, r.Stats = "status", &mv, stats
		return r, true
	}
	return Reading{}, false
}

// trimLPP drops the AES padding after the last record so the stored LPP is what the repeater sent.
func trimLPP(b []byte) []byte {
	end := len(b)
	for end > 0 && b[end-1] == 0 {
		end--
	}
	if end > 160 {
		end = 160 // the column's limit
	}
	return append([]byte{}, b[:end]...)
}

// parseStatus reads MeshCore's RepeaterStats (little-endian): batt_milli_volts, curr_tx_queue_len, noise_floor,
// last_rssi, n_packets_recv, n_packets_sent, total_air_time_secs, total_up_time_secs, n_sent_flood,
// n_sent_direct, n_recv_flood, n_recv_direct, err_events, last_snr (x4), n_direct_dups, n_flood_dups,
// total_rx_air_time_secs, n_recv_errors. Older firmware stops early; what is there is kept.
func parseStatus(b []byte) (int, polling.Stats, bool) {
	var s polling.Stats
	if len(b) < 2 {
		return 0, s, false
	}
	mv := int(binary.LittleEndian.Uint16(b))
	if mv < minBatteryMV || mv > maxBatteryMV {
		return 0, s, false
	}
	off := 2
	u16 := func() (int, bool) {
		if off+2 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint16(b[off:])
		off += 2
		return int(v), true
	}
	i16 := func() (int, bool) {
		v, ok := u16()
		return int(int16(v)), ok
	}
	u32 := func() (int64, bool) {
		if off+4 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(b[off:])
		off += 4
		return int64(v), true
	}
	setI := func(dst **int, f func() (int, bool)) bool {
		v, ok := f()
		if ok {
			*dst = &v
		}
		return ok
	}
	setL := func(dst **int64) bool {
		v, ok := u32()
		if ok {
			*dst = &v
		}
		return ok
	}
	_ = setI(&s.TxQueue, u16) && setI(&s.NoiseFloor, i16) && setI(&s.LastRSSI, i16) &&
		setL(&s.PacketsRecv) && setL(&s.PacketsSent) && setL(&s.TxAirSecs) && setL(&s.UptimeSecs) &&
		setL(&s.SentFlood) && setL(&s.SentDirect) && setL(&s.RecvFlood) && setL(&s.RecvDirect) &&
		setI(&s.ErrEvents, u16) && func() bool {
		v, ok := i16()
		if ok {
			snr := float64(v) / 4
			s.LastSNR = &snr
		}
		return ok
	}() && setI(&s.DirectDups, u16) && setI(&s.FloodDups, u16) && setL(&s.RxAirSecs) && setL(&s.RecvErrors)
	return mv, s, true
}
