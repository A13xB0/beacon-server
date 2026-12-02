// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package replies

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	meshcore "github.com/meshcore-go/meshcore-go"
)

var now = time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)

type fakeStore struct {
	cands    [][]byte
	claimant []byte
	stored   []Reading
}

func (f *fakeStore) ReplyCandidates(context.Context) ([][]byte, error) { return f.cands, nil }
func (f *fakeStore) ReplyRequester(_ context.Context, _ []byte, since time.Time) ([]byte, error) {
	if !since.Equal(now.Add(-ClaimWindow)) {
		panic("claim window")
	}
	return f.claimant, nil
}
func (f *fakeStore) InsertReplyReading(_ context.Context, r Reading) (bool, error) {
	f.stored = append(f.stored, r)
	return true, nil
}

func identity(t *testing.T) (seed, pub []byte) {
	t.Helper()
	seed = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		t.Fatal(err)
	}
	return seed, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// reply builds the RESPONSE payload a repeater (rSeed) sends to key pub, as the firmware does.
func reply(t *testing.T, rSeed, rPub, toPub, plain []byte) []byte {
	t.Helper()
	secret, err := meshcore.DeriveSharedSecret(rSeed, toPub)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := meshcore.EncryptThenMAC(secret, plain)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{toPub[0], rPub[0]}, enc...)
}

func tagged(at time.Time, body []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(at.Unix()))
	return append(b, body...)
}

func statusBody() []byte {
	b := binary.LittleEndian.AppendUint16(nil, 4012)        // battery
	b = binary.LittleEndian.AppendUint16(b, 1)              // tx queue
	b = binary.LittleEndian.AppendUint16(b, uint16(0xff8c)) // noise floor -116
	b = binary.LittleEndian.AppendUint16(b, uint16(0xffa8)) // last rssi -88
	for _, v := range []uint32{100, 50, 7, 788089, 10, 20, 30, 40} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	b = binary.LittleEndian.AppendUint16(b, 2)              // err events
	b = binary.LittleEndian.AppendUint16(b, uint16(0xffe2)) // last snr x4 = -30 -> -7.5
	b = binary.LittleEndian.AppendUint16(b, 3)
	b = binary.LittleEndian.AppendUint16(b, 4)
	b = binary.LittleEndian.AppendUint32(b, 9)
	return binary.LittleEndian.AppendUint32(b, 5)
}

func TestParseStatus(t *testing.T) {
	r, ok := Parse(tagged(now.Add(-time.Minute), statusBody()), now)
	if !ok || r.Method != "status" || *r.BatteryMV != 4012 {
		t.Fatalf("ok %v %+v", ok, r)
	}
	s := r.Stats
	if *s.TxQueue != 1 || *s.NoiseFloor != -116 || *s.LastRSSI != -88 || *s.PacketsRecv != 100 || *s.UptimeSecs != 788089 ||
		*s.RecvDirect != 40 || *s.ErrEvents != 2 || *s.LastSNR != -7.5 || *s.DirectDups != 3 || *s.FloodDups != 4 ||
		*s.RxAirSecs != 9 || *s.RecvErrors != 5 {
		t.Errorf("stats %+v", s)
	}
	if !r.SampledAt.Equal(now.Add(-time.Minute)) {
		t.Errorf("sampled %v", r.SampledAt)
	}
	// Older firmware stops after the first fields.
	r, ok = Parse(tagged(now, statusBody()[:8]), now)
	if !ok || r.Stats.LastRSSI == nil || r.Stats.PacketsRecv != nil {
		t.Errorf("short status: ok %v %+v", ok, r.Stats)
	}
}

func TestParseTelemetry(t *testing.T) {
	// channel 1 voltage 4.20 V (420 x 10 mV), channel 1 temperature 21.5 C, then AES padding.
	body := []byte{1, 116, 0x01, 0xa4, 1, 103, 0x00, 0xd7, 0, 0, 0, 0}
	r, ok := Parse(tagged(now, body), now)
	if !ok || r.Method != "telemetry" || *r.BatteryMV != 4200 || *r.TemperatureC != 21.5 {
		t.Fatalf("ok %v %+v", ok, r)
	}
	if !bytes.Equal(r.LPP, body[:8]) {
		t.Errorf("lpp %x", r.LPP)
	}
}

func TestParseRejects(t *testing.T) {
	for name, plain := range map[string][]byte{
		"old tag":     tagged(now.Add(-3*time.Hour), statusBody()),
		"future tag":  tagged(now.Add(10*time.Minute), statusBody()),
		"not a time":  append([]byte{1, 0, 0, 0}, statusBody()...),
		"login reply": tagged(now, []byte{0, 0, 0, 0, 0, 0, 0, 0}),
		"short":       {1, 2},
	} {
		if _, ok := Parse(plain, now); ok {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestDecoder(t *testing.T) {
	rSeed, rPub := identity(t)
	kSeed, kPub := identity(t)
	_, other := identity(t)
	decoy := append([]byte{rPub[0]}, bytes.Repeat([]byte{0x42}, 31)...) // same 1-byte hash, not the sender
	claimant := bytes.Repeat([]byte{0xcc}, 32)
	owner := bytes.Repeat([]byte{0xdd}, 32)
	payload := reply(t, rSeed, rPub, kPub, tagged(now, statusBody()))
	hash := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := func() time.Time { return now }

	shared := Key{Public: kPub, Seed: kSeed}
	for _, tc := range []struct {
		name     string
		key      Key
		claimant []byte
		want     []byte
	}{
		{"shared key, claimed", shared, claimant, claimant},
		{"shared key, unclaimed", shared, nil, kPub},
		{"observer's own key", Key{Public: kPub, Seed: kSeed, Owner: owner}, claimant, owner},
	} {
		st := &fakeStore{cands: [][]byte{decoy, rPub, other}, claimant: tc.claimant}
		d := New(st, []Key{tc.key}, log, clock)
		d.HandleResponse(context.Background(), hash, payload)
		if len(st.stored) != 1 {
			t.Fatalf("%s: stored %d", tc.name, len(st.stored))
		}
		r := st.stored[0]
		if !bytes.Equal(r.Target, rPub) || !bytes.Equal(r.Requester, tc.want) || !bytes.Equal(r.PacketHash, hash) ||
			r.Method != "status" || !r.ReceivedAt.Equal(now) || d.Decoded() != 1 {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}

	// A reply to a key the server does not hold, or from an unknown repeater, is left alone.
	st := &fakeStore{cands: [][]byte{rPub}}
	_, otherKey := identity(t)
	New(st, []Key{shared}, log, clock).HandleResponse(context.Background(), hash, reply(t, rSeed, rPub, otherKey, tagged(now, statusBody())))
	New(&fakeStore{cands: [][]byte{other}}, []Key{shared}, log, clock).HandleResponse(context.Background(), hash, payload)
	if len(st.stored) != 0 {
		t.Errorf("stored %d", len(st.stored))
	}
}

func TestKeys(t *testing.T) {
	seed, pub := identity(t)
	k, err := NewKey(hex.EncodeToString(pub), hex.EncodeToString(seed), "")
	if err != nil || !bytes.Equal(k.Public, pub) || k.Owner != nil {
		t.Fatalf("%v %+v", err, k)
	}
	_, otherPub := identity(t)
	if _, err := NewKey(hex.EncodeToString(otherPub), hex.EncodeToString(seed), ""); err == nil {
		t.Error("mismatched public key accepted")
	}
	if _, err := NewKey("", "abcd", ""); err == nil {
		t.Error("short private key accepted")
	}

	path := filepath.Join(t.TempDir(), "keys.json")
	body := `[{"public_key":"` + hex.EncodeToString(pub) + `","private_key":"` + hex.EncodeToString(seed) +
		`","observer_id":"` + hex.EncodeToString(otherPub) + `"},{"private_key":"zz"}]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, skipped, err := LoadFile(path)
	if err != nil || len(keys) != 1 || skipped != 1 || !bytes.Equal(keys[0].Owner, otherPub) {
		t.Fatalf("keys %d skipped %d err %v", len(keys), skipped, err)
	}

	// File keys add to the configured ones; a key in both counts once.
	d := New(&fakeStore{}, []Key{k}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	d.SetKeys(keys)
	if d.KeyCount() != 1 {
		t.Errorf("key count %d", d.KeyCount())
	}
	s2, p2 := identity(t)
	d.SetKeys([]Key{{Public: p2, Seed: s2}})
	if d.KeyCount() != 2 {
		t.Errorf("key count %d", d.KeyCount())
	}
}
