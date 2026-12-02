// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package replies

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// FileKey is one entry of a key file: a JSON array of these.
type FileKey struct {
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
	// ObserverID is the public key of the observer the key belongs to; empty for a shared key.
	ObserverID string `json:"observer_id"`
}

// LoadFile reads a key file. A bad entry is skipped and counted; a file that cannot be read or parsed is an error.
func LoadFile(path string) (keys []Key, skipped int, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var entries []FileKey
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, 0, fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range entries {
		k, err := NewKey(e.PublicKey, e.PrivateKey, e.ObserverID)
		if err != nil {
			skipped++
			continue
		}
		keys = append(keys, k)
	}
	return keys, skipped, nil
}

// WatchFile loads path now and again every interval until ctx ends. A file that is missing or unreadable keeps
// the keys last loaded (logged once per failure streak); the keys in it replace the previous file's.
func (d *Decoder) WatchFile(ctx context.Context, path string, every time.Duration) {
	failing := false
	load := func() {
		keys, skipped, err := LoadFile(path)
		if err != nil {
			if !failing {
				msg := "reply key file unreadable; keeping the keys in force"
				if errors.Is(err, os.ErrNotExist) {
					msg = "reply key file not there yet; will retry"
				}
				d.log.Warn(msg, "component", "replies", "path", path, "error", err)
			}
			failing = true
			return
		}
		failing = false
		before := d.KeyCount()
		d.SetKeys(keys)
		if after := d.KeyCount(); after != before || skipped > 0 {
			d.log.Info("reply keys loaded", "component", "replies", "keys", after, "skipped", skipped)
		}
	}
	load()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			load()
		}
	}
}
