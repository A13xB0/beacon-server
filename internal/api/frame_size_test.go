// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"encoding/hex"
	"testing"

	"github.com/MeshCore-Beacon/beacon-server/internal/api"
	meshcore "github.com/meshcore-go/meshcore-go"
)

// FrameSize rebuilds the received length from the stored parts for every route shape: direct with no path,
// flood with a path, and transport flood with its four code bytes.
func TestFrameSize(t *testing.T) {
	for _, raw := range []string{
		"0E803FDEA7060079", // ACK, direct, no path
		"15262b5cc1990c8c6a135979deab078e5651368491bb177ff4b84e75f056069872d4dfc198a919a2d9e1f13c6d3c2a30edb661c7390ffb759fe0c638ec563d9609b9cfe04eb11fd59c2223", // GRP_TXT, flood
		"149840000080d98b1e78f81112caedcc84cb411f304701bcfdd85630f0e72b3fbce69d9e5ed1c2d43f426e29c24fa5096155e01a8d8b02d10a62f6e5e5e2c15cb02420dfca93b0efd3",     // GRP_TXT, transport flood
	} {
		frame, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := meshcore.PacketFromBytes(frame)
		if err != nil {
			t.Fatal(err)
		}
		if got := api.FrameSize(int16(p.RouteType()), len(p.Path), len(p.Payload)); got != len(frame) {
			t.Errorf("%s: FrameSize %d, frame is %d bytes", raw[:8], got, len(frame))
		}
	}
}
