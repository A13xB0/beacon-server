// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"testing"

	"github.com/MeshCore-Beacon/beacon-server/internal/metrics"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMessageKind(t *testing.T) {
	for topic, want := range map[string]string{
		"meshcore/EDI/ab/packets": "packets", "meshcore/EDI/ab/status": "status", "meshcore/EDI/ab/internal": "other",
		"meshcore/EDI/ab/neighbors": "neighbors", "meshcore/EDI/ab/polling": "polling", "meshcore/EDI/ab/telemetry": "telemetry",
		"meshcore/EDI/ab/battery":                 "battery",
		"meshcore/EDI/ab/whatever-a-client-sends": "other", "packets": "packets", "": "other",
	} {
		if got := messageKind(topic); got != want {
			t.Errorf("messageKind(%q) = %q, want %q", topic, got, want)
		}
	}
}

func TestBrokerCounters(t *testing.T) {
	w := &Worker{cfg: Config{BrokerName: "metrics-test"}}
	w.brokerEvent("connect")
	w.brokerEvent("disconnect")
	w.brokerEvent("connect")
	w.countMessage("meshcore/EDI/ab/packets")
	w.countMessage("meshcore/EDI/ab/packets")
	w.countMessage("meshcore/EDI/ab/status")
	for name, got := range map[string]float64{
		"connects":    testutil.ToFloat64(metrics.BrokerConnects.WithLabelValues("metrics-test")),
		"disconnects": testutil.ToFloat64(metrics.BrokerDisconnects.WithLabelValues("metrics-test")),
		"packets":     testutil.ToFloat64(metrics.BrokerMessages.WithLabelValues("metrics-test", "packets")),
		"status":      testutil.ToFloat64(metrics.BrokerMessages.WithLabelValues("metrics-test", "status")),
	} {
		want := map[string]float64{"connects": 2, "disconnects": 1, "packets": 2, "status": 1}[name]
		if got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if testutil.ToFloat64(metrics.BrokerLastEvent.WithLabelValues("metrics-test", "packet")) == 0 {
		t.Error("last packet time not set")
	}
}
