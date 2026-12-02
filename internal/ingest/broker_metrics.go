// Copyright 2026 Beacon Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingest

import (
	"strings"
	"time"

	"github.com/MeshCore-Beacon/beacon-server/internal/metrics"
)

// brokerEvent counts a connect or disconnect of this worker's broker and records when it happened.
func (w *Worker) brokerEvent(event string) {
	switch event {
	case "connect":
		metrics.BrokerConnects.WithLabelValues(w.cfg.BrokerName).Inc()
	case "disconnect":
		metrics.BrokerDisconnects.WithLabelValues(w.cfg.BrokerName).Inc()
	}
	metrics.BrokerLastEvent.WithLabelValues(w.cfg.BrokerName, event).Set(float64(time.Now().Unix()))
}

// countMessage counts one message from this worker's broker by kind, before the queue can drop it, so the
// counters say what the broker sent rather than what was processed.
func (w *Worker) countMessage(topic string) {
	kind := messageKind(topic)
	metrics.BrokerMessages.WithLabelValues(w.cfg.BrokerName, kind).Inc()
	if kind == "packets" {
		metrics.BrokerLastEvent.WithLabelValues(w.cfg.BrokerName, "packet").Set(float64(time.Now().Unix()))
	}
}

// messageKind is the topic's last segment when it is one ingest handles (meshcore/{IATA}/{pubkey}/packets,
// status, neighbors, polling, telemetry or battery), else "other", so a client cannot grow the label set.
func messageKind(topic string) string {
	switch k := topic[strings.LastIndexByte(topic, '/')+1:]; k {
	case "packets", "status", "neighbors", "polling", "telemetry", "battery":
		return k
	}
	return "other"
}
