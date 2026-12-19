// Copyright 2026 The frp.meta Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package observability

import "sync/atomic"

// RuntimeMetrics is a point-in-time copy of the runtime counters. All counters
// are unsigned and wrap modulo 2^64 on overflow (documented, deterministic
// behavior).
type RuntimeMetrics struct {
	ActiveConnections uint64 `json:"active_connections"`
	TotalConnections  uint64 `json:"total_connections"`

	FailedConnections uint64 `json:"failed_connections"`
	ClosedConnections uint64 `json:"closed_connections"`

	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`

	ReconnectCount uint64 `json:"reconnect_count"`
}

// metricCounters holds the atomic backing store. ActiveConnections is an int64
// internally so it can be decremented; it never goes negative because a work
// connection is registered before it can be closed.
type metricCounters struct {
	activeConnections atomic.Int64
	totalConnections  atomic.Uint64
	failedConnections atomic.Uint64
	closedConnections atomic.Uint64
	bytesSent         atomic.Uint64
	bytesReceived     atomic.Uint64
	reconnectCount    atomic.Uint64
}

func (m *metricCounters) snapshot() RuntimeMetrics {
	return RuntimeMetrics{
		ActiveConnections: uint64(m.activeConnections.Load()),
		TotalConnections:  m.totalConnections.Load(),
		FailedConnections: m.failedConnections.Load(),
		ClosedConnections: m.closedConnections.Load(),
		BytesSent:         m.bytesSent.Load(),
		BytesReceived:     m.bytesReceived.Load(),
		ReconnectCount:    m.reconnectCount.Load(),
	}
}

func (m *metricCounters) incActive() {
	m.activeConnections.Add(1)
	m.totalConnections.Add(1)
}

func (m *metricCounters) decActive() {
	m.activeConnections.Add(-1)
}

func (m *metricCounters) incFailed() { m.failedConnections.Add(1) }
func (m *metricCounters) incClosed() { m.closedConnections.Add(1) }
func (m *metricCounters) incReconnect() uint64 {
	return m.reconnectCount.Add(1)
}

func (m *metricCounters) addBytesSent(n uint64)     { m.bytesSent.Add(n) }
func (m *metricCounters) addBytesReceived(n uint64) { m.bytesReceived.Add(n) }
