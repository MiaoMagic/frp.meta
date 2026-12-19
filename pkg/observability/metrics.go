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
//
// Lifecycle semantics:
//
//	PendingConnections    - registered but not yet started connecting.
//	ConnectingConnections - currently establishing a connection.
//	ActiveConnections     - bidirectional data connection established.
//	TotalConnections      - cumulative successfully established connections.
//	FailedConnections     - cumulative connections that failed to establish.
//	ClosedConnections     - cumulative connections closed after establishing.
//
// Pending and Connecting are never counted as Active. Each connection
// contributes to at most one live bucket at a time and each cumulative counter
// is incremented at most once per connection.
type RuntimeMetrics struct {
	PendingConnections    uint64 `json:"pending_connections"`
	ConnectingConnections uint64 `json:"connecting_connections"`
	ActiveConnections     uint64 `json:"active_connections"`

	TotalConnections  uint64 `json:"total_connections"`
	FailedConnections uint64 `json:"failed_connections"`
	ClosedConnections uint64 `json:"closed_connections"`

	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`

	ReconnectCount uint64 `json:"reconnect_count"`
}

// metricCounters holds the atomic backing store. Live buckets (pending,
// connecting, active) are int64 internally so they can be decremented; they
// never go negative because each connection moves monotonically through the
// buckets and every live-bucket increment is paired with exactly one decrement.
type metricCounters struct {
	pendingConnections    atomic.Int64
	connectingConnections atomic.Int64
	activeConnections     atomic.Int64

	totalConnections  atomic.Uint64
	failedConnections atomic.Uint64
	closedConnections atomic.Uint64

	bytesSent     atomic.Uint64
	bytesReceived atomic.Uint64

	reconnectCount atomic.Uint64
}

func (m *metricCounters) snapshot() RuntimeMetrics {
	return RuntimeMetrics{
		PendingConnections:    uint64(m.pendingConnections.Load()),
		ConnectingConnections: uint64(m.connectingConnections.Load()),
		ActiveConnections:     uint64(m.activeConnections.Load()),
		TotalConnections:      m.totalConnections.Load(),
		FailedConnections:     m.failedConnections.Load(),
		ClosedConnections:     m.closedConnections.Load(),
		BytesSent:             m.bytesSent.Load(),
		BytesReceived:         m.bytesReceived.Load(),
		ReconnectCount:        m.reconnectCount.Load(),
	}
}

func (m *metricCounters) incPending()    { m.pendingConnections.Add(1) }
func (m *metricCounters) decPending()    { m.pendingConnections.Add(-1) }
func (m *metricCounters) incConnecting() { m.connectingConnections.Add(1) }
func (m *metricCounters) decConnecting() { m.connectingConnections.Add(-1) }

// incActive marks a connection as established: it becomes active and counts
// toward the cumulative established total.
func (m *metricCounters) incActive() {
	m.activeConnections.Add(1)
	m.totalConnections.Add(1)
}

func (m *metricCounters) decActive() { m.activeConnections.Add(-1) }
func (m *metricCounters) incFailed() { m.failedConnections.Add(1) }
func (m *metricCounters) incClosed() { m.closedConnections.Add(1) }
func (m *metricCounters) incReconnect() uint64 {
	return m.reconnectCount.Add(1)
}

func (m *metricCounters) addBytesSent(n uint64)     { m.bytesSent.Add(n) }
func (m *metricCounters) addBytesReceived(n uint64) { m.bytesReceived.Add(n) }
