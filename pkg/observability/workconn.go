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

import (
	"fmt"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

// metricPhase is the metric bucket a work connection currently occupies. It
// moves monotonically pending → connecting → active → terminated and is always
// advanced under the entry's mu so counters change atomically with state.
type metricPhase uint8

const (
	metricPending metricPhase = iota
	metricConnecting
	metricActive
	metricTerminated
)

// workConnIDCounter provides a unique suffix for work connection ids.
var workConnIDCounter atomic.Uint64

func newWorkConnID() string {
	return fmt.Sprintf("wc-%d-%d", time.Now().UnixNano(), workConnIDCounter.Add(1))
}

// WorkConn is a handle used by the runtime to drive a single work connection's
// observed state. It is obtained from Registry.RegisterWorkConn.
type WorkConn struct {
	entry *workConnEntry
}

// ID returns the unique connection id.
func (w *WorkConn) ID() string { return w.entry.id }

// ProxyName returns the proxy this connection serves, if known.
func (w *WorkConn) ProxyName() string { return w.entry.proxyNameString() }

// SetProxyName records the proxy name (known only after the server handshake).
func (w *WorkConn) SetProxyName(name string) { w.entry.proxyName.Store(name) }

// State returns the current state.
func (w *WorkConn) State() WorkConnState { return w.entry.state.Current() }

// SetState transitions the work connection and records an optional error.
func (w *WorkConn) SetState(s WorkConnState, code ErrorCode, err error) bool {
	e := w.entry
	msg := SanitizeError(err)
	if code == ErrNone {
		code = ErrUnknown
	}
	if msg != "" {
		e.lastErrCode.Store(code)
		e.lastErr.Store(msg)
	}

	e.mu.Lock()
	prev, ok := e.state.Transition(s)
	if !ok {
		e.mu.Unlock()
		return false
	}
	if prev != s {
		e.applyMetric(s)
	}
	if s == WorkConnEstablished {
		storeTimeNano(&e.establishedAt, time.Now())
	}
	e.mu.Unlock()

	e.reg.emit(ScopeWorkConn, "state", StateEvent{
		ConnID:        e.id,
		ProxyName:     e.proxyNameString(),
		PreviousState: string(prev),
		CurrentState:  string(s),
		ErrorCode:     string(code),
		Error:         msg,
	})
	return true
}

// MeterConn wraps a net.Conn so that reads and writes are counted (per
// connection and aggregate) and a single Close marks the connection closed.
func (w *WorkConn) MeterConn(base net.Conn) net.Conn {
	return &meteredConn{Conn: base, e: w.entry}
}

// Close marks the connection closed exactly once. It is idempotent.
func (w *WorkConn) Close() { w.entry.markClosed() }

func (e *workConnEntry) proxyNameString() string {
	s, _ := e.proxyName.Load().(string)
	return s
}

func (e *workConnEntry) addSent(n uint64) {
	e.bytesSent.Add(n)
	e.reg.mc.addBytesSent(n)
}

func (e *workConnEntry) addRecv(n uint64) {
	e.bytesReceived.Add(n)
	e.reg.mc.addBytesReceived(n)
}

// applyMetric applies the counter deltas for a real (prev != next) state
// transition. It is called with e.mu held, so the metric bucket and the
// observed state can never diverge. Each bucket change happens at most once
// because the phase only moves forward.
func (e *workConnEntry) applyMetric(next WorkConnState) {
	switch next {
	case WorkConnConnecting:
		if e.metricPhase == metricPending {
			e.metricPhase = metricConnecting
			e.reg.mc.decPending()
			e.reg.mc.incConnecting()
		}
	case WorkConnEstablished:
		if e.metricPhase == metricConnecting {
			e.metricPhase = metricActive
			e.reg.mc.decConnecting()
			e.reg.mc.incActive()
		}
	case WorkConnFailed:
		switch e.metricPhase {
		case metricPending:
			e.metricPhase = metricTerminated
			e.reg.mc.decPending()
			e.reg.mc.incFailed()
		case metricConnecting:
			e.metricPhase = metricTerminated
			e.reg.mc.decConnecting()
			e.reg.mc.incFailed()
		case metricActive:
			// Established then failed: it did establish, so it counts as closed
			// (post-establishment termination) rather than a failed establish.
			e.metricPhase = metricTerminated
			e.reg.mc.decActive()
			e.reg.mc.incClosed()
		}
	case WorkConnClosed:
		switch e.metricPhase {
		case metricPending:
			e.metricPhase = metricTerminated
			e.reg.mc.decPending()
		case metricConnecting:
			e.metricPhase = metricTerminated
			e.reg.mc.decConnecting()
		case metricActive:
			e.metricPhase = metricTerminated
			e.reg.mc.decActive()
			e.reg.mc.incClosed()
		}
	}
}

// markClosed finalizes a work connection exactly once. It transitions to closed
// (unless already failed/closed), applies the terminal metric delta, and
// unregisters the connection (moving its snapshot into the bounded history).
func (e *workConnEntry) markClosed() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		storeTimeNano(&e.closedAt, time.Now())
		if cur := e.state.Current(); cur != WorkConnFailed && cur != WorkConnClosed {
			_, _ = e.state.Transition(WorkConnClosing)
			prev, _ := e.state.Transition(WorkConnClosed)
			if prev != WorkConnClosed {
				e.applyMetric(WorkConnClosed)
			}
		}
		e.reg.removeWorkConn(e)
		e.mu.Unlock()
	})
}

// removeWorkConn unregisters an entry and records it in the bounded history.
func (r *Registry) removeWorkConn(e *workConnEntry) {
	r.wcMu.Lock()
	if _, ok := r.workConns[e.id]; !ok {
		r.wcMu.Unlock()
		return
	}
	delete(r.workConns, e.id)
	snap := e.snapshot()
	r.wcHistory = append(r.wcHistory, snap)
	if len(r.wcHistory) > maxWorkConnHistory {
		r.wcHistory = r.wcHistory[len(r.wcHistory)-maxWorkConnHistory:]
	}
	r.wcMu.Unlock()
}

// meteredConn counts bytes on read/write and marks the connection closed on a
// single Close call.
type meteredConn struct {
	net.Conn
	e *workConnEntry
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.e.addRecv(uint64(n))
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.e.addSent(uint64(n))
	}
	return n, err
}

func (c *meteredConn) Close() error {
	c.e.markClosed()
	return c.Conn.Close()
}

func sortProxySnapshots(s []ProxySnapshot) {
	sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name })
}
