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
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestStateMachineValidTransitions(t *testing.T) {
	m := NewStateMachine(ClientCreated, clientTransitions)

	path := []ClientState{ClientStarting, ClientConnecting, ClientAuthenticating, ClientOnline}
	for _, s := range path {
		prev, ok := m.Transition(s)
		if !ok {
			t.Fatalf("transition to %q rejected", s)
		}
		if prev != prevState(path, s) {
			t.Fatalf("prev = %q, want %q", prev, prevState(path, s))
		}
	}
	if m.Current() != ClientOnline {
		t.Fatalf("current = %q, want online", m.Current())
	}
}

func prevState(path []ClientState, s ClientState) ClientState {
	for i, v := range path {
		if v == s {
			if i == 0 {
				return ClientCreated
			}
			return path[i-1]
		}
	}
	return ""
}

func TestStateMachineRejectsInvalidTransitions(t *testing.T) {
	m := NewStateMachine(ClientCreated, clientTransitions)

	// created cannot jump directly to online.
	if _, ok := m.Transition(ClientOnline); ok {
		t.Fatal("created -> online must be rejected")
	}
	if m.Current() != ClientCreated {
		t.Fatalf("state changed after invalid transition: %q", m.Current())
	}
}

func TestStateMachineTerminalStates(t *testing.T) {
	m := NewStateMachine(ClientCreated, clientTransitions)
	for _, s := range []ClientState{ClientStarting, ClientConnecting, ClientAuthenticating, ClientOnline, ClientClosing, ClientClosed} {
		if _, ok := m.Transition(s); !ok {
			t.Fatalf("expected %q to be reachable", s)
		}
	}
	if !m.IsTerminal() {
		t.Fatal("closed should be terminal")
	}
	// Terminal state cannot re-enter online.
	if _, ok := m.Transition(ClientOnline); ok {
		t.Fatal("closed -> online must be rejected")
	}
}

func TestStateMachineSameStateNoOp(t *testing.T) {
	m := NewStateMachine(ClientCreated, clientTransitions)
	prev, ok := m.Transition(ClientCreated)
	if !ok || prev != ClientCreated {
		t.Fatalf("re-entering same state should be ok; got prev=%q ok=%v", prev, ok)
	}
}

func TestClientLifecycleAndSnapshot(t *testing.T) {
	r := NewRegistry("client-1")
	if r.ClientState() != ClientCreated {
		t.Fatalf("initial state = %q", r.ClientState())
	}

	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	r.SetClientState(ClientAuthenticating)
	r.SetClientOnline("run-123")

	snap := r.ClientSnapshot()
	if snap.State != ClientOnline {
		t.Fatalf("state = %q", snap.State)
	}
	if !snap.Connected {
		t.Fatal("connected should be true")
	}
	if snap.RunID != "run-123" {
		t.Fatalf("runID = %q", snap.RunID)
	}
	if snap.LastConnectAt.IsZero() {
		t.Fatal("last connect should be set")
	}
	if snap.ReconnectCount != 0 {
		t.Fatalf("reconnect = %d", snap.ReconnectCount)
	}

	// Reconnect path.
	r.SetClientState(ClientReconnecting)
	if n := r.IncReconnect(); n != 1 {
		t.Fatalf("reconnect count = %d", n)
	}
	if snap = r.ClientSnapshot(); snap.Connected {
		t.Fatal("connected should be false after reconnect")
	}
	if snap.ReconnectCount != 1 {
		t.Fatalf("reconnect = %d", snap.ReconnectCount)
	}
	if snap.LastDisconnect.IsZero() {
		t.Fatal("last disconnect should be set")
	}

	// Close.
	r.SetClientState(ClientClosing)
	r.SetClientState(ClientClosed)
	if snap = r.ClientSnapshot(); snap.Connected {
		t.Fatal("connected should be false after close")
	}
	// Terminal state cannot re-enter online.
	if r.SetClientState(ClientOnline) {
		t.Fatal("closed -> online must be rejected")
	}
}

func TestClientErrorSanitized(t *testing.T) {
	r := NewRegistry("c")
	r.SetClientStateError(ClientFailed, ErrAuthentication, errors.New("token=supersecretvalue login failed"))
	snap := r.ClientSnapshot()
	if snap.LastErrorCode != ErrAuthentication {
		t.Fatalf("code = %q", snap.LastErrorCode)
	}
	if snap.LastError == "" {
		t.Fatal("expected sanitized error")
	}
	if snap.LastError == "token=supersecretvalue login failed" {
		t.Fatal("secret was not redacted")
	}
	if len(snap.LastError) > maxErrorLen+3 {
		t.Fatalf("error too long: %d", len(snap.LastError))
	}
}

func TestProxyLifecycle(t *testing.T) {
	r := NewRegistry("c")
	if !r.RegisterProxy("web", "tcp") {
		t.Fatal("register failed")
	}
	if r.RegisterProxy("web", "tcp") {
		t.Fatal("duplicate register should fail")
	}

	// pending -> registering -> registered -> active.
	for _, s := range []ProxyState{ProxyRegistering, ProxyRegistered, ProxyActive} {
		if !r.SetProxyState("web", s) {
			t.Fatalf("transition to %q rejected", s)
		}
	}

	snap, ok := r.ProxySnapshot("web")
	if !ok {
		t.Fatal("proxy snapshot missing")
	}
	if snap.State != ProxyActive || !snap.Registered || !snap.Active {
		t.Fatalf("unexpected proxy snapshot: %+v", snap)
	}
	if snap.LastRegisterAt.IsZero() || snap.LastActiveAt.IsZero() {
		t.Fatal("timestamps not set")
	}

	// Health failure -> unavailable (deregistered).
	r.SetProxyState("web", ProxyUnavailable)
	if snap, _ = r.ProxySnapshot("web"); snap.Registered || snap.Active {
		t.Fatalf("unavailable should clear registered/active: %+v", snap)
	}
}

func TestProxyInvalidTransitionRejected(t *testing.T) {
	r := NewRegistry("c")
	r.RegisterProxy("web", "tcp")
	// pending cannot jump to active.
	if r.SetProxyState("web", ProxyActive) {
		t.Fatal("pending -> active must be rejected")
	}
	snap, _ := r.ProxySnapshot("web")
	if snap.State != ProxyPending {
		t.Fatalf("state = %q", snap.State)
	}
}

func TestWorkConnLifecycleAndMetrics(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	id := wc.ID()
	if id == "" {
		t.Fatal("empty id")
	}

	// Registered only -> pending, not active.
	m := r.Metrics()
	if m.PendingConnections != 1 || m.ActiveConnections != 0 || m.TotalConnections != 0 {
		t.Fatalf("pending/active/total = %d/%d/%d", m.PendingConnections, m.ActiveConnections, m.TotalConnections)
	}

	wc.SetProxyName("web")
	if !wc.SetState(WorkConnConnecting, ErrNone, nil) {
		t.Fatal("connecting rejected")
	}
	m = r.Metrics()
	if m.PendingConnections != 0 || m.ConnectingConnections != 1 || m.ActiveConnections != 0 {
		t.Fatalf("pending/connecting/active = %d/%d/%d", m.PendingConnections, m.ConnectingConnections, m.ActiveConnections)
	}

	if !wc.SetState(WorkConnEstablished, ErrNone, nil) {
		t.Fatal("established rejected")
	}
	m = r.Metrics()
	if m.ConnectingConnections != 0 || m.ActiveConnections != 1 || m.TotalConnections != 1 {
		t.Fatalf("connecting/active/total = %d/%d/%d", m.ConnectingConnections, m.ActiveConnections, m.TotalConnections)
	}

	// Simulate data transfer through the metered conn.
	base := &countingBaseConn{}
	mc := wc.MeterConn(base)
	_, _ = mc.Write(make([]byte, 100))
	_, _ = mc.Read(make([]byte, 50))

	snap, ok := r.WorkConnSnapshot(id)
	if !ok {
		t.Fatal("work conn snapshot missing")
	}
	if snap.State != WorkConnEstablished || snap.ProxyName != "web" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.BytesSent != 100 || snap.BytesReceived != 50 {
		t.Fatalf("bytes = %d/%d", snap.BytesSent, snap.BytesReceived)
	}

	// Close marks closed, decrements active, records history.
	_ = mc.Close()
	m = r.Metrics()
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d, want 0", m.ActiveConnections)
	}
	if m.ClosedConnections != 1 {
		t.Fatalf("closed = %d", m.ClosedConnections)
	}
	if m.BytesSent != 100 || m.BytesReceived != 50 {
		t.Fatalf("aggregate bytes = %d/%d", m.BytesSent, m.BytesReceived)
	}

	// History still holds the closed snapshot.
	if snap, ok = r.WorkConnSnapshot(id); !ok || snap.State != WorkConnClosed {
		t.Fatalf("history snapshot: ok=%v snap=%+v", ok, snap)
	}
	if len(r.WorkConnSnapshots()) != 0 {
		t.Fatal("active work conns should be empty after close")
	}
}

func TestWorkConnFailedNotDoubleCounted(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.SetState(WorkConnFailed, ErrAuthentication, errors.New("auth failed"))
	wc.Close()

	m := r.Metrics()
	if m.FailedConnections != 1 {
		t.Fatalf("failed = %d", m.FailedConnections)
	}
	if m.ClosedConnections != 0 {
		t.Fatalf("closed should not be incremented for failed conn: %d", m.ClosedConnections)
	}
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d", m.ActiveConnections)
	}
	if m.PendingConnections != 0 || m.ConnectingConnections != 0 {
		t.Fatalf("pending/connecting = %d/%d", m.PendingConnections, m.ConnectingConnections)
	}
	if m.TotalConnections != 0 {
		t.Fatalf("total = %d", m.TotalConnections)
	}
}

// countingBaseConn is a minimal net.Conn for meteredConn tests.
type countingBaseConn struct{}

func (c *countingBaseConn) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}
func (c *countingBaseConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *countingBaseConn) Close() error                { return nil }
func (c *countingBaseConn) LocalAddr() net.Addr         { return nil }
func (c *countingBaseConn) RemoteAddr() net.Addr        { return nil }
func (c *countingBaseConn) SetDeadline(time.Time) error { return nil }
func (c *countingBaseConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *countingBaseConn) SetWriteDeadline(time.Time) error { return nil }

func TestEventSequenceMonotonic(t *testing.T) {
	r := NewRegistry("c")
	obs := &collectObserver{}
	r.SubscribeWithBuffer(obs, 1024)

	// Drive several transitions.
	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	r.SetClientState(ClientAuthenticating)
	r.SetClientOnline("r")

	events := waitForEvents(t, obs, 4)
	for i := 1; i < len(events); i++ {
		if events[i].Sequence <= events[i-1].Sequence {
			t.Fatalf("sequence not monotonic: %d <= %d", events[i].Sequence, events[i-1].Sequence)
		}
	}
	if events[len(events)-1].CurrentState != string(ClientOnline) {
		t.Fatalf("last event state = %q", events[len(events)-1].CurrentState)
	}
}

type collectObserver struct {
	mu     sync.Mutex
	events []StateEvent
}

func (o *collectObserver) OnEvent(e StateEvent) {
	o.mu.Lock()
	o.events = append(o.events, e)
	o.mu.Unlock()
}

func (o *collectObserver) snapshot() []StateEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]StateEvent, len(o.events))
	copy(out, o.events)
	return out
}

// waitForEvents waits until the observer has collected at least n events.
func waitForEvents(t *testing.T, o *collectObserver, n int) []StateEvent {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if evs := o.snapshot(); len(evs) >= n {
			return evs
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d events, got %d", n, len(o.snapshot()))
	return nil
}

func TestObserverCloseStopsDelivery(t *testing.T) {
	r := NewRegistry("c")
	obs := &collectObserver{}
	sub := r.SubscribeWithBuffer(obs, 64)
	if r.SubscriberCount() != 1 {
		t.Fatalf("subscribers = %d", r.SubscriberCount())
	}
	sub.Close()
	sub.Wait()
	if r.SubscriberCount() != 0 {
		t.Fatalf("subscribers after close = %d", r.SubscriberCount())
	}
	before := len(obs.snapshot())
	// Publishing after close must not deliver.
	r.SetClientState(ClientStarting)
	sub.Wait()
	if after := len(obs.snapshot()); after != before {
		t.Fatalf("events delivered after close: %d -> %d", before, after)
	}
}

func TestObserverPanicDoesNotCrash(t *testing.T) {
	r := NewRegistry("c")
	sub := r.SubscribeWithBuffer(&panicObserver{}, 64).(*subscriber)
	// These must not panic the test process.
	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	time.Sleep(50 * time.Millisecond)
	sub.Close()
}

type panicObserver struct{}

func (panicObserver) OnEvent(StateEvent) { panic("boom") }

func TestQueueOverflowDetectable(t *testing.T) {
	r := NewRegistry("c")
	// Buffer of 1 and a slow observer -> overflow.
	sub := r.SubscribeWithBuffer(&slowObserver{}, 1).(*subscriber)
	// Transition into a repeatable state, then publish many same-state events.
	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	for i := 0; i < 200; i++ {
		r.SetClientState(ClientConnecting)
	}
	time.Sleep(100 * time.Millisecond)
	if sub.DroppedEvents() == 0 {
		t.Fatal("expected dropped events with a tiny queue")
	}
	sub.Close()
}

type slowObserver struct{}

func (slowObserver) OnEvent(StateEvent) { time.Sleep(time.Millisecond) }

func TestMultiClientIsolation(t *testing.T) {
	a := NewRegistry("a")
	b := NewRegistry("b")

	a.RegisterProxy("pa", "tcp")
	a.SetClientState(ClientStarting)

	// b must not see a's proxies or state.
	if _, ok := b.ProxySnapshot("pa"); ok {
		t.Fatal("b saw a's proxy")
	}
	if b.ClientState() != ClientCreated {
		t.Fatalf("b state = %q", b.ClientState())
	}
	if a.ClientState() != ClientStarting {
		t.Fatalf("a state = %q", a.ClientState())
	}
}

func TestConcurrentUpdatesNoRace(t *testing.T) {
	r := NewRegistry("c")
	r.RegisterProxy("web", "tcp")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				r.SetClientState(ClientStarting)
				r.SetClientState(ClientConnecting)
				r.SetProxyState("web", ProxyRegistering)
				wc := r.RegisterWorkConn()
				wc.SetState(WorkConnConnecting, ErrNone, nil)
				wc.SetState(WorkConnEstablished, ErrNone, nil)
				wc.Close()
				_ = r.Snapshot()
			}
		}()
	}
	wg.Wait()

	m := r.Metrics()
	if m.TotalConnections != 8*200 {
		t.Fatalf("total = %d, want %d", m.TotalConnections, 8*200)
	}
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d, want 0", m.ActiveConnections)
	}
}

func TestSnapshotIndependence(t *testing.T) {
	r := NewRegistry("c")
	r.RegisterProxy("web", "tcp")
	r.SetProxyState("web", ProxyRegistering)
	s1 := r.Snapshot()

	// Mutate the snapshot copy; the registry must be unaffected.
	s1.Proxies[0].State = ProxyClosed
	s1.Proxies = nil

	s2 := r.Snapshot()
	if len(s2.Proxies) != 1 {
		t.Fatalf("proxies = %d", len(s2.Proxies))
	}
	if s2.Proxies[0].State != ProxyRegistering {
		t.Fatalf("registry state mutated by snapshot copy: %q", s2.Proxies[0].State)
	}
}

func TestWorkConnIDUnique(t *testing.T) {
	r := NewRegistry("c")
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := r.RegisterWorkConn().ID()
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestMetricOverflowExplicit(t *testing.T) {
	var c metricCounters
	c.bytesSent.Store(^uint64(0))
	c.addBytesSent(1)
	if c.bytesSent.Load() != 0 {
		t.Fatalf("uint64 should wrap to 0, got %d", c.bytesSent.Load())
	}
}

func TestClassifyErrorNil(t *testing.T) {
	if ClassifyError(nil) != ErrNone {
		t.Fatal("nil error should classify as none")
	}
	if SanitizeError(nil) != "" {
		t.Fatal("nil error should sanitize to empty")
	}
}
