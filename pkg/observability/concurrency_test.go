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
	"sync"
	"testing"
	"time"
)

// channelObserver delivers events to a buffered channel. It never blocks the
// dispatch goroutine when the buffer is full.
type channelObserver struct {
	ch chan StateEvent
}

func (o *channelObserver) OnEvent(e StateEvent) {
	select {
	case o.ch <- e:
	default:
	}
}

// blockingObserver blocks inside OnEvent until released, used to hold a
// callback open deterministically.
type blockingObserver struct {
	started   chan struct{}
	release   chan struct{}
	exited    chan struct{}
	startOnce sync.Once
	exitOnce  sync.Once
}

func (o *blockingObserver) OnEvent(StateEvent) {
	o.startOnce.Do(func() { close(o.started) })
	<-o.release
	o.exitOnce.Do(func() { close(o.exited) })
}

// selfCloseObserver calls Close on its own subscription from inside OnEvent.
type selfCloseObserver struct {
	sub     Subscription
	entered chan struct{}
	release chan struct{}
	exited  chan struct{}
}

func (o *selfCloseObserver) OnEvent(StateEvent) {
	close(o.entered)
	o.sub.Close()
	<-o.release
	close(o.exited)
}

// --- F001: Observer.Close lifecycle ---

func TestObserverCloseNoActiveCallback(t *testing.T) {
	r := NewRegistry("c")
	obs := &channelObserver{ch: make(chan StateEvent, 16)}
	sub := r.SubscribeWithBuffer(obs, 16)

	r.SetClientState(ClientStarting)
	select {
	case <-obs.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("event not delivered")
	}

	// No callback in flight: Wait must return promptly.
	sub.Close()
	done := make(chan struct{})
	go func() { sub.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return after Close with no active callback")
	}
	if r.SubscriberCount() != 0 {
		t.Fatalf("subscribers = %d after close", r.SubscriberCount())
	}
}

func TestObserverCloseWithBlockedCallback(t *testing.T) {
	r := NewRegistry("c")
	obs := &blockingObserver{
		started: make(chan struct{}),
		release: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	sub := r.SubscribeWithBuffer(obs, 8)

	r.SetClientState(ClientStarting)
	select {
	case <-obs.started:
	case <-time.After(2 * time.Second):
		t.Fatal("callback never started")
	}

	// Close must return immediately even though the callback is blocked.
	closed := make(chan struct{})
	go func() { sub.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close blocked on an in-flight callback")
	}

	// The callback is still running. Release it; it must be allowed to finish.
	close(obs.release)
	select {
	case <-obs.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight callback was not allowed to finish")
	}

	// After the callback finishes, the dispatch goroutine exits and Wait returns.
	waitDone := make(chan struct{})
	go func() { sub.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return after callback finished")
	}
}

func TestObserverCloseFromCallback(t *testing.T) {
	r := NewRegistry("c")
	obs := &selfCloseObserver{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		exited:  make(chan struct{}),
	}
	sub := r.SubscribeWithBuffer(obs, 8)
	obs.sub = sub

	r.SetClientState(ClientStarting)
	select {
	case <-obs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("callback never started")
	}

	// The callback has called sub.Close() and is blocked on release. This must
	// not deadlock (Close cannot wait for its own goroutine).
	close(obs.release)
	select {
	case <-obs.exited:
	case <-time.After(2 * time.Second):
		t.Fatal("self-closing callback deadlocked or never finished")
	}

	waitDone := make(chan struct{})
	go func() { sub.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return after self-close")
	}
}

func TestObserverRepeatedClose(t *testing.T) {
	r := NewRegistry("c")
	sub := r.SubscribeWithBuffer(&collectObserver{}, 8)
	sub.Close()
	sub.Close()
	sub.Close()
	sub.Wait()
	if r.SubscriberCount() != 0 {
		t.Fatalf("subscribers = %d after repeated close", r.SubscriberCount())
	}
}

func TestObserverIndependentClose(t *testing.T) {
	r := NewRegistry("c")
	a := &channelObserver{ch: make(chan StateEvent, 16)}
	b := &channelObserver{ch: make(chan StateEvent, 16)}
	subA := r.SubscribeWithBuffer(a, 16)
	subB := r.SubscribeWithBuffer(b, 16)

	subA.Close()
	subA.Wait()
	if r.SubscriberCount() != 1 {
		t.Fatalf("subscribers = %d after closing A", r.SubscriberCount())
	}

	// B must still receive events.
	r.SetClientState(ClientStarting)
	select {
	case <-b.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("observer B stopped receiving after A closed")
	}
	subB.Close()
	subB.Wait()
	if r.SubscriberCount() != 0 {
		t.Fatalf("subscribers = %d after closing B", r.SubscriberCount())
	}
}

func TestObserverClosePublishConcurrent(t *testing.T) {
	r := NewRegistry("c")
	obs := &collectObserver{}
	sub := r.SubscribeWithBuffer(obs, 64)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.SetClientState(ClientStarting)
		r.SetClientState(ClientConnecting)
		for i := 0; i < 1000; i++ {
			r.SetClientState(ClientConnecting)
		}
	}()
	go func() {
		defer wg.Done()
		sub.Close()
		sub.Wait()
	}()
	wg.Wait()
	// No deadlock and the subscriber is fully stopped.
	if r.SubscriberCount() != 0 {
		t.Fatalf("subscribers = %d", r.SubscriberCount())
	}
}

// --- F002: event ordering ---

func TestEventConcurrentPublishOrdered(t *testing.T) {
	r := NewRegistry("c")
	obs := &channelObserver{ch: make(chan StateEvent, 4096)}
	r.SubscribeWithBuffer(obs, 4096)

	// Get into a stable, re-enterable state so every publish emits.
	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)

	const n = 100
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.SetClientState(ClientConnecting)
		}()
	}
	wg.Wait()

	// Collect n events (plus the two setup events we already drained below).
	// Drain the two setup events first.
	for i := 0; i < 2; i++ {
		select {
		case <-obs.ch:
		case <-time.After(2 * time.Second):
			t.Fatal("setup event not delivered")
		}
	}

	seen := make(map[uint64]bool, n)
	var last uint64
	for i := 0; i < n; i++ {
		select {
		case e := <-obs.ch:
			if seen[e.Sequence] {
				t.Fatalf("duplicate sequence %d", e.Sequence)
			}
			seen[e.Sequence] = true
			if e.Sequence <= last {
				t.Fatalf("delivered sequence %d after %d (not increasing)", e.Sequence, last)
			}
			last = e.Sequence
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for concurrent events (got %d)", len(seen))
		}
	}
}

func TestEventSequenceUnique(t *testing.T) {
	r := NewRegistry("c")
	obs := &channelObserver{ch: make(chan StateEvent, 4096)}
	r.SubscribeWithBuffer(obs, 4096)

	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	const n = 200
	for i := 0; i < n; i++ {
		r.SetClientState(ClientConnecting)
	}

	seen := make(map[uint64]bool, n+2)
	for i := 0; i < n+2; i++ {
		select {
		case e := <-obs.ch:
			if seen[e.Sequence] {
				t.Fatalf("duplicate sequence %d", e.Sequence)
			}
			seen[e.Sequence] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for events (got %d)", len(seen))
		}
	}
}

func TestEventOrderingWithOverflow(t *testing.T) {
	r := NewRegistry("c")
	obs := &slowCollectObserver{}
	sub := r.SubscribeWithBuffer(obs, 2)

	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	for i := 0; i < 500; i++ {
		r.SetClientState(ClientConnecting)
	}
	sub.Close()
	sub.Wait()

	if sub.DroppedEvents() == 0 {
		t.Fatal("expected drops with a tiny queue and slow observer")
	}
	events := obs.snapshot()
	var last uint64
	for _, e := range events {
		if e.Sequence <= last {
			t.Fatalf("delivered sequences not strictly increasing despite drops: %d after %d", e.Sequence, last)
		}
		last = e.Sequence
	}
}

type slowCollectObserver struct {
	mu     sync.Mutex
	events []StateEvent
}

func (o *slowCollectObserver) OnEvent(e StateEvent) {
	time.Sleep(time.Microsecond * 200)
	o.mu.Lock()
	o.events = append(o.events, e)
	o.mu.Unlock()
}

func (o *slowCollectObserver) snapshot() []StateEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]StateEvent, len(o.events))
	copy(out, o.events)
	return out
}

// --- F003: connection metric accounting ---

func TestWorkConnPendingCloseNotClosedOrFailed(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.Close()

	m := r.Metrics()
	if m.PendingConnections != 0 {
		t.Fatalf("pending = %d, want 0", m.PendingConnections)
	}
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d, want 0", m.ActiveConnections)
	}
	if m.TotalConnections != 0 {
		t.Fatalf("total = %d, want 0", m.TotalConnections)
	}
	if m.ClosedConnections != 0 {
		t.Fatalf("closed = %d, want 0 (never established)", m.ClosedConnections)
	}
	if m.FailedConnections != 0 {
		t.Fatalf("failed = %d, want 0", m.FailedConnections)
	}
}

func TestWorkConnConnectingCloseNotClosedOrFailed(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.SetState(WorkConnConnecting, ErrNone, nil)
	wc.Close()

	m := r.Metrics()
	if m.ConnectingConnections != 0 || m.ActiveConnections != 0 || m.PendingConnections != 0 {
		t.Fatalf("pending/connecting/active = %d/%d/%d", m.PendingConnections, m.ConnectingConnections, m.ActiveConnections)
	}
	if m.TotalConnections != 0 || m.ClosedConnections != 0 || m.FailedConnections != 0 {
		t.Fatalf("total/closed/failed = %d/%d/%d", m.TotalConnections, m.ClosedConnections, m.FailedConnections)
	}
}

func TestWorkConnConnectingFailed(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.SetState(WorkConnConnecting, ErrNone, nil)
	wc.SetState(WorkConnFailed, ErrNetwork, errors.New("boom"))
	wc.Close()

	m := r.Metrics()
	if m.ConnectingConnections != 0 || m.ActiveConnections != 0 || m.PendingConnections != 0 {
		t.Fatalf("pending/connecting/active = %d/%d/%d", m.PendingConnections, m.ConnectingConnections, m.ActiveConnections)
	}
	if m.FailedConnections != 1 {
		t.Fatalf("failed = %d", m.FailedConnections)
	}
	if m.ClosedConnections != 0 {
		t.Fatalf("closed = %d, want 0", m.ClosedConnections)
	}
	if m.TotalConnections != 0 {
		t.Fatalf("total = %d, want 0", m.TotalConnections)
	}
}

func TestWorkConnRepeatedClose(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.SetState(WorkConnConnecting, ErrNone, nil)
	wc.SetState(WorkConnEstablished, ErrNone, nil)
	wc.Close()
	wc.Close()
	wc.Close()

	m := r.Metrics()
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d, want 0", m.ActiveConnections)
	}
	if m.TotalConnections != 1 {
		t.Fatalf("total = %d, want 1", m.TotalConnections)
	}
	if m.ClosedConnections != 1 {
		t.Fatalf("closed = %d, want 1 (repeated close must not double-count)", m.ClosedConnections)
	}
	if m.FailedConnections != 0 {
		t.Fatalf("failed = %d", m.FailedConnections)
	}
}

func TestWorkConnEstablishedFailedCountsClosed(t *testing.T) {
	r := NewRegistry("c")
	wc := r.RegisterWorkConn()
	wc.SetState(WorkConnConnecting, ErrNone, nil)
	wc.SetState(WorkConnEstablished, ErrNone, nil)
	wc.SetState(WorkConnFailed, ErrNetwork, errors.New("died after establish"))
	wc.Close()

	m := r.Metrics()
	if m.ActiveConnections != 0 {
		t.Fatalf("active = %d, want 0", m.ActiveConnections)
	}
	if m.TotalConnections != 1 {
		t.Fatalf("total = %d, want 1", m.TotalConnections)
	}
	if m.FailedConnections != 0 {
		t.Fatalf("failed = %d, want 0 (established before failing)", m.FailedConnections)
	}
	if m.ClosedConnections != 1 {
		t.Fatalf("closed = %d, want 1", m.ClosedConnections)
	}
}

func TestWorkConnCloseEstablishRace(t *testing.T) {
	r := NewRegistry("c")
	const n = 1000
	for i := 0; i < n; i++ {
		wc := r.RegisterWorkConn()
		wc.SetState(WorkConnConnecting, ErrNone, nil)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			wc.SetState(WorkConnEstablished, ErrNone, nil)
		}()
		go func() {
			defer wg.Done()
			wc.Close()
		}()
		wg.Wait()
	}

	m := r.Metrics()
	if m.PendingConnections != 0 || m.ConnectingConnections != 0 || m.ActiveConnections != 0 {
		t.Fatalf("live buckets not zero: pending/connecting/active = %d/%d/%d", m.PendingConnections, m.ConnectingConnections, m.ActiveConnections)
	}
	if m.FailedConnections != 0 {
		t.Fatalf("failed = %d, want 0", m.FailedConnections)
	}
	if m.ClosedConnections != m.TotalConnections {
		t.Fatalf("closed %d != total %d (each established conn must close exactly once)", m.ClosedConnections, m.TotalConnections)
	}
	if m.TotalConnections > n {
		t.Fatalf("total = %d exceeds connection count %d", m.TotalConnections, n)
	}
}

// --- F004: snapshot consistency ---

func TestClientSnapshotConsistencyConcurrent(t *testing.T) {
	r := NewRegistry("c")
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writer cycles through a valid repeatable path: online <-> reconnecting.
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.SetClientState(ClientStarting)
		r.SetClientState(ClientConnecting)
		r.SetClientState(ClientAuthenticating)
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.SetClientOnline("r")
			r.SetClientState(ClientReconnecting)
			r.SetClientState(ClientConnecting)
			r.SetClientState(ClientAuthenticating)
		}
	}()

	const readers = 4
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				s := r.ClientSnapshot()
				if s.State == ClientOnline && !s.Connected {
					t.Errorf("State=online but Connected=false: %+v", s)
					return
				}
				if s.Connected && s.State != ClientOnline {
					t.Errorf("Connected=true but State=%q", s.State)
					return
				}
			}
		}()
	}

	// Let readers run, then stop the writer.
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestProxySnapshotConsistencyConcurrent(t *testing.T) {
	r := NewRegistry("c")
	r.RegisterProxy("web", "tcp")
	stop := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			r.SetProxyState("web", ProxyRegistering)
			r.SetProxyState("web", ProxyRegistered)
			r.SetProxyState("web", ProxyActive)
			r.SetProxyState("web", ProxyUnavailable)
		}
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				s, ok := r.ProxySnapshot("web")
				if !ok {
					continue
				}
				expRegistered := s.State == ProxyRegistered || s.State == ProxyActive
				expActive := s.State == ProxyActive
				if s.Registered != expRegistered || s.Active != expActive {
					t.Errorf("proxy state/flags inconsistent: %+v", s)
					return
				}
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestSnapshotCloneIndependentConcurrent(t *testing.T) {
	r := NewRegistry("c")
	r.RegisterProxy("web", "tcp")
	r.SetProxyState("web", ProxyRegistering)
	r.SetProxyState("web", ProxyRegistered)

	base := r.Snapshot()
	if len(base.Proxies) != 1 {
		t.Fatalf("proxies = %d", len(base.Proxies))
	}
	// Mutating the snapshot must not affect the registry.
	base.Proxies[0].State = ProxyClosed
	base.Proxies = nil
	base.Client.State = ClientFailed

	again := r.Snapshot()
	if len(again.Proxies) != 1 || again.Proxies[0].State != ProxyRegistered {
		t.Fatalf("snapshot mutation leaked into registry: %+v", again.Proxies)
	}
	if again.Client.State == ClientFailed {
		t.Fatal("client state mutation leaked into registry")
	}
}
