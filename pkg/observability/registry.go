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
	"sync"
	"sync/atomic"
	"time"
)

// maxWorkConnHistory bounds the number of closed work connections retained for
// inspection. Closed connection objects are otherwise unregistered immediately.
const maxWorkConnHistory = 64

// timeHelpers encode/decode time.Time into atomic.Int64 (unix nanoseconds) so
// timestamp reads and writes stay lock-free.
func storeTimeNano(v *atomic.Int64, t time.Time) { v.Store(t.UnixNano()) }

func loadTimeNano(v *atomic.Int64) time.Time {
	n := v.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// Registry is the per-client observability core. One Registry must be created
// per client Service; instances are fully isolated from each other.
type Registry struct {
	clientID string

	clientState *StateMachine[ClientState]
	connected   atomic.Bool
	runID       atomic.Value // string
	lastConnAt  atomic.Int64
	lastDiscAt  atomic.Int64
	lastErrCode atomic.Value // ErrorCode
	lastErr     atomic.Value // string

	proxyMu sync.RWMutex
	proxies map[string]*proxyEntry

	wcMu      sync.RWMutex
	workConns map[string]*workConnEntry
	wcHistory []WorkConnSnapshot

	mc     metricCounters
	events *eventBus
	seq    atomic.Uint64
}

// proxyEntry holds the mutable state of one proxy.
type proxyEntry struct {
	name string
	typ  string

	state *StateMachine[ProxyState]

	registered atomic.Bool
	active     atomic.Bool

	lastRegisterAt atomic.Int64
	lastActiveAt   atomic.Int64
	lastErrCode    atomic.Value // ErrorCode
	lastErr        atomic.Value // string
}

// workConnEntry holds the mutable state of one work connection.
type workConnEntry struct {
	id        string
	proxyName atomic.Value // string

	state *StateMachine[WorkConnState]

	startedAt     atomic.Int64
	establishedAt atomic.Int64
	closedAt      atomic.Int64

	bytesSent     atomic.Uint64
	bytesReceived atomic.Uint64

	lastErrCode atomic.Value // ErrorCode
	lastErr     atomic.Value // string

	// close accounting
	closeOnce sync.Once
	failed    atomic.Bool
	reg       *Registry
}

// NewRegistry creates a Registry for a single client identified by clientID.
func NewRegistry(clientID string) *Registry {
	return &Registry{
		clientID:    clientID,
		clientState: NewStateMachine(ClientCreated, clientTransitions),
		proxies:     make(map[string]*proxyEntry),
		workConns:   make(map[string]*workConnEntry),
		events:      newEventBus(),
	}
}

// ClientID returns the identifier this registry records for.
func (r *Registry) ClientID() string { return r.clientID }

// ClientState returns the current client state.
func (r *Registry) ClientState() ClientState { return r.clientState.Current() }

// emit assigns a monotonic sequence and timestamp and fans the event out.
func (r *Registry) emit(scope EventScope, typ string, e StateEvent) {
	e.Sequence = r.seq.Add(1)
	e.Timestamp = time.Now()
	e.Scope = scope
	e.Type = typ
	if e.ClientID == "" {
		e.ClientID = r.clientID
	}
	r.events.publish(e)
}

// SetClientState transitions the client state. Rejected (invalid) transitions
// are ignored and return false.
func (r *Registry) SetClientState(s ClientState) bool {
	return r.setClientState(s, ErrNone, "")
}

// SetClientStateError transitions the client state and records the classified
// error. The error text is sanitized before it is retained.
func (r *Registry) SetClientStateError(s ClientState, code ErrorCode, err error) bool {
	msg := SanitizeError(err)
	if code == ErrNone {
		code = ErrUnknown
	}
	r.lastErrCode.Store(code)
	r.lastErr.Store(msg)
	return r.setClientState(s, code, msg)
}

func (r *Registry) setClientState(s ClientState, code ErrorCode, msg string) bool {
	prev, ok := r.clientState.Transition(s)
	if !ok {
		return false
	}
	switch s {
	case ClientOnline:
		r.connected.Store(true)
		storeTimeNano(&r.lastConnAt, time.Now())
	case ClientReconnecting, ClientClosing:
		r.connected.Store(false)
		storeTimeNano(&r.lastDiscAt, time.Now())
	case ClientClosed, ClientFailed:
		r.connected.Store(false)
	}
	r.emit(ScopeClient, "state", StateEvent{
		PreviousState: string(prev),
		CurrentState:  string(s),
		ErrorCode:     string(code),
		Error:         msg,
	})
	return true
}

// SetClientOnline records a successful login and moves to online.
func (r *Registry) SetClientOnline(runID string) {
	r.runID.Store(runID)
	r.SetClientState(ClientOnline)
}

// SetClientDisconnected marks the control connection as lost. It is a no-op if
// the client is not currently online.
func (r *Registry) SetClientDisconnected() {
	if r.connected.CompareAndSwap(true, false) {
		storeTimeNano(&r.lastDiscAt, time.Now())
	}
}

// IncReconnect increments the reconnect counter and returns the new value.
func (r *Registry) IncReconnect() uint64 { return r.mc.incReconnect() }

// SetClientError records a client-level error without changing state.
func (r *Registry) SetClientError(code ErrorCode, err error) {
	if code == ErrNone {
		code = ErrUnknown
	}
	r.lastErrCode.Store(code)
	r.lastErr.Store(SanitizeError(err))
}

// ClientSnapshot returns an independent copy of client state.
func (r *Registry) ClientSnapshot() ClientSnapshot {
	code, _ := r.lastErrCode.Load().(ErrorCode)
	msg, _ := r.lastErr.Load().(string)
	runID, _ := r.runID.Load().(string)
	return ClientSnapshot{
		State:          r.clientState.Current(),
		ClientID:       r.clientID,
		Connected:      r.connected.Load(),
		RunID:          runID,
		LastConnectAt:  loadTimeNano(&r.lastConnAt),
		LastDisconnect: loadTimeNano(&r.lastDiscAt),
		ReconnectCount: r.mc.reconnectCount.Load(),
		LastErrorCode:  code,
		LastError:      msg,
	}
}

// RegisterProxy creates a proxy entry in the pending state. It reports false if
// the name already exists.
func (r *Registry) RegisterProxy(name, typ string) bool {
	r.proxyMu.Lock()
	defer r.proxyMu.Unlock()
	if _, ok := r.proxies[name]; ok {
		return false
	}
	r.proxies[name] = &proxyEntry{
		name:  name,
		typ:   typ,
		state: NewStateMachine(ProxyPending, proxyTransitions),
	}
	return true
}

// UnregisterProxy removes a proxy entry. It should be called after the proxy
// reaches the closed state.
func (r *Registry) UnregisterProxy(name string) {
	r.proxyMu.Lock()
	delete(r.proxies, name)
	r.proxyMu.Unlock()
}

// SetProxyState transitions a proxy state and returns whether it was accepted.
func (r *Registry) SetProxyState(name string, s ProxyState) bool {
	return r.setProxyState(name, s, ErrNone, "")
}

// SetProxyStateError transitions a proxy state and records the classified error.
func (r *Registry) SetProxyStateError(name string, s ProxyState, code ErrorCode, err error) bool {
	msg := SanitizeError(err)
	if code == ErrNone {
		code = ErrUnknown
	}
	r.proxyMu.RLock()
	e, ok := r.proxies[name]
	r.proxyMu.RUnlock()
	if !ok {
		return false
	}
	e.lastErrCode.Store(code)
	e.lastErr.Store(msg)
	return r.setProxyState(name, s, code, msg)
}

func (r *Registry) setProxyState(name string, s ProxyState, code ErrorCode, msg string) bool {
	r.proxyMu.RLock()
	e, ok := r.proxies[name]
	r.proxyMu.RUnlock()
	if !ok {
		return false
	}
	prev, ok := e.state.Transition(s)
	if !ok {
		return false
	}
	// Update derived flags and timestamps to keep them consistent with state.
	switch s {
	case ProxyRegistered:
		e.registered.Store(true)
		storeTimeNano(&e.lastRegisterAt, time.Now())
	case ProxyActive:
		e.registered.Store(true)
		e.active.Store(true)
		storeTimeNano(&e.lastActiveAt, time.Now())
	case ProxyUnavailable, ProxyFailed:
		e.registered.Store(false)
		e.active.Store(false)
	case ProxyRegistering:
		if prev == ProxyUnavailable || prev == ProxyFailed {
			e.registered.Store(false)
			e.active.Store(false)
		}
	case ProxyClosing, ProxyClosed:
		e.registered.Store(false)
		e.active.Store(false)
	}
	r.emit(ScopeProxy, "state", StateEvent{
		ProxyName:     name,
		PreviousState: string(prev),
		CurrentState:  string(s),
		ErrorCode:     string(code),
		Error:         msg,
	})
	return true
}

// ProxySnapshot returns a copy of one proxy's state.
func (r *Registry) ProxySnapshot(name string) (ProxySnapshot, bool) {
	r.proxyMu.RLock()
	e, ok := r.proxies[name]
	r.proxyMu.RUnlock()
	if !ok {
		return ProxySnapshot{}, false
	}
	return e.snapshot(), true
}

// ProxySnapshots returns copies of all known proxies (sorted by name).
func (r *Registry) ProxySnapshots() []ProxySnapshot {
	r.proxyMu.RLock()
	entries := make([]*proxyEntry, 0, len(r.proxies))
	for _, e := range r.proxies {
		entries = append(entries, e)
	}
	r.proxyMu.RUnlock()

	out := make([]ProxySnapshot, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.snapshot())
	}
	sortProxySnapshots(out)
	return out
}

func (e *proxyEntry) snapshot() ProxySnapshot {
	code, _ := e.lastErrCode.Load().(ErrorCode)
	msg, _ := e.lastErr.Load().(string)
	return ProxySnapshot{
		Name:           e.name,
		Type:           e.typ,
		State:          e.state.Current(),
		Registered:     e.registered.Load(),
		Active:         e.active.Load(),
		LastRegisterAt: loadTimeNano(&e.lastRegisterAt),
		LastActiveAt:   loadTimeNano(&e.lastActiveAt),
		LastErrorCode:  code,
		LastError:      msg,
	}
}

// RegisterWorkConn creates a new work connection in the pending state and
// returns a handle for the runtime to drive it.
func (r *Registry) RegisterWorkConn() *WorkConn {
	id := newWorkConnID()
	e := &workConnEntry{
		id:    id,
		state: NewStateMachine(WorkConnPending, workConnTransitions),
		reg:   r,
	}
	storeTimeNano(&e.startedAt, time.Now())
	r.mc.incActive()

	r.wcMu.Lock()
	r.workConns[id] = e
	r.wcMu.Unlock()
	return &WorkConn{entry: e}
}

// WorkConnSnapshot returns a copy of a work connection's state, including
// recently closed connections retained in the bounded history.
func (r *Registry) WorkConnSnapshot(id string) (WorkConnSnapshot, bool) {
	r.wcMu.RLock()
	if e, ok := r.workConns[id]; ok {
		r.wcMu.RUnlock()
		return e.snapshot(), true
	}
	for i := len(r.wcHistory) - 1; i >= 0; i-- {
		if r.wcHistory[i].ID == id {
			s := r.wcHistory[i]
			r.wcMu.RUnlock()
			return s, true
		}
	}
	r.wcMu.RUnlock()
	return WorkConnSnapshot{}, false
}

// WorkConnSnapshots returns copies of all active work connections.
func (r *Registry) WorkConnSnapshots() []WorkConnSnapshot {
	r.wcMu.RLock()
	entries := make([]*workConnEntry, 0, len(r.workConns))
	for _, e := range r.workConns {
		entries = append(entries, e)
	}
	r.wcMu.RUnlock()

	out := make([]WorkConnSnapshot, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.snapshot())
	}
	return out
}

func (e *workConnEntry) snapshot() WorkConnSnapshot {
	code, _ := e.lastErrCode.Load().(ErrorCode)
	msg, _ := e.lastErr.Load().(string)
	pn, _ := e.proxyName.Load().(string)
	return WorkConnSnapshot{
		ID:            e.id,
		ProxyName:     pn,
		State:         e.state.Current(),
		StartedAt:     loadTimeNano(&e.startedAt),
		EstablishedAt: loadTimeNano(&e.establishedAt),
		ClosedAt:      loadTimeNano(&e.closedAt),
		BytesSent:     e.bytesSent.Load(),
		BytesReceived: e.bytesReceived.Load(),
		LastErrorCode: code,
		LastError:     msg,
	}
}

// Metrics returns a point-in-time copy of the runtime metrics.
func (r *Registry) Metrics() RuntimeMetrics { return r.mc.snapshot() }

// Snapshot returns a unified, independent copy of the whole runtime state.
// Observer callbacks are never invoked while building a snapshot.
func (r *Registry) Snapshot() RuntimeSnapshot {
	return RuntimeSnapshot{
		Client:    r.ClientSnapshot(),
		Proxies:   r.ProxySnapshots(),
		WorkConns: r.WorkConnSnapshots(),
		Metrics:   r.Metrics(),
		UpdatedAt: time.Now(),
	}
}

// Subscribe registers an observer and returns a Subscription. Delivery is
// asynchronous with a bounded queue; a full queue drops events (visible via
// DroppedEvents). Subscribe is safe to call concurrently.
func (r *Registry) Subscribe(obs Observer) Subscription {
	return r.SubscribeWithBuffer(obs, defaultEventQueueSize)
}

// SubscribeWithBuffer registers an observer with an explicit queue size.
func (r *Registry) SubscribeWithBuffer(obs Observer, buffer int) Subscription {
	if obs == nil {
		return nil
	}
	return r.events.subscribe(obs, buffer)
}

// SubscriberCount returns the number of active subscribers. Primarily for tests.
func (r *Registry) SubscriberCount() int { return r.events.subscriberCount() }
