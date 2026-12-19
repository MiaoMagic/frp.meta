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

// Package observability provides the frpc runtime observability core: client,
// proxy, and work-connection state machines, thread-safe snapshots, a
// non-blocking event bus with observer subscriptions, and runtime metrics.
//
// The package is intentionally self-contained. It never imports the frp client
// or server packages and never drives the runtime; it only records projections
// of events that the runtime reports through its hooks.
package observability

import "sync"

// ClientState describes the lifecycle of a frpc client process.
type ClientState string

const (
	ClientCreated        ClientState = "created"
	ClientStarting       ClientState = "starting"
	ClientConnecting     ClientState = "connecting"
	ClientAuthenticating ClientState = "authenticating"
	ClientOnline         ClientState = "online"
	ClientReconnecting   ClientState = "reconnecting"
	ClientClosing        ClientState = "closing"
	ClientClosed         ClientState = "closed"
	ClientFailed         ClientState = "failed"
)

// ProxyState describes the lifecycle of a single proxy registration.
type ProxyState string

const (
	ProxyPending     ProxyState = "pending"
	ProxyRegistering ProxyState = "registering"
	ProxyRegistered  ProxyState = "registered"
	ProxyActive      ProxyState = "active"
	ProxyUnavailable ProxyState = "unavailable"
	ProxyFailed      ProxyState = "failed"
	ProxyClosing     ProxyState = "closing"
	ProxyClosed      ProxyState = "closed"
)

// WorkConnState describes the lifecycle of a single work connection.
type WorkConnState string

const (
	WorkConnPending     WorkConnState = "pending"
	WorkConnConnecting  WorkConnState = "connecting"
	WorkConnEstablished WorkConnState = "established"
	WorkConnClosing     WorkConnState = "closing"
	WorkConnClosed      WorkConnState = "closed"
	WorkConnFailed      WorkConnState = "failed"
)

// clientTransitions is the allowed client state-transition table. States absent
// from the map (or absent from a state's destination list) are not reachable,
// which enforces "no invalid regression" and "terminal states cannot re-enter
// online".
var clientTransitions = map[ClientState][]ClientState{
	ClientCreated:        {ClientStarting, ClientClosing, ClientFailed},
	ClientStarting:       {ClientConnecting, ClientClosing, ClientFailed},
	ClientConnecting:     {ClientAuthenticating, ClientClosing, ClientFailed},
	ClientAuthenticating: {ClientOnline, ClientConnecting, ClientClosing, ClientFailed},
	ClientOnline:         {ClientReconnecting, ClientClosing, ClientFailed},
	ClientReconnecting:   {ClientConnecting, ClientClosing, ClientFailed},
	ClientClosing:        {ClientClosed, ClientFailed},
	ClientClosed:         {},
	ClientFailed:         {},
}

// proxyTransitions mirrors the upstream frpc proxy phase machine (new → wait
// start → start error/running → check failed → closed), splitting "running"
// into "registered" and "active".
var proxyTransitions = map[ProxyState][]ProxyState{
	ProxyPending:     {ProxyRegistering, ProxyClosing, ProxyFailed},
	ProxyRegistering: {ProxyRegistered, ProxyFailed, ProxyUnavailable, ProxyClosing},
	ProxyRegistered:  {ProxyActive, ProxyFailed, ProxyClosing},
	ProxyActive:      {ProxyUnavailable, ProxyClosing, ProxyFailed},
	ProxyUnavailable: {ProxyRegistering, ProxyClosing, ProxyFailed},
	ProxyFailed:      {ProxyRegistering, ProxyClosing},
	ProxyClosing:     {ProxyClosed},
	ProxyClosed:      {},
}

// workConnTransitions is the allowed work-connection state-transition table.
// Work connections never reconnect: reconnection is a client-level concern.
var workConnTransitions = map[WorkConnState][]WorkConnState{
	WorkConnPending:     {WorkConnConnecting, WorkConnFailed, WorkConnClosing},
	WorkConnConnecting:  {WorkConnEstablished, WorkConnFailed, WorkConnClosing},
	WorkConnEstablished: {WorkConnClosing, WorkConnFailed},
	WorkConnClosing:     {WorkConnClosed},
	WorkConnClosed:      {},
	WorkConnFailed:      {},
}

// StateMachine is a thread-safe finite state machine. S is any string-based
// enum. The zero value is invalid; construct with NewStateMachine.
type StateMachine[S ~string] struct {
	mu      sync.RWMutex
	current S
	allowed map[S]map[S]struct{}
}

// NewStateMachine builds a state machine starting at initial with the given
// transition table.
func NewStateMachine[S ~string](initial S, allowed map[S][]S) *StateMachine[S] {
	m := &StateMachine[S]{
		current: initial,
		allowed: make(map[S]map[S]struct{}, len(allowed)),
	}
	for from, tos := range allowed {
		set := make(map[S]struct{}, len(tos))
		for _, to := range tos {
			set[to] = struct{}{}
		}
		m.allowed[from] = set
	}
	return m
}

// Current returns the current state.
func (m *StateMachine[S]) Current() S {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// Transition attempts to move to the given state. It returns the previous state
// and whether the transition was accepted. Re-entering the current state is a
// no-op that reports ok=true with previous==to. Transitions to a non-allowed
// state are rejected and leave the current state unchanged.
func (m *StateMachine[S]) Transition(to S) (previous S, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if to == m.current {
		return m.current, true
	}
	if _, allowed := m.allowed[m.current][to]; !allowed {
		return m.current, false
	}
	prev := m.current
	m.current = to
	return prev, true
}

// IsTerminal reports whether the current state has no outgoing transitions.
func (m *StateMachine[S]) IsTerminal() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.allowed[m.current]) == 0
}
