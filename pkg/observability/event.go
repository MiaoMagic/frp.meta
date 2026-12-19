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

import "time"

// EventScope identifies which object an event belongs to.
type EventScope string

const (
	ScopeClient   EventScope = "client"
	ScopeProxy    EventScope = "proxy"
	ScopeWorkConn EventScope = "work_conn"
)

// StateEvent is an immutable structured event emitted on every accepted state
// transition. It never contains raw secrets; error detail is carried as a
// classified ErrorCode plus a sanitized message only.
type StateEvent struct {
	Sequence  uint64    `json:"sequence"`
	Timestamp time.Time `json:"timestamp"`

	Scope EventScope `json:"scope"`
	Type  string     `json:"type"`

	ClientID  string `json:"client_id,omitempty"`
	ProxyName string `json:"proxy_name,omitempty"`
	ConnID    string `json:"conn_id,omitempty"`

	PreviousState string `json:"previous_state,omitempty"`
	CurrentState  string `json:"current_state,omitempty"`

	ErrorCode string `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
}
