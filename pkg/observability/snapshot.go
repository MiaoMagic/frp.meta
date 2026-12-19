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

// ClientSnapshot is a point-in-time copy of client state. Connected reflects
// only the control connection; it does not imply any proxy is usable.
type ClientSnapshot struct {
	State    ClientState `json:"state"`
	ClientID string      `json:"client_id,omitempty"`

	Connected bool   `json:"connected"`
	RunID     string `json:"run_id,omitempty"`

	LastConnectAt  time.Time `json:"last_connect_at,omitempty"`
	LastDisconnect time.Time `json:"last_disconnect,omitempty"`
	ReconnectCount uint64    `json:"reconnect_count"`
	LastErrorCode  ErrorCode `json:"last_error_code,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
}

// ProxySnapshot is a point-in-time copy of a single proxy's state.
type ProxySnapshot struct {
	Name  string     `json:"name"`
	Type  string     `json:"type"`
	State ProxyState `json:"state"`

	Registered bool `json:"registered"`
	Active     bool `json:"active"`

	LastRegisterAt time.Time `json:"last_register_at,omitempty"`
	LastActiveAt   time.Time `json:"last_active_at,omitempty"`
	LastErrorCode  ErrorCode `json:"last_error_code,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
}

// WorkConnSnapshot is a point-in-time copy of a single work connection. Address
// information and authentication material are deliberately excluded.
type WorkConnSnapshot struct {
	ID        string        `json:"id"`
	ProxyName string        `json:"proxy_name,omitempty"`
	State     WorkConnState `json:"state"`

	StartedAt     time.Time `json:"started_at,omitempty"`
	EstablishedAt time.Time `json:"established_at,omitempty"`
	ClosedAt      time.Time `json:"closed_at,omitempty"`

	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`

	LastErrorCode ErrorCode `json:"last_error_code,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
}

// RuntimeSnapshot is a unified, independent data copy of the whole runtime
// state. It never exposes internal pointers, net.Conn values, or secrets.
type RuntimeSnapshot struct {
	Client    ClientSnapshot     `json:"client"`
	Proxies   []ProxySnapshot    `json:"proxies"`
	WorkConns []WorkConnSnapshot `json:"work_conns"`
	Metrics   RuntimeMetrics     `json:"metrics"`
	UpdatedAt time.Time          `json:"updated_at"`
}
