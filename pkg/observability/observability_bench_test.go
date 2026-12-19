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
	"net"
	"testing"
	"time"
)

func BenchmarkClientStateUpdate(b *testing.B) {
	r := NewRegistry("bench")
	// Stay in a repeatable transition window: online <-> reconnecting.
	r.SetClientState(ClientStarting)
	r.SetClientState(ClientConnecting)
	r.SetClientState(ClientAuthenticating)
	r.SetClientOnline("r")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.SetClientState(ClientReconnecting)
		r.SetClientState(ClientConnecting)
		r.SetClientState(ClientAuthenticating)
		r.SetClientOnline("r")
	}
}

func BenchmarkSnapshot(b *testing.B) {
	r := NewRegistry("bench")
	for i := 0; i < 100; i++ {
		r.RegisterProxy(nameOf(i), "tcp")
		r.SetProxyState(nameOf(i), ProxyRegistering)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = r.Snapshot()
	}
}

func BenchmarkEventPublish(b *testing.B) {
	r := NewRegistry("bench")
	// A black-hole observer so publish performs real fan-out work.
	r.SubscribeWithBuffer(&collectObserver{}, 1024)
	r.SetClientState(ClientStarting)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.SetClientState(ClientConnecting)
	}
}

func BenchmarkMetricsUpdate(b *testing.B) {
	var c metricCounters
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.addBytesSent(1)
		c.addBytesReceived(1)
		c.incReconnect()
	}
}

func BenchmarkWorkConnByteAccounting(b *testing.B) {
	r := NewRegistry("bench")
	wc := r.RegisterWorkConn()
	mc := wc.MeterConn(discardConn{})
	payload := make([]byte, 1024)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = mc.Write(payload)
		_, _ = mc.Read(payload)
	}
}

func nameOf(i int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz"
	if i < len(alphabet) {
		return string(alphabet[i])
	}
	return string(alphabet[i%len(alphabet)]) + string(alphabet[i/len(alphabet)%len(alphabet)])
}

// discardConn is a net.Conn that counts as a valid endpoint for metering.
type discardConn struct{ net.Conn }

func (discardConn) Read(p []byte) (int, error)  { return len(p), nil }
func (discardConn) Write(p []byte) (int, error) { return len(p), nil }
func (discardConn) Close() error                { return nil }
func (discardConn) LocalAddr() net.Addr         { return nil }
func (discardConn) RemoteAddr() net.Addr        { return nil }
func (discardConn) SetDeadline(time.Time) error { return nil }
func (discardConn) SetReadDeadline(time.Time) error {
	return nil
}
func (discardConn) SetWriteDeadline(time.Time) error { return nil }
