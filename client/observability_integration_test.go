//go:build integration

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

package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/observability"
)

// startEchoServer starts a TCP echo server on an ephemeral port and returns its
// address (host:port).
func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// startFRPS launches a real frps process from FRPS_BIN with the given config.
func startFRPS(t *testing.T, frpsBin, configPath string) {
	t.Helper()
	cmd := exec.Command(frpsBin, "-c", configPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start frps: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
}

func waitPortReady(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("port %s not ready after %s", addr, timeout)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", msg)
}

func TestObservabilityIntegrationWithRealFRPS(t *testing.T) {
	frpsBin := os.Getenv("FRPS_BIN")
	if frpsBin == "" {
		t.Skip("FRPS_BIN not set; skipping integration test")
	}
	absBin, err := filepath.Abs(frpsBin)
	if err != nil {
		t.Fatalf("resolve FRPS_BIN: %v", err)
	}

	// Pick free ports for frps bind and the TCP proxy remote port.
	bindPort := getFreeTCPPort(t)
	remotePort := getFreeTCPPort(t)

	// Write a minimal frps config.
	dir := t.TempDir()
	configPath := filepath.Join(dir, "frps.toml")
	cfg := fmt.Sprintf("bindAddr = \"127.0.0.1\"\nbindPort = %d\nauth.method = \"token\"\nauth.token = \"test-token\"\n", bindPort)
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write frps config: %v", err)
	}

	startFRPS(t, absBin, configPath)
	waitPortReady(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort)), 10*time.Second)

	echoAddr := startEchoServer(t)
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

	// Build the in-process frpc service with one TCP proxy.
	configSource := source.NewConfigSource()
	proxyCfg := &v1.TCPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{
			Name: "echo",
			Type: "tcp",
			ProxyBackend: v1.ProxyBackend{
				LocalIP:   echoHost,
				LocalPort: echoPort,
			},
		},
		RemotePort: remotePort,
	}
	if err := configSource.ReplaceAll([]v1.ProxyConfigurer{proxyCfg}, nil); err != nil {
		t.Fatalf("replace all config: %v", err)
	}
	agg := source.NewAggregator(configSource)

	svc, err := NewService(ServiceOptions{
		Common: &v1.ClientCommonConfig{
			ServerAddr:    "127.0.0.1",
			ServerPort:    bindPort,
			ClientID:      "obs-integration",
			LoginFailExit: new(bool), // false: keep retrying
			Auth: v1.AuthClientConfig{
				Method: v1.AuthMethodToken,
				Token:  "test-token",
			},
		},
		ConfigSourceAggregator: agg,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- svc.Run(ctx) }()

	obs := svc.Observability()
	if obs == nil {
		t.Fatal("observability registry is nil")
	}

	// 1. Client reaches ONLINE.
	waitFor(t, 10*time.Second, func() bool {
		return obs.ClientState() == observability.ClientOnline
	}, "client online")
	if !obs.ClientSnapshot().Connected {
		t.Fatal("client snapshot connected should be true")
	}
	if obs.ClientSnapshot().RunID == "" {
		t.Fatal("run id should be populated")
	}

	// 2. Proxy reaches ACTIVE.
	waitFor(t, 10*time.Second, func() bool {
		snap, ok := obs.ProxySnapshot("echo")
		return ok && snap.State == observability.ProxyActive && snap.Active && snap.Registered
	}, "proxy active")

	// 3. Work connection established through a real data exchange.
	remoteAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(remotePort))

	var conn net.Conn
	waitFor(t, 10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", remoteAddr, time.Second)
		if err != nil {
			return false
		}
		conn = c
		return true
	}, "proxy remote port ready")

	if _, err := conn.Write([]byte("hello-frp-meta")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "hello-frp-meta" {
		t.Fatalf("echo mismatch: %q", string(buf[:n]))
	}

	// The echo data path must produce a work conn that is established and has
	// carried bytes. (frps may retry work-conn acquisition, leaving short-lived
	// or stalled conns; only the one that carried echo data matters here.)
	var wcSnap observability.WorkConnSnapshot
	waitFor(t, 5*time.Second, func() bool {
		for _, s := range obs.WorkConnSnapshots() {
			if s.State == observability.WorkConnEstablished && s.BytesReceived > 0 && s.BytesSent > 0 {
				wcSnap = s
				return true
			}
		}
		return false
	}, "established work conn with bytes")

	if wcSnap.State != observability.WorkConnEstablished {
		t.Fatalf("work conn state = %q", wcSnap.State)
	}
	if wcSnap.ProxyName != "echo" {
		t.Fatalf("work conn proxy = %q", wcSnap.ProxyName)
	}
	if wcSnap.BytesSent == 0 || wcSnap.BytesReceived == 0 {
		t.Fatalf("expected non-zero bytes, got sent=%d recv=%d", wcSnap.BytesSent, wcSnap.BytesReceived)
	}

	m := obs.Metrics()
	if m.TotalConnections == 0 {
		t.Fatal("total connections should be non-zero")
	}
	if m.BytesSent == 0 || m.BytesReceived == 0 {
		t.Fatalf("aggregate bytes = %d/%d", m.BytesSent, m.BytesReceived)
	}

	// 4. Close the user connection -> the echo work conn closes.
	_ = conn.Close()
	waitFor(t, 5*time.Second, func() bool {
		s, ok := obs.WorkConnSnapshot(wcSnap.ID)
		return ok && (s.State == observability.WorkConnClosed || s.State == observability.WorkConnFailed)
	}, "echo work conn closed")

	// 5. Graceful close -> CLOSED, and all work conns (including any stalled
	// ones left by frps retry) are torn down with the control session.
	svc.GracefulClose(0)
	waitFor(t, 5*time.Second, func() bool {
		return obs.ClientState() == observability.ClientClosed
	}, "client closed")
	if obs.ClientSnapshot().Connected {
		t.Fatal("connected should be false after close")
	}
	waitFor(t, 5*time.Second, func() bool {
		return obs.Metrics().ActiveConnections == 0
	}, "all work conns closed after shutdown")

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after graceful close")
	}
}
