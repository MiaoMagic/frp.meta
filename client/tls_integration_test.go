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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/observability"
)

type tlsCertMaterial struct {
	certPEM []byte
	keyPEM  []byte
}

func generateTLSCA(t *testing.T) tlsCertMaterial {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		Subject:               pkix.Name{CommonName: "frp-meta-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	return tlsCertMaterial{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}
}

func signTLSCert(t *testing.T, ca tlsCertMaterial, name string, usage x509.ExtKeyUsage) tlsCertMaterial {
	t.Helper()
	caBlock, _ := pem.Decode(ca.certPEM)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	keyBlock, _ := pem.Decode(ca.keyPEM)
	caKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA key: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	return tlsCertMaterial{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}
}

type frpsMTLSSetup struct {
	bindPort   int
	ca         tlsCertMaterial
	clientCert tlsCertMaterial
}

// setupFRPSWithMTLS starts a real frps that requires and verifies client
// certificates (mTLS), returning the generated certificate material.
func setupFRPSWithMTLS(t *testing.T, frpsBin string) frpsMTLSSetup {
	t.Helper()
	absBin, err := filepath.Abs(frpsBin)
	if err != nil {
		t.Fatalf("resolve FRPS_BIN: %v", err)
	}

	ca := generateTLSCA(t)
	serverCert := signTLSCert(t, ca, "server", x509.ExtKeyUsageServerAuth)
	clientCert := signTLSCert(t, ca, "client", x509.ExtKeyUsageClientAuth)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	caFile := write("ca.crt", ca.certPEM)
	serverCertFile := write("server.crt", serverCert.certPEM)
	serverKeyFile := write("server.key", serverCert.keyPEM)

	bindPort := getFreeTCPPort(t)
	configPath := filepath.Join(dir, "frps.toml")
	cfg := fmt.Sprintf(`bindAddr = "127.0.0.1"
bindPort = %d
auth.method = "token"
auth.token = "test-token"
transport.tls.force = true
transport.tls.certFile = "%s"
transport.tls.keyFile = "%s"
transport.tls.trustedCaFile = "%s"
`, bindPort, serverCertFile, serverKeyFile, caFile)
	if err := os.WriteFile(configPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write frps config: %v", err)
	}

	startFRPS(t, absBin, configPath)
	waitPortReady(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort)), 10*time.Second)

	return frpsMTLSSetup{bindPort: bindPort, ca: ca, clientCert: clientCert}
}

// newTLSClientService builds an in-process frpc service with the given memory
// TLS material and a single echo proxy.
func newTLSClientService(t *testing.T, bindPort, remotePort int, material *v1.TLSMaterial, loginFailExit bool) (*Service, *observability.Registry) {
	t.Helper()
	echoAddr := startEchoServer(t)
	echoHost, echoPortStr, _ := net.SplitHostPort(echoAddr)
	echoPort, _ := strconv.Atoi(echoPortStr)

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
			ClientID:      "obs-tls-integration",
			LoginFailExit: &loginFailExit,
			Auth: v1.AuthClientConfig{
				Method: v1.AuthMethodToken,
				Token:  "test-token",
			},
			Transport: v1.ClientTransportConfig{
				TLS: v1.TLSClientConfig{
					Enable: new(true),
					TLSConfig: v1.TLSConfig{
						ServerName: "localhost",
						Material:   material,
					},
				},
			},
		},
		ConfigSourceAggregator: agg,
	})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc, svc.Observability()
}

func TestTLSMemoryMaterialMTLSSuccess(t *testing.T) {
	frpsBin := os.Getenv("FRPS_BIN")
	if frpsBin == "" {
		t.Skip("FRPS_BIN not set; skipping integration test")
	}
	s := setupFRPSWithMTLS(t, frpsBin)
	remotePort := getFreeTCPPort(t)

	svc, obs := newTLSClientService(t, s.bindPort, remotePort, &v1.TLSMaterial{
		TrustedCA:   s.ca.certPEM,
		Certificate: s.clientCert.certPEM,
		PrivateKey:  s.clientCert.keyPEM,
	}, false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- svc.Run(ctx) }()

	// 1. Client reaches ONLINE using in-memory mTLS.
	waitFor(t, 10*time.Second, func() bool {
		return obs.ClientState() == observability.ClientOnline
	}, "client online with memory mTLS")

	// 2. The proxy reaches ACTIVE over the control connection.
	waitFor(t, 10*time.Second, func() bool {
		snap, ok := obs.ProxySnapshot("echo")
		return ok && snap.State == observability.ProxyActive && snap.Active
	}, "proxy active")

	// 3. A data exchange over a work connection exercises the same cached TLS
	// material on a second connection.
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

	if _, err := conn.Write([]byte("hello-frp-meta-tls")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "hello-frp-meta-tls" {
		t.Fatalf("echo mismatch: %q", string(buf[:n]))
	}
	_ = conn.Close()

	// 4. Graceful close releases the client cleanly.
	svc.GracefulClose(0)
	waitFor(t, 5*time.Second, func() bool {
		return obs.ClientState() == observability.ClientClosed
	}, "client closed")

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after graceful close")
	}
}

func TestTLSMemoryMaterialFailures(t *testing.T) {
	frpsBin := os.Getenv("FRPS_BIN")
	if frpsBin == "" {
		t.Skip("FRPS_BIN not set; skipping integration test")
	}
	s := setupFRPSWithMTLS(t, frpsBin)

	otherCA := generateTLSCA(t)
	otherClient := signTLSCert(t, otherCA, "client", x509.ExtKeyUsageClientAuth)

	for _, test := range []struct {
		name     string
		material *v1.TLSMaterial
	}{
		{
			name: "wrong CA",
			material: &v1.TLSMaterial{
				TrustedCA: otherCA.certPEM,
			},
		},
		{
			name: "wrong client certificate",
			material: &v1.TLSMaterial{
				TrustedCA:   s.ca.certPEM,
				Certificate: otherClient.certPEM,
				PrivateKey:  otherClient.keyPEM,
			},
		},
		{
			name: "mismatched certificate and key",
			material: &v1.TLSMaterial{
				TrustedCA:   s.ca.certPEM,
				Certificate: s.clientCert.certPEM,
				PrivateKey:  otherClient.keyPEM,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc, _ := newTLSClientService(t, s.bindPort, getFreeTCPPort(t), test.material, true)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runErr := make(chan error, 1)
			go func() { runErr <- svc.Run(ctx) }()

			select {
			case err := <-runErr:
				if err == nil {
					t.Fatal("expected connection failure, got nil error")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("client did not fail within timeout")
			}
		})
	}
}
