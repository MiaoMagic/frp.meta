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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func newConnectorSelfSigned(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}

func TestConnectorClientTLSConfigMaterial(t *testing.T) {
	certPEM, keyPEM := newConnectorSelfSigned(t, "localhost")

	c := &defaultConnectorImpl{cfg: &v1.ClientCommonConfig{}}
	c.cfg.Transport.TLS.Material = &v1.TLSMaterial{
		TrustedCA:   certPEM,
		Certificate: certPEM,
		PrivateKey:  keyPEM,
	}

	cfg, err := c.clientTLSConfig("localhost")
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)
	require.NotNil(t, cfg.RootCAs)
	require.Equal(t, "localhost", cfg.ServerName)
	require.False(t, cfg.InsecureSkipVerify)

	// Memory material is parsed once and cached for the connector's lifetime.
	cfg2, err := c.clientTLSConfig("localhost")
	require.NoError(t, err)
	require.Same(t, cfg, cfg2)
}

func TestConnectorClientTLSConfigMaterialMutualExclusion(t *testing.T) {
	c := &defaultConnectorImpl{cfg: &v1.ClientCommonConfig{}}
	c.cfg.Transport.TLS.Material = &v1.TLSMaterial{TrustedCA: []byte("ca")}
	c.cfg.Transport.TLS.CertFile = "client.pem"
	_, err := c.clientTLSConfig("localhost")
	require.ErrorContains(t, err, "mutually exclusive")
}

func TestConnectorClientTLSConfigMaterialNoTrustSource(t *testing.T) {
	c := &defaultConnectorImpl{cfg: &v1.ClientCommonConfig{}}
	c.cfg.Transport.TLS.Material = &v1.TLSMaterial{}
	cfg, err := c.clientTLSConfig("localhost")
	require.NoError(t, err)
	require.True(t, cfg.InsecureSkipVerify, "no trust source keeps the historical skip-verify behavior")
	require.Nil(t, cfg.RootCAs)
	require.Empty(t, cfg.Certificates)
}

func TestConnectorClientTLSConfigFileModeStillUsed(t *testing.T) {
	c := &defaultConnectorImpl{cfg: &v1.ClientCommonConfig{}}
	c.cfg.Transport.TLS.CertFile = "missing-client.pem"
	c.cfg.Transport.TLS.KeyFile = "missing-client.key"
	_, err := c.clientTLSConfig("localhost")
	require.Error(t, err, "file mode must still attempt to load the configured files")
}
