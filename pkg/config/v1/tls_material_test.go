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

package v1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTLSMaterialClone(t *testing.T) {
	m := &TLSMaterial{
		TrustedCA:   []byte("ca"),
		Certificate: []byte("cert"),
		PrivateKey:  []byte("key"),
	}

	c := m.Clone()
	require.NotSame(t, m, c)
	require.Equal(t, m.TrustedCA, c.TrustedCA)
	require.Equal(t, m.Certificate, c.Certificate)
	require.Equal(t, m.PrivateKey, c.PrivateKey)

	// Mutating the clone must not affect the original.
	c.PrivateKey[0] = 'X'
	c.TrustedCA = nil
	require.Equal(t, []byte("key"), m.PrivateKey)
	require.Equal(t, []byte("ca"), m.TrustedCA)

	// Clone of nil is nil.
	require.Nil(t, (*TLSMaterial)(nil).Clone())
}

func TestTLSMaterialNotSerialized(t *testing.T) {
	cfg := TLSConfig{
		CertFile:      "client.pem",
		KeyFile:       "client-key.pem",
		TrustedCaFile: "ca.pem",
		Material: &TLSMaterial{
			TrustedCA:   []byte("CA SECRET"),
			Certificate: []byte("-----BEGIN CERTIFICATE-----\nCERT SECRET\n-----END CERTIFICATE-----"),
			PrivateKey:  []byte("-----BEGIN RSA PRIVATE KEY-----\nKEY SECRET\n-----END RSA PRIVATE KEY-----"),
		},
	}

	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NotContains(t, string(b), "KEY SECRET")
	require.NotContains(t, string(b), "CERT SECRET")
	require.NotContains(t, string(b), "CA SECRET")
	require.NotContains(t, string(b), "PRIVATE KEY")
	require.NotContains(t, string(b), "material")

	// The file fields remain serialized as before.
	require.Contains(t, string(b), "client.pem")
	require.Contains(t, string(b), "client-key.pem")
	require.Contains(t, string(b), "ca.pem")
}

func TestTLSMaterialPointerFieldIsIgnored(t *testing.T) {
	// A nil Material must serialize identically to a TLSConfig without the field.
	withNil := TLSConfig{CertFile: "client.pem"}
	b, err := json.Marshal(withNil)
	require.NoError(t, err)

	without := struct {
		CertFile string `json:"certFile,omitempty"`
	}{CertFile: "client.pem"}
	b2, err := json.Marshal(without)
	require.NoError(t, err)
	require.JSONEq(t, string(b2), string(b))
}

func TestTLSMaterialNotLoadedFromConfig(t *testing.T) {
	// A configuration file mentioning "material" must not populate the field:
	// memory material is a programmatic-only input (json:"-").
	var cfg TLSConfig
	err := json.Unmarshal([]byte(`{"certFile":"client.pem","material":{"trustedCA":"CA SECRET","privateKey":"KEY SECRET"}}`), &cfg)
	require.NoError(t, err)
	require.Nil(t, cfg.Material, "material must not be loadable from configuration files")
	require.Equal(t, "client.pem", cfg.CertFile)
}
