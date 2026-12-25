// Copyright 2026 The frp Authors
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

package validation

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestValidateServerConfigMaxPoolCount(t *testing.T) {
	for _, tc := range []struct {
		name         string
		maxPoolCount int64
		wantErr      bool
	}{
		{name: "negative", maxPoolCount: -1, wantErr: true},
		{name: "zero", maxPoolCount: 0},
		{name: "positive", maxPoolCount: 5},
		{name: "maximum int64", maxPoolCount: math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
			cfg.Transport.MaxPoolCount = tc.maxPoolCount
			require.NoError(t, cfg.Complete())

			_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			if tc.wantErr {
				require.ErrorContains(t, err, "invalid transport.maxPoolCount")
				require.ErrorContains(t, err, "must be non-negative")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateServerConfigPreferredCerts(t *testing.T) {
	pair := v1.CertKeyPair{CertFile: "mldsa.crt", KeyFile: "mldsa.key"}
	for _, tc := range []struct {
		name      string
		certFile  string
		keyFile   string
		preferred []v1.CertKeyPair
		wantErr   string
	}{
		{name: "not set"},
		{name: "with fallback", certFile: "server.crt", keyFile: "server.key", preferred: []v1.CertKeyPair{pair}},
		{
			name: "no fallback", preferred: []v1.CertKeyPair{pair},
			wantErr: "transport.tls.certFile and transport.tls.keyFile must be specified",
		},
		{
			name: "fallback without key", certFile: "server.crt", preferred: []v1.CertKeyPair{pair},
			wantErr: "transport.tls.certFile and transport.tls.keyFile must be specified",
		},
		{
			name: "entry without key", certFile: "server.crt", keyFile: "server.key",
			preferred: []v1.CertKeyPair{pair, {CertFile: "other.crt"}},
			wantErr:   "transport.tls.preferredCerts[1]: certFile and keyFile must both be specified",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
			cfg.Transport.TLS.CertFile = tc.certFile
			cfg.Transport.TLS.KeyFile = tc.keyFile
			cfg.Transport.TLS.PreferredCerts = tc.preferred
			require.NoError(t, cfg.Complete())

			_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateServerConfigJWTWithoutTLSWarns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		method   v1.AuthMethod
		force    bool
		wantWarn bool
	}{
		{"jwt without tls.force", v1.AuthMethodJWT, false, true},
		{"jwt with tls.force", v1.AuthMethodJWT, true, false},
		{"token without tls.force", v1.AuthMethodToken, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &v1.ServerConfig{}
			cfg.Auth.Method = tc.method
			cfg.Auth.Secret = "secret"
			require.NoError(t, cfg.Complete())
			cfg.Transport.TLS.Force = tc.force
			warning, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			require.NoError(t, err)
			if tc.wantWarn {
				require.ErrorContains(t, warning, "transport.tls.force")
			} else {
				require.NoError(t, warning)
			}
		})
	}
}

func TestValidateServerConfigJWTRequiresSecret(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  v1.AuthMethod
		secret  string
		wantErr bool
	}{
		{"jwt without secret", v1.AuthMethodJWT, "", true},
		{"jwt with secret", v1.AuthMethodJWT, "secret", false},
		{"token without secret", v1.AuthMethodToken, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: tc.method, Secret: tc.secret})
			require.NoError(t, cfg.Complete())
			_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			if tc.wantErr {
				require.ErrorContains(t, err, `auth.secret must be set when auth.method = "jwt"`)
				return
			}
			require.NoError(t, err)
		})
	}
}
