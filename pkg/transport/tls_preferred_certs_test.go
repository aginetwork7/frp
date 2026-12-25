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

package transport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func writeSelfSignedKeyPair(t *testing.T, key crypto.Signer, name string) CertKeyPair {
	t.Helper()

	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	p := CertKeyPair{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	require.NoError(t, os.WriteFile(p.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600))
	require.NoError(t, os.WriteFile(p.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return p
}

func newClassicAndMLDSA(t *testing.T, classicName, mldsaName string) (classic, pq CertKeyPair) {
	t.Helper()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return writeSelfSignedKeyPair(t, ecKey, classicName), writeSelfSignedKeyPair(t, pqKey, mldsaName)
}

func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_ = conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), client)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

func TestServerTLSConfigPreferredCertsHandshake(t *testing.T) {
	classic, pq := newClassicAndMLDSA(t, "frp.example.com", "frp.example.com")
	server, err := NewServerTLSConfigWithPreferredCerts(classic.CertFile, classic.KeyFile, "", []CertKeyPair{pq})
	require.NoError(t, err)

	for _, tc := range []struct {
		name       string
		caPath     string
		serverName string
		maxVersion uint16
		want       x509.PublicKeyAlgorithm
		wantErr    bool
	}{
		{name: "ML-DSA capable client", caPath: pq.CertFile, serverName: "frp.example.com", want: x509.MLDSA},
		// ML-DSA is only defined for TLS 1.3, so this client needs the fallback.
		{
			name: "classic client", caPath: classic.CertFile, serverName: "frp.example.com",
			maxVersion: tls.VersionTLS12, want: x509.ECDSA,
		},
		{name: "SNI matches no certificate", serverName: "other.example.com", want: x509.ECDSA},
		// crypto/tls does not send IP addresses as SNI.
		{name: "no SNI", serverName: "127.0.0.1", want: x509.ECDSA},
		// The server cannot know which CAs a client trusts, so an ML-DSA capable
		// client must have the ML-DSA root before it turns verification on.
		{name: "ML-DSA capable client without its root", caPath: classic.CertFile, serverName: "frp.example.com", wantErr: true},
	} {
		// Clone is what the QUIC listener uses.
		for listener, serverCfg := range map[string]*tls.Config{"tcp": server, "cloned": server.Clone()} {
			t.Run(tc.name+"/"+listener, func(t *testing.T) {
				client, err := NewClientTLSConfig("", "", tc.caPath, tc.serverName)
				require.NoError(t, err)
				client.InsecureSkipVerify = tc.caPath == ""
				client.MaxVersion = tc.maxVersion

				state, err := handshake(t, serverCfg, client)
				if tc.wantErr {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, state.PeerCertificates[0].PublicKeyAlgorithm)
				if tc.maxVersion == 0 {
					require.Equal(t, tls.X25519MLKEM768, state.CurveID)
				}
			})
		}
	}
}

// Go 1.26 and older clients speak TLS 1.3 but do not offer ML-DSA signatures.
func TestServerTLSConfigPreferredCertsTLS13WithoutMLDSA(t *testing.T) {
	classic, pq := newClassicAndMLDSA(t, "frp.example.com", "frp.example.com")
	server, err := NewServerTLSConfigWithPreferredCerts(classic.CertFile, classic.KeyFile, "", []CertKeyPair{pq})
	require.NoError(t, err)

	hello := &tls.ClientHelloInfo{
		ServerName:        "frp.example.com",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SupportedCurves:   []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256},
	}
	cert, err := server.GetCertificate(hello)
	require.NoError(t, err)
	require.Nil(t, cert, "crypto/tls must fall back to Certificates")

	hello.SignatureSchemes = append(hello.SignatureSchemes, tls.MLDSA87)
	cert, err = server.GetCertificate(hello)
	require.NoError(t, err)
	require.NotNil(t, cert)
	require.Equal(t, x509.MLDSA, cert.Leaf.PublicKeyAlgorithm)

	// The fallback must be the only entry, see NewServerTLSConfigWithPreferredCerts.
	require.Len(t, server.Certificates, 1)
	require.Equal(t, x509.ECDSA, server.Certificates[0].Leaf.PublicKeyAlgorithm)
}

func TestServerTLSConfigPreferredCertsErrors(t *testing.T) {
	classic, pq := newClassicAndMLDSA(t, "frp.example.com", "frp.example.com")

	server, err := NewServerTLSConfigWithPreferredCerts(classic.CertFile, classic.KeyFile, "", nil)
	require.NoError(t, err)
	require.Nil(t, server.GetCertificate)

	_, err = NewServerTLSConfigWithPreferredCerts(classic.CertFile, classic.KeyFile, "", []CertKeyPair{
		{CertFile: pq.CertFile, KeyFile: classic.KeyFile},
	})
	require.ErrorContains(t, err, pq.CertFile)
}
