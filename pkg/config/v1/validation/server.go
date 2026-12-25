// Copyright 2023 The frp Authors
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
	"fmt"
	"slices"

	"github.com/samber/lo"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func (v *ConfigValidator) ValidateServerConfig(c *v1.ServerConfig) (Warning, error) {
	var (
		warnings Warning
		errs     error
	)
	if !slices.Contains(SupportedAuthMethods, c.Auth.Method) {
		errs = AppendError(errs, fmt.Errorf("invalid auth method, optional values are %v", SupportedAuthMethods))
	}
	if !lo.Every(SupportedAuthAdditionalScopes, c.Auth.AdditionalScopes) {
		errs = AppendError(errs, fmt.Errorf("invalid auth additional scopes, optional values are %v", SupportedAuthAdditionalScopes))
	}

	errs = AppendError(errs, v.validateAuthTokenSource(c.Auth.Token, c.Auth.TokenSource))

	if err := validateLogConfig(&c.Log); err != nil {
		errs = AppendError(errs, err)
	}

	if err := validateWebServerConfig(&c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if err := validateMetricsServerConfig(&c.MetricsServer, &c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if c.Transport.TLS.UseSystemCa {
		errs = AppendError(errs, fmt.Errorf("transport.tls.useSystemCa is only supported in frpc transport.tls"))
	}
	errs = AppendError(errs, validatePreferredCerts(&c.Transport.TLS))
	if c.Auth.Method == v1.AuthMethodJWT && c.Auth.Secret == "" {
		// Without a secret anyone can sign a valid token with an empty key.
		errs = AppendError(errs, fmt.Errorf("auth.secret must be set when auth.method = \"jwt\""))
	}
	if c.Auth.Method == v1.AuthMethodJWT && !c.Transport.TLS.Force {
		warnings = AppendError(warnings, fmt.Errorf("transport.tls.force is false: with auth.method = \"jwt\", "+
			"a client that connects without TLS sends its token, which is also the encryption key, in clear text"))
	}

	errs = AppendError(errs, ValidatePort(c.BindPort, "bindPort"))
	errs = AppendError(errs, ValidatePort(c.KCPBindPort, "kcpBindPort"))
	errs = AppendError(errs, ValidatePort(c.QUICBindPort, "quicBindPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPPort, "vhostHTTPPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPSPort, "vhostHTTPSPort"))
	errs = AppendError(errs, ValidatePort(c.TCPMuxHTTPConnectPort, "tcpMuxHTTPConnectPort"))
	if c.Transport.MaxPoolCount < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxPoolCount, must be non-negative"))
	}

	for _, p := range c.HTTPPlugins {
		if !lo.Every(SupportedHTTPPluginOps, p.Ops) {
			errs = AppendError(errs, fmt.Errorf("invalid http plugin ops, optional values are %v", SupportedHTTPPluginOps))
		}
	}
	return warnings, errs
}

func validatePreferredCerts(c *v1.TLSServerConfig) error {
	if len(c.PreferredCerts) == 0 {
		return nil
	}

	var errs error
	// Without an explicit fallback, clients that cannot use a preferred
	// certificate would get a randomly generated one.
	if c.CertFile == "" || c.KeyFile == "" {
		errs = AppendError(errs, fmt.Errorf("transport.tls.certFile and transport.tls.keyFile must be specified when transport.tls.preferredCerts is set"))
	}
	for i, p := range c.PreferredCerts {
		if p.CertFile == "" || p.KeyFile == "" {
			errs = AppendError(errs, fmt.Errorf("transport.tls.preferredCerts[%d]: certFile and keyFile must both be specified", i))
		}
	}
	return errs
}
