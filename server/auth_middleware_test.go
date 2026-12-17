package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/auth"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

const testJWTSecret = "test-secret"

func newNextRecorder() (http.Handler, *bool) {
	called := false
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}), &called
}

func signTestToken(t *testing.T, domain string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"domain": domain,
		"exp":    time.Now().Add(time.Hour).Unix(),
	})
	s, err := tok.SignedString([]byte(testJWTSecret))
	require.NoError(t, err)
	return s
}

func serve(m http.Handler, host string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	req.Host = host
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	return rec
}

// Before the fix, frps panicked at startup when auth.method was not jwt and
// vhostHTTPPort was set, because the verifier was type-asserted to JWT.
func TestNewAuthMiddlewareNonJWTVerifier(t *testing.T) {
	// OIDC is left out: creating its verifier fetches the issuer's discovery
	// document over the network.
	for _, method := range []v1.AuthMethod{v1.AuthMethodToken} {
		t.Run(string(method), func(t *testing.T) {
			cfg := v1.AuthServerConfig{Method: method, Token: "t"}
			next, called := newNextRecorder()

			var m *authMiddleware
			require.NotPanics(t, func() { m = newAuthMiddleware(next, auth.NewAuthVerifier(cfg)) })
			require.Nil(t, m.authVerify)

			// Ordinary vhost domains are proxied as before.
			rec := serve(m, "app.example.com")
			require.Equal(t, http.StatusOK, rec.Code)
			require.True(t, *called)

			// Cookie auth needs the JWT secret, so forwardHost is rejected.
			*called = false
			rec = serve(m, "dev1."+forwardHost, &http.Cookie{Name: forwardCookieName + ".dev1", Value: "x"})
			require.Equal(t, http.StatusForbidden, rec.Code)
			require.False(t, *called)
		})
	}
}

func TestAuthMiddlewareJWTVerifier(t *testing.T) {
	next, called := newNextRecorder()
	m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))
	require.NotNil(t, m.authVerify)

	rec := serve(m, "app.example.com")
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, *called)

	host := "dev1." + forwardHost
	cookieName := forwardCookieName + ".dev1"

	*called = false
	rec = serve(m, host)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.False(t, *called, "missing cookie must not reach the proxy")

	rec = serve(m, host, &http.Cookie{Name: cookieName, Value: "not-a-jwt"})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.False(t, *called, "invalid token must not reach the proxy")

	rec = serve(m, host, &http.Cookie{Name: cookieName, Value: signTestToken(t, "dev2")})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.False(t, *called, "token for another domain must not reach the proxy")

	rec = serve(m, host, &http.Cookie{Name: cookieName, Value: signTestToken(t, "dev1")})
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, *called)
}
