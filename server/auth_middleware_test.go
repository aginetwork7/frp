package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
			require.Equal(t, http.StatusServiceUnavailable, rec.Code)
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

// The vhost router ignores case, port and a trailing dot in the host, so none
// of them may skip the cookie check.
func TestAuthMiddlewareNonCanonicalHosts(t *testing.T) {
	for _, base := range []string{"dev1.remote.agi7.ai", "dev1.dev-remote.agi7.ai", "dev1.jp-poc-remote.agi7.ai"} {
		for _, host := range []string{base, strings.ToUpper(base), base + ":80", base + ".", strings.ToUpper(base) + ".:8888"} {
			t.Run(host, func(t *testing.T) {
				next, called := newNextRecorder()
				m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))

				rec := serve(m, host)
				require.Equal(t, http.StatusForbidden, rec.Code)
				require.False(t, *called, "request without a cookie must not reach the proxy")

				cookieName := forwardCookieName + ".dev1"
				rec = serve(m, host, &http.Cookie{Name: cookieName, Value: signTestToken(t, "dev2")})
				require.Equal(t, http.StatusForbidden, rec.Code)
				require.False(t, *called, "token for another domain must not reach the proxy")

				rec = serve(m, host, &http.Cookie{Name: cookieName, Value: signTestToken(t, "dev1")})
				require.Equal(t, http.StatusOK, rec.Code)
				require.True(t, *called)
			})
		}
	}
}

func TestAuthMiddlewareInvalidHost(t *testing.T) {
	next, called := newNextRecorder()
	m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "[dev1.remote.agi7.ai:80"
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.False(t, *called)
}

func TestAuthMiddlewareSetCookieFromQuery(t *testing.T) {
	next, called := newNextRecorder()
	m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))
	host := "dev1." + forwardHost
	cookieName := forwardCookieName + ".dev1"

	serveQuery := func(name, expiredAt string) *httptest.ResponseRecorder {
		q := url.Values{"name": {name}, "value": {"tok"}, "expiredAt": {expiredAt}}
		req := httptest.NewRequest(http.MethodGet, "http://"+host+":443/x?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)
		return rec
	}

	rec := serveQuery(cookieName, "4102444800")
	require.Equal(t, http.StatusTemporaryRedirect, rec.Code)
	require.Equal(t, "/", rec.Header().Get("Location"))
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, cookieName, cookies[0].Name)
	require.Equal(t, "tok", cookies[0].Value)
	require.Equal(t, host, cookies[0].Domain)
	require.Equal(t, int64(4102444800), cookies[0].Expires.Unix())
	require.True(t, cookies[0].Secure)
	require.True(t, cookies[0].HttpOnly)

	rec = serveQuery(cookieName, "tomorrow")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, rec.Result().Cookies())

	// A cookie name for another domain is not accepted.
	rec = serveQuery(forwardCookieName+".dev2", "4102444800")
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Empty(t, rec.Result().Cookies())
	require.False(t, *called)
}

func TestAuthMiddlewareSetCookieFromHeader(t *testing.T) {
	next, called := newNextRecorder()
	m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))
	host := "dev1." + forwardHost

	serveHeader := func(value string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Header.Set(setCookieHeader, value)
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)
		return rec
	}

	rec := serveHeader(`{"name":"agi7.forward.auth.dev1","value":"tok","expiredAt":"4102444800"}`)
	require.Equal(t, http.StatusOK, rec.Code)
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, "agi7.forward.auth.dev1", cookies[0].Name)
	require.Equal(t, "tok", cookies[0].Value)
	require.Equal(t, host, cookies[0].Domain)
	require.True(t, cookies[0].Secure)
	require.True(t, cookies[0].HttpOnly)
	require.Equal(t, http.SameSiteNoneMode, cookies[0].SameSite)

	rec = serveHeader(`{"name":"agi7.forward.auth.dev1","value":"tok","expiredAt":"tomorrow"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "expiredAt")
	require.Empty(t, rec.Result().Cookies())

	// Only this host's own auth cookie can be set, and nothing is echoed.
	for _, name := range []string{"", "session-name", "agi7.forward.auth.dev2"} {
		rec = serveHeader(`{"name":"` + name + `","value":"secret-token","expiredAt":"4102444800"}`)
		require.Equal(t, http.StatusBadRequest, rec.Code, name)
		require.Empty(t, rec.Result().Cookies(), name)
		require.Equal(t, "invalid cookie name in "+setCookieHeader+" header", rec.Body.String())
	}

	// The response must not echo the token.
	rec = serveHeader(`{"value":"secret-token"`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.NotContains(t, rec.Body.String(), "secret-token")
	require.False(t, *called)
}

func TestAuthMiddlewareStripsForwardCookies(t *testing.T) {
	var got string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Cookie") })
	m := newAuthMiddleware(next, auth.NewJWTAuth(nil, "", testJWTSecret))
	rec := serve(m, "dev1."+forwardHost,
		&http.Cookie{Name: "session", Value: "a"},
		&http.Cookie{Name: forwardCookieName + ".dev1", Value: signTestToken(t, "dev1")},
		&http.Cookie{Name: forwardCookieName + ".dev2", Value: "x"},
		&http.Cookie{Name: "theme", Value: "b"},
	)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "session=a;theme=b", got)
}

func TestStripForwardCookies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cookie string
		want   []string
	}{
		{"only the auth cookie", forwardCookieName + ".dev1=x", nil},
		{"only auth cookies and empty parts", forwardCookieName + ".dev1=x; ;" + forwardCookieName + ".dev2=y;", nil},
		{"empty parts are dropped", "a=1;; " + forwardCookieName + ".dev1=x; b=2;", []string{"a=1;b=2"}},
		{"similar name is kept", forwardCookieName + "=1", []string{forwardCookieName + "=1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Cookie", tc.cookie)
			stripForwardCookies(req)
			require.Equal(t, tc.want, req.Header.Values("Cookie"))
		})
	}
}
