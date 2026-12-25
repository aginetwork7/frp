package auth_test

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/auth"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
)

const (
	jwtTestSecret = "test-secret"
	jwtTestUser   = "device-1"
)

func signJWT(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(method, claims).SignedString(key)
	require.NoError(t, err)
	return token
}

// jwtClaims returns valid device claims with the overrides applied. A nil
// override removes the claim.
func jwtClaims(overrides jwt.MapClaims) jwt.MapClaims {
	claims := jwt.MapClaims{
		"sub": "remote_ssh",
		"aud": jwtTestUser,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	return claims
}

func TestJWTVerifyLogin(t *testing.T) {
	hs256, secret := jwt.SigningMethodHS256, []byte(jwtTestSecret)
	for _, tc := range []struct {
		name    string
		user    string
		token   string
		wantErr string
	}{
		{"valid", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(nil)), ""},
		{"empty user", "", signJWT(t, hs256, secret, jwtClaims(nil)), "user is empty"},
		{"empty token", jwtTestUser, "", "token is malformed"},
		{"expired", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})), "token is expired"},
		{"no exp", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"exp": nil})), "exp claim is required"},
		{"wrong secret", jwtTestUser, signJWT(t, hs256, []byte("other"), jwtClaims(nil)), "signature is invalid"},
		{"HS512", jwtTestUser, signJWT(t, jwt.SigningMethodHS512, secret, jwtClaims(nil)), "signing method HS512 is invalid"},
		{"alg none", jwtTestUser, signJWT(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, jwtClaims(nil)), "signing method none is invalid"},
		{"wrong sub", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"sub": "other"})), "token sub is invalid"},
		{"no sub", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"sub": nil})), "token sub is invalid"},
		{"wrong aud", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"aud": "device-2"})), "token is not for user device-1"},
		{"no aud", jwtTestUser, signJWT(t, hs256, secret, jwtClaims(jwt.MapClaims{"aud": nil})), "token is not for user device-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.NewJWTAuth(nil, "", jwtTestSecret).VerifyLogin(&msg.Login{User: tc.user, PrivilegeKey: tc.token})
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
			// The error ends up in logs and possibly at the client.
			if tc.token != "" {
				require.NotContains(t, err.Error(), tc.token)
			}
		})
	}
}

// Pings and work connections carry and check the token only when their scope is
// enabled.
func TestJWTAdditionalScopes(t *testing.T) {
	valid := signJWT(t, jwt.SigningMethodHS256, []byte(jwtTestSecret), jwtClaims(nil))
	expired := signJWT(t, jwt.SigningMethodHS256, []byte(jwtTestSecret),
		jwtClaims(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}))

	ping := func(a *auth.JWTAuthSetterVerifier) (string, error) {
		m := &msg.Ping{}
		require.NoError(t, a.SetPing(m))
		return m.PrivilegeKey, a.VerifyPing(m)
	}
	workConn := func(a *auth.JWTAuthSetterVerifier) (string, error) {
		m := &msg.NewWorkConn{}
		require.NoError(t, a.SetNewWorkConn(m))
		return m.PrivilegeKey, a.VerifyNewWorkConn(m)
	}

	for _, tc := range []struct {
		name  string
		scope v1.AuthScope
		other v1.AuthScope
		run   func(*auth.JWTAuthSetterVerifier) (string, error)
	}{
		{"ping", v1.AuthScopeHeartBeats, v1.AuthScopeNewWorkConns, ping},
		{"workconn", v1.AuthScopeNewWorkConns, v1.AuthScopeHeartBeats, workConn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := tc.run(auth.NewJWTAuth([]v1.AuthScope{tc.other}, expired, jwtTestSecret))
			require.NoError(t, err, "not checked without the scope")
			require.Empty(t, key, "token must not be sent without the scope")

			key, err = tc.run(auth.NewJWTAuth([]v1.AuthScope{tc.scope}, valid, jwtTestSecret))
			require.NoError(t, err)
			require.Equal(t, valid, key)

			_, err = tc.run(auth.NewJWTAuth([]v1.AuthScope{tc.scope}, expired, jwtTestSecret))
			require.EqualError(t, err, "token is expired")

			_, err = tc.run(auth.NewJWTAuth([]v1.AuthScope{tc.scope}, "", jwtTestSecret))
			require.Error(t, err)
		})
	}
}

func TestJWTSetLogin(t *testing.T) {
	m := &msg.Login{}
	require.NoError(t, auth.NewJWTAuth(nil, "client-token", "").SetLogin(m))
	require.Equal(t, "client-token", m.PrivilegeKey)
}
