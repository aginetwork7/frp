package auth_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/auth"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
)

func TestServerAuthEncryptionKeyFor(t *testing.T) {
	login := &msg.Login{PrivilegeKey: "client-token"}
	for _, tc := range []struct {
		name   string
		method v1.AuthMethod
		login  *msg.Login
		want   string
	}{
		{"jwt uses the client's token", v1.AuthMethodJWT, login, "client-token"},
		{"jwt without a login message", v1.AuthMethodJWT, nil, "server-token"},
		{"token uses the server's token", v1.AuthMethodToken, login, "server-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := auth.BuildServerAuth(&v1.AuthServerConfig{Method: tc.method, Token: "server-token"})
			require.NoError(t, err)
			require.Equal(t, tc.want, string(a.EncryptionKeyFor(tc.login)))
		})
	}
}
