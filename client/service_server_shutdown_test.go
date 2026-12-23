package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

// aginetwork7: frps stops frpc through ClientProxyClose or an auth error in
// Pong. The whole service must exit instead of reconnecting.
func TestServerRequestedShutdownStopsService(t *testing.T) {
	for name, m := range map[string]msg.Message{
		"ClientProxyClose": &msg.ClientProxyClose{Name: "web"},
		"Pong auth error":  &msg.Pong{Error: "invalid ping", AuthErr: "token is expired"},
	} {
		t.Run(name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			connector := &testConnector{conn: clientConn}
			svr, _ := newLifecycleTestService(t, func(context.Context, *v1.ClientCommonConfig) Connector {
				return connector
			})
			defer svr.Close()

			peerErr := make(chan error, 1)
			go func() {
				peerErr <- func() error {
					rw := msg.NewV1ReadWriter(serverConn)
					var login msg.Login
					if err := rw.ReadMsgInto(&login); err != nil {
						return err
					}
					if err := rw.WriteMsg(&msg.LoginResp{RunID: "shutdown-test"}); err != nil {
						return err
					}
					crypto, err := netpkg.NewCryptoReadWriter(serverConn, svr.auth.EncryptionKey())
					if err != nil {
						return err
					}
					return msg.NewV1ReadWriter(crypto).WriteMsg(m)
				}()
			}()

			runDone := make(chan struct{})
			go func() {
				_ = svr.Run(context.Background())
				close(runDone)
			}()
			select {
			case err := <-peerErr:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("message was not delivered to frpc")
			}
			waitLifecycleSignal(t, runDone)
			require.True(t, connector.closed.Load())
		})
	}
}
