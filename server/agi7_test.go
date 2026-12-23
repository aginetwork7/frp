package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/fatedier/frp/server/proxy"
)

// closeTestProxy implements only what the close API reads.
type closeTestProxy struct {
	proxy.Proxy
	runID string
}

func (p *closeTestProxy) GetConfigurer() v1.ProxyConfigurer {
	return &v1.HTTPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Type: string(v1.ProxyTypeHTTP)}}
}

func (p *closeTestProxy) GetUserInfo() plugin.UserInfo { return plugin.UserInfo{RunID: p.runID} }

func TestCloseProxyAPI(t *testing.T) {
	svr := newControlTestService(t)
	_, _, _, clientConn := newYamuxTestControl(t, svr)
	require.NoError(t, svr.pxyManager.Add("web", &closeTestProxy{runID: "shared-run"}))
	require.NoError(t, svr.pxyManager.Add("orphan", &closeTestProxy{runID: "gone"}))

	router := mux.NewRouter()
	router.HandleFunc("/api/proxy/{type}/{name}/close", svr.apiCloseProxyByTypeAndName).Methods(http.MethodPost)
	post := func(path string) int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		return rec.Code
	}

	require.Equal(t, http.StatusNotFound, post("/api/proxy/http/unknown/close"))
	require.Equal(t, http.StatusNotFound, post("/api/proxy/tcp/web/close"), "type mismatch")
	require.Equal(t, http.StatusNotFound, post("/api/proxy/http/orphan/close"), "owner is gone")

	// Only the matching request reaches frpc.
	require.Equal(t, http.StatusOK, post("/api/proxy/http/web/close"))
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(3*time.Second)))
	m, err := clientConn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, &msg.ClientProxyClose{Name: "web"}, m)
}

func TestProxyTrafficSet(t *testing.T) {
	r := newProxyTraffic()
	require.InDelta(t, time.Now().Unix(), r.lastTrafficTime.Load(), 2)

	r.lastTrafficTime.Store(1)
	r.Set(0)
	require.Equal(t, int64(1), r.lastTrafficTime.Load(), "unchanged counter must keep the time")
	r.Set(10)
	require.InDelta(t, time.Now().Unix(), r.lastTrafficTime.Load(), 2)
	r.lastTrafficTime.Store(1)
	r.Set(10)
	require.Equal(t, int64(1), r.lastTrafficTime.Load(), "unchanged counter must keep the time")
}
