package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/metrics/mem"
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

// The owner is still registered, but its control connection is already closed.
func TestCloseProxyAPISendFailure(t *testing.T) {
	svr := newControlTestService(t)
	conn, peer := net.Pipe()
	require.NoError(t, peer.Close())
	dispatcher := msg.NewDispatcher(msg.NewV1ReadWriter(conn))
	dispatcher.Run()
	<-dispatcher.Done()
	svr.ctlManager.ctlsByRunID["broken"] = &controlEntry{
		ctl:   &Control{runID: "broken", state: controlStateRunning, msgDispatcher: dispatcher},
		runMu: &sync.Mutex{},
	}
	require.NoError(t, svr.pxyManager.Add("web", &closeTestProxy{runID: "broken"}))

	req := httptest.NewRequest(http.MethodPost, "/api/proxy/http/web/close", nil)
	rec := httptest.NewRecorder()
	svr.apiCloseProxyByTypeAndName(rec, mux.SetURLVars(req, map[string]string{"type": "http", "name": "web"}))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

// fakeCollector replaces the process-wide collector with a fixed proxy list.
type fakeCollector struct {
	mem.Collector
	proxies []*mem.ProxyStats
}

func (c *fakeCollector) GetProxiesByType(proxyType string) []*mem.ProxyStats {
	if proxyType != string(v1.ProxyTypeHTTP) {
		return nil
	}
	return c.proxies
}

func setFakeCollector(t *testing.T, names ...string) *fakeCollector {
	t.Helper()
	c := &fakeCollector{}
	for _, name := range names {
		c.proxies = append(c.proxies, &mem.ProxyStats{Name: name})
	}
	old := mem.StatsCollector
	mem.StatsCollector = c
	t.Cleanup(func() { mem.StatsCollector = old })
	return c
}

func TestRecordProxyTraffic(t *testing.T) {
	collector := setFakeCollector(t, "a", "b")
	svr := newControlTestService(t)
	svr.recordProxyTraffic()
	load := func(name string) *proxyTraffic {
		v, ok := svr.proxyTraffic.Load(name)
		require.True(t, ok, name)
		return v.(*proxyTraffic)
	}
	load("a").lastTrafficTime.Store(1)
	load("b").lastTrafficTime.Store(1)

	// Only the proxy that carried traffic gets a new time.
	collector.proxies[0].TodayTrafficOut = 10
	svr.recordProxyTraffic()
	require.InDelta(t, time.Now().Unix(), load("a").lastTrafficTime.Load(), 2)
	require.Equal(t, int64(1), load("b").lastTrafficTime.Load())

	// A proxy that left the collector is dropped.
	collector.proxies = collector.proxies[:1]
	svr.recordProxyTraffic()
	load("a")
	_, ok := svr.proxyTraffic.Load("b")
	require.False(t, ok)
}

// The counter is a daily one: its reset at midnight is not traffic.
func TestProxyTrafficDailyReset(t *testing.T) {
	r := newProxyTraffic().Set(100)
	r.lastTrafficTime.Store(1)

	r.Set(0)
	require.Equal(t, int64(1), r.lastTrafficTime.Load(), "a reset is not traffic")

	r.Set(10)
	require.InDelta(t, time.Now().Unix(), r.lastTrafficTime.Load(), 2, "traffic after a reset")

	// Reset and new traffic between two samples.
	r.Set(100)
	r.lastTrafficTime.Store(1)
	r.Set(5)
	require.InDelta(t, time.Now().Unix(), r.lastTrafficTime.Load(), 2, "reset and traffic in one interval")
}

func TestPublishProxyStatus(t *testing.T) {
	setFakeCollector(t, "untracked", "online", "offline")
	svr := newControlTestService(t)
	require.NoError(t, svr.pxyManager.Add("online", &closeTestProxy{}))
	for _, name := range []string{"online", "offline"} {
		r := newProxyTraffic()
		r.lastTrafficTime.Store(42)
		svr.proxyTraffic.Store(name, r)
	}
	svr.ss = newSSEServer()
	t.Cleanup(svr.ss.Close)

	resp, err := http.Get(startSSETestServer(t, svr.ss, defaultSSEConfig(), time.Minute))
	require.NoError(t, err)
	defer resp.Body.Close()
	lines, _ := readSSELines(resp)

	svr.publishProxyStatus()

	// "untracked" has no traffic record yet, so it is not published.
	timeout := time.After(3 * time.Second)
	for _, want := range []ProxyPublishInfo{
		{Name: "online", LastTrafficTime: 42},
		{Name: "offline", LastTrafficTime: 42, Offline: true},
	} {
		for got := false; !got; {
			select {
			case line, ok := <-lines:
				require.True(t, ok, "stream closed")
				data, isData := strings.CutPrefix(line, "data: ")
				if !isData {
					continue
				}
				var info ProxyPublishInfo
				require.NoError(t, json.Unmarshal([]byte(data), &info))
				require.InDelta(t, time.Now().Unix(), info.Time, 2)
				info.Time = 0
				require.Equal(t, want, info)
				got = true
			case <-timeout:
				require.Fail(t, "event not received: "+want.Name)
			}
		}
	}
}
