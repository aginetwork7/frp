// aginetwork7 extensions to frps, kept in one file so that syncing upstream
// touches as few upstream files as possible:
//   - cookie based auth for *.remote.agi7.ai on the vhost http port;
//   - the /api/sub proxy status stream and the per proxy traffic tracker;
//   - /api/proxy/{type}/{name}/close, which asks frpc to shut down.

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	"github.com/r3labs/sse/v2"

	"github.com/fatedier/frp/pkg/auth"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/metrics/mem"
	"github.com/fatedier/frp/pkg/msg"
	httppkg "github.com/fatedier/frp/pkg/util/http"
	"github.com/fatedier/frp/pkg/util/log"
)

const (
	forwardHost       = "remote.agi7.ai"
	forwardCookieName = "agi7.forward.auth"
	sseName           = "proxy_status"
	setCookieHeader   = "x-agi7-set-cookie"

	proxyTrafficCheckInterval = 15 * time.Second
	proxyStatusPublishPeriod  = 10 * time.Second
)

const SessionErrMsgFmt = "The session is expired or invalid. Please close the current page and go to the device page to retry. (code=%d)"

const (
	CookieNotFound = 1
	AuthFailed     = 2
)

type Cookie struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	ExpiredAt string `json:"expiredAt"`
}

type authMiddleware struct {
	// authVerify is nil when frps does not use JWT auth. Cookie auth for
	// forwardHost needs the JWT secret, so those requests are rejected then.
	authVerify *auth.JWTAuthSetterVerifier
	next       http.Handler
}

func newAuthMiddleware(next http.Handler, verifier auth.Verifier) *authMiddleware {
	jwtVerifier, ok := verifier.(*auth.JWTAuthSetterVerifier)
	if !ok {
		log.Warnf("auth method is not jwt, requests to *%s on the vhost http port will be rejected", forwardHost)
	}
	return &authMiddleware{next: next, authVerify: jwtVerifier}
}

func (m authMiddleware) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	// The vhost router matches on the canonical host, so the check must use it
	// too. Otherwise "DEV.REMOTE.AGI7.AI", "dev.remote.agi7.ai:80" or a trailing
	// dot would skip the check and still reach the device.
	host, err := httppkg.CanonicalHost(request.Host)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write([]byte("invalid host"))
		return
	}
	// There is no leading dot on purpose: this also covers *.dev-remote.agi7.ai,
	// *.jp-remote.agi7.ai and so on.
	if !strings.HasSuffix(host, forwardHost) {
		m.next.ServeHTTP(writer, request)
		return
	}
	if m.authVerify == nil {
		log.Errorf("reject request to %s: auth method is not jwt, cookie auth is unavailable", host)
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte("remote access is unavailable: frps auth method is not jwt"))
		return
	}

	domain, _, _ := strings.Cut(host, ".")
	cookieName := forwardCookieName + "." + domain

	if request.URL.Query().Get("name") == cookieName {
		setCookieFromQuery(writer, request, host, cookieName)
		return
	}
	if value := strings.TrimSpace(request.Header.Get(setCookieHeader)); value != "" {
		setCookieFromHeader(writer, host, cookieName, value)
		return
	}
	if !m.authorize(writer, request, host, cookieName) {
		return
	}

	stripForwardCookies(request)
	m.next.ServeHTTP(writer, request)
}

// setCookieFromQuery stores the token from the forward link as a cookie and
// redirects to the device page.
func setCookieFromQuery(writer http.ResponseWriter, request *http.Request, host, cookieName string) {
	query := request.URL.Query()
	expires, ok := parseExpiredAt(writer, query.Get("expiredAt"))
	if !ok {
		return
	}

	//nolint:gosec // G124: SameSite is left to the browser default, so that pages embedding the device page keep working as before.
	http.SetCookie(writer, &http.Cookie{
		Name:     cookieName,
		Value:    query.Get("value"),
		Path:     "/",
		Domain:   host,
		Expires:  expires,
		Secure:   true,
		HttpOnly: true,
	})
	http.Redirect(writer, request, "/", http.StatusTemporaryRedirect)
}

// setCookieFromHeader stores the cookie described by the setCookieHeader JSON.
// The value holds a session token, so it must not be logged or echoed.
func setCookieFromHeader(writer http.ResponseWriter, host, cookieName, value string) {
	var cc Cookie
	if err := json.Unmarshal([]byte(value), &cc); err != nil {
		log.Debugf("failed to decode %s header, host=%s len=%d", setCookieHeader, host, len(value))
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(writer, "failed to decode %s header", setCookieHeader)
		return
	}

	// Only the cookie that authorize reads for this host may be set.
	if cc.Name != cookieName {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(writer, "invalid cookie name in %s header", setCookieHeader)
		return
	}

	expires, ok := parseExpiredAt(writer, cc.ExpiredAt)
	if !ok {
		return
	}

	//nolint:gosec // G124: SameSite=None is deliberate, Secure and HttpOnly are set.
	http.SetCookie(writer, &http.Cookie{
		Name:     cookieName,
		Value:    cc.Value,
		Path:     "/",
		Domain:   host,
		Expires:  expires,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
		HttpOnly: true,
	})
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte("ok"))
}

// parseExpiredAt parses unix seconds. It writes a 400 response and returns
// false when the value is invalid.
func parseExpiredAt(writer http.ResponseWriter, value string) (time.Time, bool) {
	sec, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(writer, "failed to parse expiredAt field, expiredAt=%s", value)
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// authorize checks that the forward cookie holds a valid token for host. It
// writes a 403 response and returns false when it does not. Anyone can trigger
// these failures, so they are logged at debug level only.
func (m authMiddleware) authorize(writer http.ResponseWriter, request *http.Request, host, cookieName string) bool {
	cookie, err := request.Cookie(cookieName)
	if err != nil {
		writer.WriteHeader(http.StatusForbidden)
		log.Debugf("cookie not found, name=%s err=%s", cookieName, err.Error())
		_, _ = fmt.Fprintf(writer, SessionErrMsgFmt, CookieNotFound)
		return false
	}

	claims, err := m.authVerify.GetVerifyData(cookie.Value)
	if err != nil {
		writer.WriteHeader(http.StatusForbidden)
		log.Debugf("failed to verify auth, err=%s", err.Error())
		_, _ = fmt.Fprintf(writer, SessionErrMsgFmt, AuthFailed)
		return false
	}

	if !strings.HasPrefix(host, fmt.Sprintf("%s.", claims["domain"])) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = writer.Write([]byte("domain access deny"))
		return false
	}
	return true
}

// stripForwardCookies keeps our own auth cookies from reaching the device.
func stripForwardCookies(request *http.Request) {
	cookies := make([]string, 0)
	for v := range strings.SplitSeq(request.Header.Get("Cookie"), ";") {
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(v, forwardCookieName+".") {
			continue
		}
		cookies = append(cookies, v)
	}
	if len(cookies) == 0 {
		request.Header.Del("Cookie")
		return
	}
	request.Header.Set("Cookie", strings.Join(cookies, ";"))
}

// proxyTraffic is written by recordProxyTraffic and read by publishProxyStatus,
// which run in different goroutines.
type proxyTraffic struct {
	lastTraffic     atomic.Int64
	lastTrafficTime atomic.Int64
}

func newProxyTraffic() *proxyTraffic {
	r := &proxyTraffic{}
	r.lastTrafficTime.Store(time.Now().Unix())
	return r
}

// Set moves lastTrafficTime to now only if the traffic counter has changed. The
// counter is a daily one, so a change to 0 is its reset at midnight, not traffic.
func (r *proxyTraffic) Set(d int64) *proxyTraffic {
	if r.lastTraffic.Swap(d) == d || d == 0 {
		return r
	}

	r.lastTrafficTime.Store(time.Now().Unix())
	return r
}

// ProxyPublishInfo is the payload of an /api/sub event.
type ProxyPublishInfo struct {
	Name string `json:"name"`

	// LastTrafficTime is when frps last saw the proxy's outbound traffic counter
	// change, other than by its daily reset, in unix seconds. It is sampled every
	// proxyTrafficCheckInterval and starts at the time the proxy was first seen,
	// even without any traffic.
	LastTrafficTime int64 `json:"last_traffic_time"`
	// Time is when this event was published, in unix seconds.
	Time int64 `json:"time"`
	// Offline is true when the proxy has traffic statistics but is not registered.
	Offline bool `json:"offline"`
}

type proxyStatus struct {
	name            string
	todayTrafficOut int64
	offline         bool
}

// httpProxyStatuses lists the http proxies known to the in-memory metrics
// collector, which only runs while the dashboard (webServer) is enabled.
func (svr *Service) httpProxyStatuses() []proxyStatus {
	stats := mem.StatsCollector.GetProxiesByType(string(v1.ProxyTypeHTTP))
	out := make([]proxyStatus, 0, len(stats))
	for _, ps := range stats {
		_, online := svr.pxyManager.GetByName(ps.Name)
		out = append(out, proxyStatus{name: ps.Name, todayTrafficOut: ps.TodayTrafficOut, offline: !online})
	}
	return out
}

// runProxyStatusWorkers records when each http proxy last carried traffic and
// publishes that to the /api/sub stream, until ctx is done.
func (svr *Service) runProxyStatusWorkers(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(proxyTrafficCheckInterval)
		defer ticker.Stop()
		for {
			svr.recordProxyTraffic()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(proxyStatusPublishPeriod)
		defer ticker.Stop()
		for {
			svr.publishProxyStatus()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (svr *Service) recordProxyTraffic() {
	seen := make(map[string]bool)
	for _, info := range svr.httpProxyStatuses() {
		seen[info.name] = true
		if vv, ok := svr.proxyTraffic.Load(info.name); ok {
			vv.(*proxyTraffic).Set(info.todayTrafficOut)
		} else {
			svr.proxyTraffic.Store(info.name, newProxyTraffic().Set(info.todayTrafficOut))
		}
	}

	log.Debugf("check and record proxy traffic, proxy_count=%d", len(seen))

	svr.proxyTraffic.Range(func(key, _ any) bool {
		if !seen[key.(string)] {
			svr.proxyTraffic.Delete(key)
		}
		return true
	})
}

func (svr *Service) publishProxyStatus() {
	proxies := svr.httpProxyStatuses()
	log.Debugf("publish proxy status, proxy_count=%d, stream=%v", len(proxies), svr.ss.StreamExists(sseName))

	for _, info := range proxies {
		pp, ok := svr.proxyTraffic.Load(info.name)
		if !ok {
			continue
		}

		md, err := json.Marshal(ProxyPublishInfo{
			Name:            info.name,
			LastTrafficTime: pp.(*proxyTraffic).lastTrafficTime.Load(),
			Offline:         info.offline,
			Time:            time.Now().Unix(),
		})
		if err != nil {
			log.Errorf("failed to encode json data, err=%s", err)
			continue
		}

		svr.ss.Publish(sseName, &sse.Event{Data: md})
	}
}

// registerAgi7RouteHandlers adds the aginetwork7 dashboard APIs. They get
// their own subrouter without httppkg.NewRequestLogger: its response writer
// cannot flush, which would hold back every /api/sub event.
func (svr *Service) registerAgi7RouteHandlers(helper *httppkg.RouterRegisterHelper) {
	subRouter := helper.Router.NewRoute().Subrouter()
	subRouter.Use(helper.AuthMiddleware)
	subRouter.HandleFunc("/api/sub", svr.apiServerSub)
	subRouter.HandleFunc("/api/proxy/{type}/{name}/close", svr.apiCloseProxyByTypeAndName).Methods("POST")
}

func (svr *Service) apiServerSub(w http.ResponseWriter, r *http.Request) {
	go func() {
		<-r.Context().Done()
		log.Infof("sse stream closed (client disconnected or max lifetime reached), name=%s", sseName)
	}()

	serveSSE(svr.ss, svr.sseCfg, w, r)
}

// /api/proxy/:type/:name/close
//
// It stops the whole frpc that owns the proxy, not only this proxy.
func (svr *Service) apiCloseProxyByTypeAndName(w http.ResponseWriter, r *http.Request) {
	code, body := http.StatusOK, "ok"
	defer func() {
		log.Infof("http response [%s]: code [%d]", r.URL.Path, code)
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}()

	name := mux.Vars(r)["name"]
	pxy, ok := svr.pxyManager.GetByName(name)
	if !ok || pxy.GetConfigurer().GetBaseConfig().Type != mux.Vars(r)["type"] {
		code, body = http.StatusNotFound, "not found"
		return
	}

	ctl, ok := svr.ctlManager.GetByID(pxy.GetUserInfo().RunID)
	if !ok {
		code, body = http.StatusNotFound, "not found"
		return
	}

	if err := ctl.msgDispatcher.Send(&msg.ClientProxyClose{Name: name}); err != nil {
		code, body = http.StatusInternalServerError, err.Error()
	}
}
