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
	"time"

	"github.com/gorilla/mux"
	"github.com/r3labs/sse/v2"

	"github.com/fatedier/frp/pkg/auth"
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
	if !strings.HasSuffix(request.Host, forwardHost) {
		m.next.ServeHTTP(writer, request)
		return
	}
	if m.authVerify == nil {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(writer, SessionErrMsgFmt, AuthFailed)
		return
	}

	name := request.URL.Query().Get("name")
	domain, _, _ := strings.Cut(request.Host, ".")
	if name == fmt.Sprintf("%s.%s", forwardCookieName, domain) {
		expiredAtValue := request.URL.Query().Get("expiredAt")
		ee, err := strconv.ParseInt(expiredAtValue, 10, 64)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(writer, "failed to parse expiredAt field, expiredAt=%s", expiredAtValue)
			return
		}

		//nolint:gosec // G124: keep the attributes this redirect has always set.
		http.SetCookie(writer, &http.Cookie{
			Name:    name,
			Value:   request.URL.Query().Get("value"),
			Path:    "/",
			Domain:  request.Host,
			Expires: time.Unix(ee, 0),
		})
		http.Redirect(writer, request, "/", http.StatusTemporaryRedirect)
		return
	}

	setCookie := strings.TrimSpace(request.Header.Get(setCookieHeader))
	if setCookie != "" {
		var cc Cookie
		if err := json.Unmarshal([]byte(setCookie), &cc); err != nil {
			errMsg := fmt.Sprintf("failed to decode cookie json data, cookie=%s", setCookie)
			log.Errorf("%s", errMsg)
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = writer.Write([]byte(errMsg))
			return
		}

		ee, err := strconv.ParseInt(cc.ExpiredAt, 10, 64)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(writer, "failed to parse expiredAt field, expiredAt=%s", cc.ExpiredAt)
			return
		}

		//nolint:gosec // G124: SameSite=None is deliberate, Secure and HttpOnly are set.
		http.SetCookie(writer, &http.Cookie{
			Name:     cc.Name,
			Value:    cc.Value,
			Path:     "/",
			Domain:   request.Host,
			Expires:  time.Unix(ee, 0),
			Secure:   true,
			SameSite: http.SameSiteNoneMode,
			HttpOnly: true,
		})
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("ok"))
		return
	}

	cookieName := fmt.Sprintf("%s.%s", forwardCookieName, domain)
	cookie, err := request.Cookie(cookieName)
	if err != nil {
		writer.WriteHeader(http.StatusForbidden)
		log.Errorf("cookie not found, name=%s err=%s", cookieName, err.Error())
		_, _ = fmt.Fprintf(writer, SessionErrMsgFmt, CookieNotFound)
		return
	}

	claims, err := m.authVerify.GetVerifyData(cookie.Value)
	if err != nil {
		writer.WriteHeader(http.StatusForbidden)
		log.Errorf("failed to verify auth, err=%s", err.Error())
		_, _ = fmt.Fprintf(writer, SessionErrMsgFmt, AuthFailed)
		return
	}

	if !strings.HasPrefix(request.Host, fmt.Sprintf("%s.", claims["domain"])) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = writer.Write([]byte("domain access deny"))
		return
	}

	// Do not forward our own auth cookies to the device.
	cookies := make([]string, 0)
	for v := range strings.SplitSeq(request.Header.Get("Cookie"), ";") {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, forwardCookieName+".") {
			continue
		}
		cookies = append(cookies, v)
	}
	request.Header.Set("Cookie", strings.Join(cookies, ";"))

	m.next.ServeHTTP(writer, request)
}

type proxyTraffic struct {
	lastTraffic     int64
	lastTrafficTime int64
}

func newProxyTraffic() *proxyTraffic {
	return &proxyTraffic{lastTrafficTime: time.Now().Unix()}
}

func (r *proxyTraffic) Set(d int64) *proxyTraffic {
	if r.lastTraffic == d {
		return r
	}

	r.lastTraffic = d
	r.lastTrafficTime = time.Now().Unix()
	return r
}

type ProxyPublishInfo struct {
	Name string `json:"name"`

	// LastTrafficTime unix seconds
	LastTrafficTime int64 `json:"last_traffic_time"`
	Time            int64 `json:"time"`
	Offline         bool  `json:"offline"`
}

type proxyStatus struct {
	name            string
	todayTrafficOut int64
	offline         bool
}

// httpProxyStatuses lists the http proxies known to the in-memory metrics
// collector, which only runs while the dashboard (webServer) is enabled.
func (svr *Service) httpProxyStatuses() []proxyStatus {
	stats := mem.StatsCollector.GetProxiesByType("http")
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

	log.Infof("check and record proxy traffic, proxy_count=%d", len(seen))

	svr.proxyTraffic.Range(func(key, _ any) bool {
		if !seen[key.(string)] {
			svr.proxyTraffic.Delete(key)
		}
		return true
	})
}

func (svr *Service) publishProxyStatus() {
	proxies := svr.httpProxyStatuses()
	log.Infof("publish proxy status, proxy_count=%d, stream=%v", len(proxies), svr.ss.StreamExists(sseName))

	for _, info := range proxies {
		pp, ok := svr.proxyTraffic.Load(info.name)
		if !ok {
			continue
		}

		md, err := json.Marshal(ProxyPublishInfo{
			Name:            info.name,
			LastTrafficTime: pp.(*proxyTraffic).lastTrafficTime,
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
func (svr *Service) apiCloseProxyByTypeAndName(w http.ResponseWriter, r *http.Request) {
	code, body := http.StatusOK, "ok"
	defer func() {
		log.Infof("http response [%s]: code [%d]", r.URL.Path, code)
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}()

	name := mux.Vars(r)["name"]
	pxy, ok := svr.pxyManager.GetByName(name)
	if !ok {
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
