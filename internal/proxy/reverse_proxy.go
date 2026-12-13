package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/security"
)

// ReverseProxyStatus describes runtime state and counters for the SNI Reverse Proxy.
type ReverseProxyStatus struct {
	Enabled       bool   `json:"enabled"`
	Running       bool   `json:"running"`
	HTTPPort      int    `json:"httpPort"`
	HTTPSPort     int    `json:"httpsPort"`
	HTTPAddr      string `json:"httpAddr,omitempty"`
	HTTPSAddr     string `json:"httpsAddr,omitempty"`
	ActiveRules   int    `json:"activeRules"`
	RequestsTotal uint64 `json:"requestsTotal"`
	BlockedTotal  uint64 `json:"blockedTotal"`
	ErrorsTotal   uint64 `json:"errorsTotal"`
	LastError     string `json:"lastError,omitempty"`
}

// ReverseProxy provides SNI-aware TLS termination and Host-based HTTP/HTTPS reverse proxying.
type ReverseProxy struct {
	getConfig  func() *config.Config
	certStore  *security.CertStore
	listenHost string

	mu         sync.Mutex
	running    bool
	httpPort   int
	httpsPort  int
	httpAddr   string
	httpsAddr  string
	httpSrv    *http.Server
	httpsSrv   *http.Server
	httpLn     net.Listener
	httpsLn    net.Listener

	requestsTotal atomic.Uint64
	blockedTotal  atomic.Uint64
	errorsTotal   atomic.Uint64
	lastErr       atomic.Value
}

// NewReverseProxy constructs an SNI Reverse Proxy bound to listenHost.
func NewReverseProxy(getConfig func() *config.Config, certStore *security.CertStore, listenHost string) *ReverseProxy {
	if strings.TrimSpace(listenHost) == "" {
		listenHost = "0.0.0.0"
	}
	return &ReverseProxy{
		getConfig:  getConfig,
		certStore:  certStore,
		listenHost: listenHost,
	}
}

func (rp *ReverseProxy) recordError(err error) {
	rp.errorsTotal.Add(1)
	if err != nil {
		rp.lastErr.Store(err.Error())
	}
}

// Apply starts, reloads, or stops the HTTP and HTTPS reverse proxy listeners according to cfg.
func (rp *ReverseProxy) Apply(cfg *config.Config) error {
	if cfg == nil || !cfg.ReverseProxy.Enabled {
		return rp.Stop()
	}

	httpPort := cfg.ReverseProxy.HTTPPort
	httpsPort := cfg.ReverseProxy.HTTPSPort
	if httpPort <= 0 && httpsPort <= 0 {
		httpPort = 80
		httpsPort = 443
	}

	rp.mu.Lock()
	if rp.running && rp.httpPort == httpPort && rp.httpsPort == httpsPort {
		rp.mu.Unlock()
		return nil
	}
	rp.mu.Unlock()

	if err := rp.Stop(); err != nil {
		return err
	}

	rp.mu.Lock()
	defer rp.mu.Unlock()

	if httpPort > 0 {
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", rp.listenHost, httpPort))
		if err != nil {
			rp.recordError(err)
			return fmt.Errorf("reverse proxy HTTP listen :%d: %w", httpPort, err)
		}
		srv := &http.Server{
			Handler:           rp.Handler(false),
			ReadHeaderTimeout: 10 * time.Second,
		}
		rp.httpLn = ln
		rp.httpSrv = srv
		rp.httpPort = httpPort
		rp.httpAddr = ln.Addr().String()
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				rp.recordError(err)
			}
		}(srv, ln)
	}

	if httpsPort > 0 {
		rawLn, err := net.Listen("tcp", fmt.Sprintf("%s:%d", rp.listenHost, httpsPort))
		if err != nil {
			if rp.httpSrv != nil {
				_ = rp.httpSrv.Close()
				rp.httpSrv = nil
				rp.httpLn = nil
			}
			rp.recordError(err)
			return fmt.Errorf("reverse proxy HTTPS listen :%d: %w", httpsPort, err)
		}
		tlsLn := tls.NewListener(rawLn, rp.TLSConfig())
		srv := &http.Server{
			Handler:           rp.Handler(true),
			ReadHeaderTimeout: 10 * time.Second,
		}
		rp.httpsLn = tlsLn
		rp.httpsSrv = srv
		rp.httpsPort = httpsPort
		rp.httpsAddr = rawLn.Addr().String()
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				rp.recordError(err)
			}
		}(srv, tlsLn)
	}

	rp.running = true
	return nil
}

// Stop gracefully shuts down active reverse proxy listeners.
func (rp *ReverseProxy) Stop() error {
	rp.mu.Lock()
	httpSrv := rp.httpSrv
	httpsSrv := rp.httpsSrv
	rp.httpSrv = nil
	rp.httpsSrv = nil
	rp.httpLn = nil
	rp.httpsLn = nil
	rp.httpPort = 0
	rp.httpsPort = 0
	rp.httpAddr = ""
	rp.httpsAddr = ""
	rp.running = false
	rp.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var firstErr error
	if httpSrv != nil {
		if err := httpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}
	if httpsSrv != nil {
		if err := httpsSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Status returns a snapshot of the reverse proxy status and counters.
func (rp *ReverseProxy) Status() ReverseProxyStatus {
	var cfg *config.Config
	if rp.getConfig != nil {
		cfg = rp.getConfig()
	}
	rp.mu.Lock()
	st := ReverseProxyStatus{
		Running:       rp.running,
		HTTPPort:      rp.httpPort,
		HTTPSPort:     rp.httpsPort,
		HTTPAddr:      rp.httpAddr,
		HTTPSAddr:     rp.httpsAddr,
		RequestsTotal: rp.requestsTotal.Load(),
		BlockedTotal:  rp.blockedTotal.Load(),
		ErrorsTotal:   rp.errorsTotal.Load(),
	}
	if v, ok := rp.lastErr.Load().(string); ok {
		st.LastError = v
	}
	rp.mu.Unlock()

	if cfg != nil {
		st.Enabled = cfg.ReverseProxy.Enabled
		if st.HTTPPort == 0 {
			st.HTTPPort = cfg.ReverseProxy.HTTPPort
		}
		if st.HTTPSPort == 0 {
			st.HTTPSPort = cfg.ReverseProxy.HTTPSPort
		}
		for _, r := range cfg.ReverseProxy.Rules {
			if r.Enabled {
				st.ActiveRules++
			}
		}
	}
	return st
}

// TLSConfig builds a TLS configuration with dynamic SNI certificate lookup via CertStore.
func (rp *ReverseProxy) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return rp.lookupCertificate(hello.ServerName)
		},
	}
}

func (rp *ReverseProxy) lookupCertificate(serverName string) (*tls.Certificate, error) {
	if rp.certStore == nil {
		return nil, fmt.Errorf("certificate store unavailable")
	}
	var cfg *config.Config
	if rp.getConfig != nil {
		cfg = rp.getConfig()
	}
	if cfg == nil {
		return nil, fmt.Errorf("config unavailable")
	}
	rule, ok := matchReverseProxyRule(cfg.ReverseProxy.Rules, serverName)
	if !ok {
		return nil, fmt.Errorf("no reverse proxy rule for SNI %q", serverName)
	}
	if strings.TrimSpace(rule.CertID) == "" {
		return nil, fmt.Errorf("reverse proxy rule %q has no certId configured", rule.Name)
	}
	cert, err := rp.certStore.LoadKeyPair(rule.CertID)
	if err != nil {
		rp.recordError(err)
		return nil, err
	}
	return &cert, nil
}

// Handler returns an http.Handler serving reverse proxy rules for HTTP (isHTTPS=false) or HTTPS (isHTTPS=true).
func (rp *ReverseProxy) Handler(isHTTPS bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rp.requestsTotal.Add(1)
		var cfg *config.Config
		if rp.getConfig != nil {
			cfg = rp.getConfig()
		}
		if cfg == nil || !cfg.ReverseProxy.Enabled {
			http.Error(w, "Reverse proxy disabled", http.StatusServiceUnavailable)
			return
		}

		host := strings.ToLower(stripPort(r.Host))
		rule, ok := matchReverseProxyRule(cfg.ReverseProxy.Rules, host)
		if !ok {
			http.Error(w, "No reverse proxy route for host", http.StatusNotFound)
			return
		}

		srcIP := stripPort(r.RemoteAddr)
		if len(rule.AllowedIPGroups) > 0 && !isIPAllowedByGroups(srcIP, rule.AllowedIPGroups, cfg.Definitions.IPGroups) {
			rp.blockedTotal.Add(1)
			http.Error(w, "Forbidden by IP group policy", http.StatusForbidden)
			return
		}

		if !isHTTPS && rule.ForceHTTPS {
			targetHost := strings.TrimSpace(rule.Host)
			if cfg.ReverseProxy.HTTPSPort > 0 && cfg.ReverseProxy.HTTPSPort != 443 {
				targetHost = net.JoinHostPort(targetHost, fmt.Sprintf("%d", cfg.ReverseProxy.HTTPSPort))
			}
			redirURL := &url.URL{
				Scheme:   "https",
				Host:     targetHost,
				Path:     sanitizeRedirectPath(r.URL.Path),
				RawQuery: r.URL.RawQuery,
			}
			http.Redirect(w, r, redirURL.String(), http.StatusMovedPermanently)
			return
		}

		if isWebSocketRequest(r) && !rule.WebSocket {
			rp.blockedTotal.Add(1)
			http.Error(w, "WebSocket upgrade disabled for this route", http.StatusForbidden)
			return
		}

		upstream, err := url.Parse(strings.TrimSpace(rule.UpstreamURL))
		if err != nil || upstream.Host == "" {
			rp.recordError(fmt.Errorf("invalid upstream %q", rule.UpstreamURL))
			http.Error(w, "Bad gateway configuration", http.StatusBadGateway)
			return
		}

		proxy := httputil.NewSingleHostReverseProxy(upstream)
		origDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			origHost := r.Host
			origDirector(req)
			if rule.PreserveHost && origHost != "" {
				req.Host = origHost
			} else {
				req.Host = upstream.Host
			}
			if srcIP != "" {
				req.Header.Set("X-Forwarded-For", srcIP)
			}
			if isHTTPS {
				req.Header.Set("X-Forwarded-Proto", "https")
			} else {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
		}
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, e error) {
			rp.recordError(e)
			http.Error(rw, "Upstream unreachable", http.StatusBadGateway)
		}
		proxy.ServeHTTP(w, r)
	})
}

func matchReverseProxyRule(rules []config.ReverseProxyRule, host string) (config.ReverseProxyRule, bool) {
	h := strings.ToLower(strings.TrimSpace(stripPort(host)))
	if h == "" {
		return config.ReverseProxyRule{}, false
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(r.Host), h) {
			return r, true
		}
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		pat := strings.ToLower(strings.TrimSpace(r.Host))
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(h, pat[1:]) && len(h) > len(pat)-1 {
			return r, true
		}
	}
	return config.ReverseProxyRule{}, false
}

func sanitizeRedirectPath(rawPath string) string {
	p := strings.ReplaceAll(rawPath, "\\", "/")
	for strings.HasPrefix(p, "//") {
		p = p[1:]
	}
	if p == "" || !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func isWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func isIPAllowedByGroups(ipStr string, groupRefs []string, ipGroups []config.IPGroup) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	groupMap := make(map[string]config.IPGroup, len(ipGroups)*2)
	for _, g := range ipGroups {
		groupMap[strings.ToLower(strings.TrimSpace(g.ID))] = g
		groupMap[strings.ToLower(strings.TrimSpace(g.Name))] = g
	}
	for _, ref := range groupRefs {
		g, ok := groupMap[strings.ToLower(strings.TrimSpace(ref))]
		if !ok {
			continue
		}
		for _, expr := range g.CIDRs {
			if matchIPExpr(ip, expr) {
				return true
			}
		}
	}
	return false
}

func matchIPExpr(ip net.IP, expr string) bool {
	expr = strings.TrimSpace(expr)
	if strings.Contains(expr, "-") {
		parts := strings.SplitN(expr, "-", 2)
		start := net.ParseIP(strings.TrimSpace(parts[0])).To4()
		end := net.ParseIP(strings.TrimSpace(parts[1])).To4()
		target := ip.To4()
		if start == nil || end == nil || target == nil {
			return false
		}
		return bytes.Compare(target, start) >= 0 && bytes.Compare(target, end) <= 0
	}
	if _, cidr, err := net.ParseCIDR(expr); err == nil {
		return cidr.Contains(ip)
	}
	if exact := net.ParseIP(expr); exact != nil {
		return exact.Equal(ip)
	}
	return false
}
