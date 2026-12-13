package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/config"
	"golang.org/x/crypto/bcrypt"
)

// ExplicitProxyStatus describes runtime state and counters for the explicit HTTP/CONNECT proxy.
type ExplicitProxyStatus struct {
	Enabled         bool     `json:"enabled"`
	Running         bool     `json:"running"`
	ListenPort      int      `json:"listenPort"`
	ListenAddr      string   `json:"listenAddr,omitempty"`
	RequireAuth     bool     `json:"requireAuth"`
	AllowedIfaces   []string `json:"allowedInterfaces"`
	RequestsTotal   uint64   `json:"requestsTotal"`
	ConnectTotal    uint64   `json:"connectTotal"`
	AuthDeniedTotal uint64   `json:"authDeniedTotal"`
	CFBlockedTotal  uint64   `json:"cfBlockedTotal"`
	AVBlockedTotal  uint64   `json:"avBlockedTotal"`
	ErrorsTotal     uint64   `json:"errorsTotal"`
	LastError       string   `json:"lastError,omitempty"`
}

// ExplicitProxy implements a traditional HTTP/HTTPS CONNECT proxy with optional Basic Auth,
// ContentFilter enforcement, and ClamAV response scanning.
type ExplicitProxy struct {
	getConfig       func() *config.Config
	listenHost      string
	DialUpstream    func(ctx context.Context, network, addr string) (net.Conn, error)
	OnBlock         func(srcIP, host, signature, errMsg string)
	OnContentFilter ContentFilterSink

	mu         sync.Mutex
	running    bool
	listenPort int
	listenAddr string
	srv        *http.Server
	ln         net.Listener

	requestsTotal   atomic.Uint64
	connectTotal    atomic.Uint64
	authDeniedTotal atomic.Uint64
	cfBlockedTotal  atomic.Uint64
	avBlockedTotal  atomic.Uint64
	errorsTotal     atomic.Uint64
	lastErr         atomic.Value
}

// NewExplicitProxy constructs an explicit HTTP/CONNECT proxy bound to listenHost.
func NewExplicitProxy(getConfig func() *config.Config, listenHost string) *ExplicitProxy {
	if strings.TrimSpace(listenHost) == "" {
		listenHost = "0.0.0.0"
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &ExplicitProxy{
		getConfig:    getConfig,
		listenHost:   listenHost,
		DialUpstream: dialer.DialContext,
	}
}

func (ep *ExplicitProxy) recordError(err error) {
	ep.errorsTotal.Add(1)
	if err != nil {
		ep.lastErr.Store(err.Error())
	}
}

// Apply starts, reloads, or stops the explicit proxy listener according to cfg.
func (ep *ExplicitProxy) Apply(cfg *config.Config) error {
	if cfg == nil || !cfg.ExplicitProxy.Enabled {
		return ep.Stop()
	}
	port := cfg.ExplicitProxy.ListenPort
	if port <= 0 {
		port = 3128
	}

	ep.mu.Lock()
	if ep.running && ep.listenPort == port {
		ep.mu.Unlock()
		return nil
	}
	ep.mu.Unlock()

	if err := ep.Stop(); err != nil {
		return err
	}

	ep.mu.Lock()
	defer ep.mu.Unlock()

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ep.listenHost, port))
	if err != nil {
		ep.recordError(err)
		return fmt.Errorf("explicit proxy listen :%d: %w", port, err)
	}
	srv := &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ep.ln = ln
	ep.srv = srv
	ep.listenPort = port
	ep.listenAddr = ln.Addr().String()
	ep.running = true
	go func(s *http.Server, l net.Listener) {
		if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			ep.recordError(err)
		}
	}(srv, ln)
	return nil
}

// Stop gracefully shuts down the explicit proxy listener.
func (ep *ExplicitProxy) Stop() error {
	ep.mu.Lock()
	srv := ep.srv
	ep.srv = nil
	ep.ln = nil
	ep.listenPort = 0
	ep.listenAddr = ""
	ep.running = false
	ep.mu.Unlock()

	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Status returns a snapshot of the explicit proxy status and counters.
func (ep *ExplicitProxy) Status() ExplicitProxyStatus {
	var cfg *config.Config
	if ep.getConfig != nil {
		cfg = ep.getConfig()
	}
	ep.mu.Lock()
	st := ExplicitProxyStatus{
		Running:         ep.running,
		ListenPort:      ep.listenPort,
		ListenAddr:      ep.listenAddr,
		RequestsTotal:   ep.requestsTotal.Load(),
		ConnectTotal:    ep.connectTotal.Load(),
		AuthDeniedTotal: ep.authDeniedTotal.Load(),
		CFBlockedTotal:  ep.cfBlockedTotal.Load(),
		AVBlockedTotal:  ep.avBlockedTotal.Load(),
		ErrorsTotal:     ep.errorsTotal.Load(),
	}
	if v, ok := ep.lastErr.Load().(string); ok {
		st.LastError = v
	}
	ep.mu.Unlock()

	if cfg != nil {
		st.Enabled = cfg.ExplicitProxy.Enabled
		st.RequireAuth = cfg.ExplicitProxy.RequireAuth
		st.AllowedIfaces = append([]string(nil), cfg.ExplicitProxy.AllowedInterfaces...)
		if st.ListenPort == 0 {
			st.ListenPort = cfg.ExplicitProxy.ListenPort
		}
	}
	return st
}

// ServeHTTP handles both HTTP proxy requests and HTTPS CONNECT tunnels.
func (ep *ExplicitProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ep.requestsTotal.Add(1)
	var cfg *config.Config
	if ep.getConfig != nil {
		cfg = ep.getConfig()
	}
	if cfg == nil || !cfg.ExplicitProxy.Enabled {
		http.Error(w, "Explicit proxy disabled", http.StatusServiceUnavailable)
		return
	}

	srcIP := stripPort(r.RemoteAddr)
	user, groups, ok := ep.authenticate(cfg, r.Header.Get("Proxy-Authorization"))
	if !ok {
		ep.authDeniedTotal.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="GateControl Proxy"`)
		http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if strings.EqualFold(r.Method, http.MethodConnect) {
		ep.handleConnect(w, r, cfg, srcIP, user, groups)
		return
	}
	ep.handleHTTP(w, r, cfg, srcIP, user, groups)
}

func (ep *ExplicitProxy) authenticate(cfg *config.Config, header string) (string, []string, bool) {
	if !cfg.ExplicitProxy.RequireAuth {
		return "", nil, true
	}
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return "", nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(header, prefix)))
	if err != nil {
		return "", nil, false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", nil, false
	}
	username, password := parts[0], parts[1]
	for _, u := range cfg.Users {
		if !u.Enabled || !strings.EqualFold(strings.TrimSpace(u.Username), strings.TrimSpace(username)) {
			continue
		}
		if u.PasswordHash == "" {
			continue
		}
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil {
			return u.Username, u.Groups, true
		}
	}
	return "", nil, false
}

func (ep *ExplicitProxy) handleConnect(w http.ResponseWriter, r *http.Request, cfg *config.Config, srcIP, user string, groups []string) {
	ep.connectTotal.Add(1)
	targetHostPort := strings.TrimSpace(r.Host)
	if targetHostPort == "" && r.URL != nil {
		targetHostPort = strings.TrimSpace(r.URL.Host)
	}
	if targetHostPort == "" {
		http.Error(w, "Missing CONNECT target", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(targetHostPort); err != nil {
		targetHostPort = net.JoinHostPort(targetHostPort, "443")
	}
	host := stripPort(targetHostPort)
	fullURL := "https://" + host + "/"

	if !ep.checkContentFilter(w, cfg, srcIP, user, groups, host, fullURL, "") {
		return
	}

	upConn, err := ep.DialUpstream(r.Context(), "tcp", targetHostPort)
	if err != nil {
		ep.recordError(err)
		http.Error(w, "Upstream dial failed", http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		ep.recordError(errors.New("http.Hijacker unsupported"))
		http.Error(w, "Tunnel unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, brw, err := hijacker.Hijack()
	if err != nil {
		_ = upConn.Close()
		ep.recordError(err)
		return
	}
	defer clientConn.Close()
	defer upConn.Close()

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	var readerBuf = brw.Reader
	if readerBuf.Buffered() == 0 {
		readerBuf = nil
	}
	spliceConns(clientConn, upConn, readerBuf)
}

func (ep *ExplicitProxy) handleHTTP(w http.ResponseWriter, r *http.Request, cfg *config.Config, srcIP, user string, groups []string) {
	host := stripPort(r.Host)
	if host == "" && r.URL != nil {
		host = stripPort(r.URL.Host)
	}
	fullURL := buildRequestURL("http", host, r)
	if !ep.checkContentFilter(w, cfg, srcIP, user, groups, host, fullURL, "") {
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	tr := &http.Transport{
		DialContext:           ep.DialUpstream,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		ep.recordError(err)
		http.Error(w, "Upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if cfg.ContentFilter.Enabled {
		if mimeType := resp.Header.Get("Content-Type"); mimeType != "" {
			if !ep.checkContentFilter(w, cfg, srcIP, user, groups, host, fullURL, mimeType) {
				return
			}
		}
	}

	if cfg.Antivirus.ClamAVEnabled && !isExplicitAVExempt(cfg, groups, host) {
		av := cfg.Antivirus
		maxBytes := int64(av.ClamAVMaxFileSizeMB) * 1024 * 1024
		if maxBytes <= 0 {
			maxBytes = 25 * 1024 * 1024
		}
		if resp.ContentLength <= maxBytes {
			bodyBuf, exceeded, readErr := readUpToLimit(resp.Body, maxBytes)
			if readErr != nil {
				ep.recordError(readErr)
				http.Error(w, "Upstream read failed", http.StatusBadGateway)
				return
			}
			if !exceeded {
				client := antivirus.NewClamAVClient(av.ClamAVAddress, av.ClamAVTimeoutSec, av.ClamAVMaxFileSizeMB, av.ClamAVFailPolicy)
				scanRes := client.ScanStream(r.Context(), bytes.NewReader(bodyBuf), int64(len(bodyBuf)))
				if scanRes.Action == "block" {
					ep.avBlockedTotal.Add(1)
					if ep.OnBlock != nil {
						ep.OnBlock(srcIP, host, scanRes.Signature, scanRes.Error)
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.Header().Set("X-GateControl-AV", "blocked")
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, RenderBlockPage(host, scanRes.Signature, scanRes.Error))
					return
				}
				copyHeaders(w.Header(), resp.Header)
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(bodyBuf)
				return
			}
			copyHeaders(w.Header(), resp.Header)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(bodyBuf)
			_, _ = io.Copy(w, resp.Body)
			return
		}
	}

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (ep *ExplicitProxy) checkContentFilter(
	w http.ResponseWriter,
	cfg *config.Config,
	srcIP, user string,
	groups []string,
	host, fullURL, mimeType string,
) bool {
	if !cfg.ContentFilter.Enabled {
		return true
	}
	dec := EvaluateContentFilter(cfg, ContentFilterInput{
		URL:    fullURL,
		Host:   host,
		User:   user,
		Groups: groups,
		MIME:   mimeType,
		SrcIP:  srcIP,
	}, time.Now())
	if dec.Action == "log_only" && dec.Matched {
		if ep.OnContentFilter != nil {
			ep.OnContentFilter(srcIP, user, fullURL, dec.Action, dec.RuleName, dec.Reason)
		}
		return true
	}
	if !dec.Allowed {
		ep.cfBlockedTotal.Add(1)
		if ep.OnContentFilter != nil {
			ep.OnContentFilter(srcIP, user, fullURL, dec.Action, dec.RuleName, dec.Reason)
		}
		if dec.RedirectURL != "" {
			http.Redirect(w, &http.Request{}, dec.RedirectURL, http.StatusFound)
			return false
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-GateControl-Filter", "blocked")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, RenderContentFilterBlockPage(host, fullURL, dec.RuleName, dec.Reason, dec.BlockMessage))
		return false
	}
	return true
}

func isExplicitAVExempt(cfg *config.Config, userGroups []string, host string) bool {
	if antivirus.ShouldBypass(host, cfg.Antivirus.SSLBypassDomains) {
		return true
	}
	if len(cfg.Antivirus.ExemptGroups) == 0 || len(userGroups) == 0 {
		return false
	}
	exempt := make(map[string]bool, len(cfg.Antivirus.ExemptGroups))
	for _, eg := range cfg.Antivirus.ExemptGroups {
		exempt[strings.ToLower(strings.TrimSpace(eg))] = true
	}
	for _, ug := range userGroups {
		if exempt[strings.ToLower(strings.TrimSpace(ug))] {
			return true
		}
	}
	return false
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
