package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/security"
)

func TestEvaluateContentFilter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ContentFilter.Enabled = true
	cfg.ContentFilter.Rules = []config.ContentFilterRule{
		{
			ID:                "r_allow_it",
			Order:             1,
			Name:              "Allow IT Updates",
			Enabled:           true,
			SourceGroups:      []string{"grp_it"},
			URLGroupIDs:       []string{"urlgrp_auto_upd"},
			Action:            "allow",
		},
		{
			ID:                "r_block_ads",
			Order:             2,
			Name:              "Block Ads",
			Enabled:           true,
			SourceGroups:      []string{"grp_staff"},
			URLGroupIDs:       []string{"urlgrp_ads"},
			Action:            "deny",
			BlockMessage:      "Ads are blocked",
		},
		{
			ID:                "r_block_exe",
			Order:             3,
			Name:              "Block Executables",
			Enabled:           true,
			BlockedExtensions: []string{".exe", ".msi"},
			BlockedMIMEs:      []string{"application/x-dosexec"},
			TimeIntervalID:    "ti_workhours",
			Action:            "deny",
		},
		{
			ID:          "r_log_torrent",
			Order:       4,
			Name:        "Log Torrent Apps",
			Enabled:     true,
			AppIDs:      []string{"BitTorrent"},
			Action:      "log_only",
		},
	}

	workTime := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) // Monday 12:00
	weekendTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) // Sunday 12:00

	// 1. Recursive URLGroup (urlgrp_auto_upd -> urlgrp_apple_upd) allow for IT user
	dec := EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "https://swscan.apple.com/catalog.sucatalog",
		User: "sysadmin",
	}, workTime)
	if !dec.Allowed || dec.RuleID != "r_allow_it" {
		t.Fatalf("expected IT update allow, got %+v", dec)
	}

	// 2. Wildcard URLGroup (urlgrp_ads) deny for staff user
	dec = EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "http://ad.doubleclick.net/pixel.js",
		User: "ivan",
	}, workTime)
	if dec.Allowed || dec.RuleID != "r_block_ads" || dec.BlockMessage != "Ads are blocked" {
		t.Fatalf("expected ads block for ivan, got %+v", dec)
	}

	// 3. Extension block during workhours, allowed on weekend
	dec = EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "http://files.example.com/setup.exe",
		User: "ivan",
	}, workTime)
	if dec.Allowed || dec.RuleID != "r_block_exe" {
		t.Fatalf("expected .exe block during workhours, got %+v", dec)
	}
	dec = EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "http://files.example.com/setup.exe",
		User: "ivan",
	}, weekendTime)
	if !dec.Allowed {
		t.Fatalf("expected .exe allowed outside workhours, got %+v", dec)
	}

	// 4. MIME block
	dec = EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "http://files.example.com/download?id=1",
		MIME: "application/x-dosexec; charset=binary",
	}, workTime)
	if dec.Allowed || dec.RuleID != "r_block_exe" {
		t.Fatalf("expected MIME block, got %+v", dec)
	}

	// 5. AppID log_only
	dec = EvaluateContentFilter(cfg, ContentFilterInput{
		URL: "https://tracker.utorrent.com/announce",
	}, workTime)
	if !dec.Allowed || dec.Action != "log_only" || dec.RuleID != "r_log_torrent" {
		t.Fatalf("expected log_only for BitTorrent domain, got %+v", dec)
	}
}

func TestTransparentProxyContentFilterIntegration(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exe" {
			w.Header().Set("Content-Type", "application/x-dosexec")
			_, _ = w.Write([]byte("MZ"))
			return
		}
		_, _ = w.Write([]byte("clean-ok"))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	cfg := config.DefaultConfig()
	cfg.ContentFilter.Enabled = true
	cfg.ContentFilter.Rules = []config.ContentFilterRule{
		{
			ID:           "cf_ads",
			Order:        1,
			Name:         "Block Banner",
			Enabled:      true,
			URLPatterns:  []string{"*/banner*"},
			Action:       "deny",
			BlockMessage: "No banners",
		},
		{
			ID:           "cf_mime",
			Order:        2,
			Name:         "Block EXE MIME",
			Enabled:      true,
			BlockedMIMEs: []string{"application/x-dosexec"},
			Action:       "deny",
		},
	}

	var eventsCount int
	p := New(func() *config.Config { return cfg }, nil, nil)
	p.ResolveOriginalDst = func(_ net.Conn) (string, error) { return upAddr, nil }
	p.OnContentFilter = func(_, _, _, _, _, _ string) {
		eventsCount++
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.ServeHTTP(ctx, ln) }()

	// Blocked by URL pattern before dialing upstream
	body, status := doRawHTTPGet(t, ln.Addr().String(), "example.com", "/banner.js")
	if status != 403 || !strings.Contains(body, "Block Banner") {
		t.Fatalf("expected 403 content filter block, got %d %q", status, body)
	}

	// Allowed clean request
	body, status = doRawHTTPGet(t, ln.Addr().String(), "example.com", "/index.html")
	if status != 200 || body != "clean-ok" {
		t.Fatalf("expected 200 clean-ok, got %d %q", status, body)
	}
	if eventsCount != 1 {
		t.Fatalf("expected 1 content filter event, got %d", eventsCount)
	}
}

func TestReverseProxyHTTPSNIAndPolicy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "upstream:%s:%s", r.Host, r.Header.Get("X-Forwarded-Proto"))
	}))
	defer upstream.Close()

	certStore := security.NewCertStore(t.TempDir())
	meta, err := certStore.GenerateSelfSigned("cert_app", "App Cert", []string{"app.example.com"})
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Definitions.SSLCertificates = []config.SSLCertificateMeta{
		{ID: meta.ID, Name: meta.Name, Source: meta.Source, Domains: meta.Domains},
	}
	cfg.Definitions.IPGroups = []config.IPGroup{
		{ID: "ipgrp_local", Name: "Localhost", CIDRs: []string{"127.0.0.1/32"}},
		{ID: "ipgrp_other", Name: "Other", CIDRs: []string{"10.99.0.0/24"}},
	}

	httpPort := freePort(t)
	httpsPort := freePort(t)
	cfg.ReverseProxy = config.ReverseProxyConfig{
		Enabled:   true,
		HTTPPort:  httpPort,
		HTTPSPort: httpsPort,
		Rules: []config.ReverseProxyRule{
			{
				ID:              "rp1",
				Name:            "App",
				Enabled:         true,
				Host:            "app.example.com",
				UpstreamURL:     upstream.URL,
				CertID:          "cert_app",
				ForceHTTPS:      true,
				PreserveHost:    true,
				AllowedIPGroups: []string{"ipgrp_local"},
				WebSocket:       false,
			},
			{
				ID:              "rp2",
				Name:            "BlockedIP",
				Enabled:         true,
				Host:            "restricted.example.com",
				UpstreamURL:     upstream.URL,
				AllowedIPGroups: []string{"ipgrp_other"},
			},
		},
	}

	rp := NewReverseProxy(func() *config.Config { return cfg }, certStore, "127.0.0.1")
	if err := rp.Apply(cfg); err != nil {
		t.Fatalf("rp.Apply: %v", err)
	}
	defer func() { _ = rp.Stop() }()

	st := rp.Status()
	if !st.Running || st.ActiveRules != 2 {
		t.Fatalf("unexpected reverse proxy status: %+v", st)
	}

	// 1. HTTP ForceHTTPS -> 301 redirect
	noRedirClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       3 * time.Second,
	}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/hello", httpPort), nil)
	req.Host = "app.example.com"
	resp, err := noRedirClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP ForceHTTPS request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("expected 301 ForceHTTPS, got %d", resp.StatusCode)
	}

	// 2. HTTPS SNI termination + PreserveHost + X-Forwarded-Proto
	tlsClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "app.example.com",
				InsecureSkipVerify: true,
			},
		},
	}
	reqHTTPS, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/hello", httpsPort), nil)
	reqHTTPS.Host = "app.example.com"
	respHTTPS, err := tlsClient.Do(reqHTTPS)
	if err != nil {
		t.Fatalf("HTTPS SNI request failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(respHTTPS.Body)
	_ = respHTTPS.Body.Close()
	if respHTTPS.StatusCode != 200 || string(bodyBytes) != "upstream:app.example.com:https" {
		t.Fatalf("unexpected HTTPS SNI response: %d %q", respHTTPS.StatusCode, string(bodyBytes))
	}

	// 3. AllowedIPGroups block (403)
	reqBlocked, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", httpPort), nil)
	reqBlocked.Host = "restricted.example.com"
	respBlocked, err := noRedirClient.Do(reqBlocked)
	if err != nil {
		t.Fatalf("blocked IP request failed: %v", err)
	}
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed IP group, got %d", respBlocked.StatusCode)
	}

	// 4. WebSocket disabled -> 403
	reqWS, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/ws", httpsPort), nil)
	reqWS.Host = "app.example.com"
	reqWS.Header.Set("Upgrade", "websocket")
	respWS, err := tlsClient.Do(reqWS)
	if err != nil {
		t.Fatalf("WS request failed: %v", err)
	}
	_ = respWS.Body.Close()
	if respWS.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when WebSocket disabled, got %d", respWS.StatusCode)
	}
}

func TestExplicitProxyHTTPConnectAuthAndAV(t *testing.T) {
	clamAddr := startMockClamd(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/virus" {
			_, _ = w.Write([]byte(mockMalwareSample))
			return
		}
		_, _ = w.Write([]byte("explicit-ok"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	cfg := config.DefaultConfig()
	epPort := freePort(t)
	cfg.ExplicitProxy = config.ExplicitProxyConfig{
		Enabled:           true,
		ListenPort:        epPort,
		RequireAuth:       true,
		AllowedInterfaces: []string{"eth1"},
	}
	cfg.ContentFilter = config.ContentFilterConfig{
		Enabled: true,
		Rules: []config.ContentFilterRule{
			{
				ID:          "cf_block_social",
				Order:       1,
				Name:        "Block Example Blocked",
				Enabled:     true,
				URLPatterns: []string{"*blocked.example.com*"},
				Action:      "deny",
			},
		},
	}
	cfg.Antivirus.ClamAVEnabled = true
	cfg.Antivirus.ClamAVAddress = clamAddr
	cfg.Antivirus.ClamAVFailPolicy = "fail_closed"

	ep := NewExplicitProxy(func() *config.Config { return cfg }, "127.0.0.1")
	if err := ep.Apply(cfg); err != nil {
		t.Fatalf("ep.Apply: %v", err)
	}
	defer func() { _ = ep.Stop() }()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", epPort))
	unauthClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	// 1. Missing Proxy-Authorization -> 407
	resp407, err := unauthClient.Get(upstream.URL + "/clean")
	if err != nil {
		t.Fatalf("unauth GET failed: %v", err)
	}
	_ = resp407.Body.Close()
	if resp407.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 Proxy Authentication Required, got %d", resp407.StatusCode)
	}

	authProxyURL, _ := url.Parse(fmt.Sprintf("http://ivan:%s@127.0.0.1:%d", config.InitialAdminAccess(), epPort))
	authClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(authProxyURL)},
		Timeout:   3 * time.Second,
	}

	// 2. Authenticated clean HTTP GET -> 200
	respOK, err := authClient.Get(upstream.URL + "/clean")
	if err != nil {
		t.Fatalf("auth GET failed: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != 200 || string(bodyOK) != "explicit-ok" {
		t.Fatalf("expected 200 explicit-ok, got %d %q", respOK.StatusCode, string(bodyOK))
	}

	// 3. Authenticated infected HTTP GET -> 403 ClamAV block
	respAV, err := authClient.Get(upstream.URL + "/virus")
	if err != nil {
		t.Fatalf("auth AV GET failed: %v", err)
	}
	bodyAV, _ := io.ReadAll(respAV.Body)
	_ = respAV.Body.Close()
	if respAV.StatusCode != 403 || !strings.Contains(string(bodyAV), "Eicar-Test-Signature") {
		t.Fatalf("expected 403 ClamAV block, got %d %q", respAV.StatusCode, string(bodyAV))
	}

	// 4. CONNECT tunnel blocked by ContentFilter
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", epPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	authCred := base64.StdEncoding.EncodeToString([]byte("ivan:" + config.InitialAdminAccess()))
	_, _ = fmt.Fprintf(conn, "CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", authCred)
	respCF, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	_ = conn.Close()
	if err != nil || respCF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 CONNECT ContentFilter block, err=%v resp=%+v", err, respCF)
	}

	// 5. CONNECT tunnel allowed to upstream
	conn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", epPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	defer conn2.Close()
	_, _ = fmt.Fprintf(conn2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", upURL.Host, upURL.Host, authCred)
	br := bufio.NewReader(conn2)
	respConn, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || respConn.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection Established, err=%v resp=%+v", err, respConn)
	}
	_, _ = io.WriteString(conn2, "GET /clean HTTP/1.1\r\nHost: "+upURL.Host+"\r\nConnection: close\r\n\r\n")
	if cw, ok := conn2.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	tunnelResp, _ := io.ReadAll(br)
	if !strings.Contains(string(tunnelResp), "explicit-ok") {
		t.Fatalf("expected tunneled explicit-ok, got %q", string(tunnelResp))
	}

	st := ep.Status()
	if !st.Running || st.ConnectTotal < 2 || st.AuthDeniedTotal < 1 || st.CFBlockedTotal < 1 || st.AVBlockedTotal < 1 {
		t.Fatalf("unexpected explicit proxy status counters: %+v", st)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestStage10EdgeCasesAndCoverage(t *testing.T) {
	// 1. Disabled ContentFilter & scheme-less / RedirectURL / overnight interval / MIME wildcard
	if dec := EvaluateContentFilter(nil, ContentFilterInput{URL: "example.com"}, time.Now()); !dec.Allowed {
		t.Fatalf("expected allow for nil config")
	}
	cfg := config.DefaultConfig()
	if dec := EvaluateContentFilter(cfg, ContentFilterInput{URL: "example.com"}, time.Now()); !dec.Allowed {
		t.Fatalf("expected allow when disabled")
	}

	cfg.Definitions.TimeIntervals = append(cfg.Definitions.TimeIntervals, config.TimeInterval{
		ID:        "ti_night",
		Name:      "Night",
		Days:      []string{"mon"},
		StartTime: "22:00",
		EndTime:   "06:00",
	})
	cfg.ContentFilter.Enabled = true
	cfg.ContentFilter.Rules = []config.ContentFilterRule{
		{
			ID:             "r_redir",
			Order:          1,
			Name:           "Redirect Social",
			Enabled:        true,
			Users:          []string{"ivan"},
			URLPatterns:    []string{"*.social.example.com"},
			TimeIntervalID: "ti_night",
			Action:         "deny",
			RedirectURL:    "https://portal.local/blocked",
		},
		{
			ID:           "r_video",
			Order:        2,
			Name:         "Log Video",
			Enabled:      true,
			BlockedMIMEs: []string{"video/*"},
			Action:       "log_only",
		},
	}

	nightTime := time.Date(2026, 12, 14, 23, 30, 0, 0, time.UTC) // Monday 23:30
	dec := EvaluateContentFilter(cfg, ContentFilterInput{
		URL:  "social.example.com/feed",
		User: "ivan",
	}, nightTime)
	if dec.Allowed || dec.RedirectURL != "https://portal.local/blocked" {
		t.Fatalf("expected redirect block, got %+v", dec)
	}

	var rawBuf strings.Builder
	WriteContentFilterBlockResponse(&rawBuf, dec, "social.example.com", "http://social.example.com/feed")
	if !strings.Contains(rawBuf.String(), "302 Found") {
		t.Fatalf("expected 302 redirect response, got %q", rawBuf.String())
	}

	decVideo := EvaluateContentFilter(cfg, ContentFilterInput{
		Host: "cdn.example.com",
		MIME: "video/mp4",
	}, nightTime)
	if !decVideo.Allowed || decVideo.Action != "log_only" {
		t.Fatalf("expected log_only for video/*, got %+v", decVideo)
	}

	// 2. ReverseProxy wildcard host, IP range, 404, idempotent Apply & Stop
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	cfg.Definitions.IPGroups = append(cfg.Definitions.IPGroups, config.IPGroup{
		ID:    "ipgrp_range",
		Name:  "LoopbackRange",
		CIDRs: []string{"127.0.0.1-127.0.0.2"},
	})
	httpPort := freePort(t)
	cfg.ReverseProxy = config.ReverseProxyConfig{
		Enabled:  true,
		HTTPPort: httpPort,
		Rules: []config.ReverseProxyRule{
			{
				ID:              "rp_wild",
				Name:            "Wildcard",
				Enabled:         true,
				Host:            "*.wild.local",
				UpstreamURL:     upstream.URL,
				AllowedIPGroups: []string{"ipgrp_range"},
			},
		},
	}
	rp := NewReverseProxy(func() *config.Config { return cfg }, nil, "127.0.0.1")
	if err := rp.Apply(cfg); err != nil {
		t.Fatalf("rp.Apply: %v", err)
	}
	if err := rp.Apply(cfg); err != nil {
		t.Fatalf("rp.Apply idempotent: %v", err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	req404, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", httpPort), nil)
	req404.Host = "unknown.local"
	r404, err := client.Do(req404)
	if err != nil || r404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown host, err=%v resp=%+v", err, r404)
	}
	_ = r404.Body.Close()

	reqWild, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", httpPort), nil)
	reqWild.Host = "sub.wild.local"
	rWild, err := client.Do(reqWild)
	if err != nil || rWild.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for wildcard+IP-range, err=%v resp=%+v", err, rWild)
	}
	_ = rWild.Body.Close()
	_ = rp.Stop()

	// 3. ExplicitProxy disabled status, isExplicitAVExempt, SetSessionLookup
	cfg.Antivirus.ExemptGroups = []string{"grp_it"}
	cfg.Antivirus.SSLBypassDomains = []string{"trusted.local"}
	if !isExplicitAVExempt(cfg, []string{"grp_it"}, "example.com") {
		t.Fatalf("expected group exempt")
	}
	if !isExplicitAVExempt(cfg, nil, "sub.trusted.local") {
		t.Fatalf("expected domain exempt")
	}
	ep := NewExplicitProxy(func() *config.Config { return cfg }, "127.0.0.1")
	if st := ep.Status(); st.Running {
		t.Fatalf("expected not running")
	}
	p := New(func() *config.Config { return cfg }, nil, nil)
	p.SetSessionLookup(func(string) (string, []string) { return "ivan", []string{"grp_staff"} })
	if u, g := p.resolveSessionUserAndGroups("192.168.10.2"); u != "ivan" || len(g) != 1 {
		t.Fatalf("unexpected session lookup: %q %v", u, g)
	}
	var cfEvents int
	p.OnContentFilter = func(_, _, _, _, _, _ string) { cfEvents++ }
	if !p.checkContentFilter(nil, cfg, "192.168.10.2", "cdn.example.com", "http://cdn.example.com/v.mp4", "video/mp4") {
		t.Fatalf("expected log_only to allow")
	}
	if cfEvents != 1 {
		t.Fatalf("expected 1 log_only event, got %d", cfEvents)
	}

	// 4. ExplicitProxy idempotent Apply, log_only, RedirectURL
	epPort := freePort(t)
	cfg.ExplicitProxy = config.ExplicitProxyConfig{Enabled: true, ListenPort: epPort}
	cfg.ContentFilter.Rules = []config.ContentFilterRule{
		{ID: "r_redir_ep", Order: 1, Name: "Redirect", Enabled: true, URLPatterns: []string{"*redir.local*"}, Action: "deny", RedirectURL: "https://portal.local/denied"},
		{ID: "r_log_ep", Order: 2, Name: "Log", Enabled: true, URLPatterns: []string{"*log.local*"}, Action: "log_only"},
	}
	ep.OnContentFilter = func(_, _, _, _, _, _ string) { cfEvents++ }
	if err := ep.Apply(cfg); err != nil {
		t.Fatalf("ep.Apply: %v", err)
	}
	if err := ep.Apply(cfg); err != nil {
		t.Fatalf("ep.Apply idempotent: %v", err)
	}
	defer func() { _ = ep.Stop() }()

	epURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", epPort))
	epClient := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(epURL)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Second,
	}
	rRedir, err := epClient.Get("http://redir.local/test")
	if err != nil || rRedir.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from ExplicitProxy, err=%v resp=%+v", err, rRedir)
	}
	_ = rRedir.Body.Close()

	upHost := strings.TrimPrefix(upstream.URL, "http://")
	rLog, err := epClient.Get("http://" + upHost + "/log.local")
	if err != nil || rLog.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 log_only from ExplicitProxy, err=%v resp=%+v", err, rLog)
	}
	_ = rLog.Body.Close()

	// 5. ExplicitProxy MIME block + invalid auth + missing CONNECT target + disabled ServeHTTP
	cfg.ContentFilter.Rules = append(cfg.ContentFilter.Rules, config.ContentFilterRule{
		ID:           "r_mime_ep",
		Order:        3,
		Name:         "Block Plain MIME",
		Enabled:      true,
		BlockedMIMEs: []string{"text/plain"},
		Action:       "deny",
	})
	rMime, err := epClient.Get("http://" + upHost + "/clean")
	if err != nil || rMime.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 MIME block from ExplicitProxy, err=%v resp=%+v", err, rMime)
	}
	_ = rMime.Body.Close()

	cfg.ExplicitProxy.RequireAuth = true
	if _, _, ok := ep.authenticate(cfg, "Basic !!!"); ok {
		t.Fatalf("expected invalid base64 auth to fail")
	}
	if _, _, ok := ep.authenticate(cfg, "Basic "+base64.StdEncoding.EncodeToString([]byte("ivan:wrongpass"))); ok {
		t.Fatalf("expected wrong password auth to fail")
	}
	rec400 := httptest.NewRecorder()
	ep.handleConnect(rec400, &http.Request{Method: http.MethodConnect}, cfg, "127.0.0.1", "", nil)
	if rec400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty CONNECT host, got %d", rec400.Code)
	}
	cfg.ExplicitProxy.Enabled = false
	rec503 := httptest.NewRecorder()
	ep.ServeHTTP(rec503, &http.Request{Method: http.MethodGet})
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ExplicitProxy disabled, got %d", rec503.Code)
	}

	// 6. ReverseProxy lookupCertificate error paths & disabled Handler
	if _, err := rp.lookupCertificate("app.example.com"); err == nil {
		t.Fatalf("expected error when certStore is nil")
	}
	rpWithStore := NewReverseProxy(func() *config.Config { return cfg }, security.NewCertStore(t.TempDir()), "127.0.0.1")
	if _, err := rpWithStore.lookupCertificate("unknown.local"); err == nil {
		t.Fatalf("expected error for unknown SNI")
	}
	if _, err := rpWithStore.lookupCertificate("sub.wild.local"); err == nil {
		t.Fatalf("expected error when certId is empty")
	}
	cfg.ReverseProxy.Enabled = false
	recRP503 := httptest.NewRecorder()
	rpWithStore.Handler(false).ServeHTTP(recRP503, httptest.NewRequest(http.MethodGet, "http://sub.wild.local/", nil))
	if recRP503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ReverseProxy disabled, got %d", recRP503.Code)
	}

	// 7. ExplicitProxy DialUpstream error -> 502
	cfg.ExplicitProxy.Enabled = true
	cfg.ExplicitProxy.RequireAuth = false
	cfg.ContentFilter.Enabled = false
	epFail := NewExplicitProxy(func() *config.Config { return cfg }, "127.0.0.1")
	epFail.DialUpstream = func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("dial refused")
	}
	rec502 := httptest.NewRecorder()
	epFail.ServeHTTP(rec502, httptest.NewRequest(http.MethodGet, "http://unreachable.local/test", nil))
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream dial error, got %d", rec502.Code)
	}
	rec502Conn := httptest.NewRecorder()
	epFail.ServeHTTP(rec502Conn, httptest.NewRequest(http.MethodConnect, "unreachable.local:443", nil))
	if rec502Conn.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on CONNECT dial error, got %d", rec502Conn.Code)
	}
}

func TestReverseProxyForceHTTPSNoOpenRedirect(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ReverseProxy = config.ReverseProxyConfig{
		Enabled:   true,
		HTTPPort:  80,
		HTTPSPort: 443,
		Rules: []config.ReverseProxyRule{
			{
				ID:          "rp_app",
				Name:        "App",
				Enabled:     true,
				Host:        "app.company.local",
				UpstreamURL: "http://127.0.0.1:8088",
				ForceHTTPS:  true,
			},
		},
	}
	rp := NewReverseProxy(func() *config.Config { return cfg }, nil, "127.0.0.1")

	for _, maliciousPath := range []string{"//evil.com/phish", "/\\evil.com/phish", "///evil.com"} {
		req := httptest.NewRequest(http.MethodGet, "http://app.company.local/", nil)
		req.Host = "app.company.local"
		req.URL.Path = maliciousPath
		rec := httptest.NewRecorder()
		rp.Handler(false).ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("path %q: expected 301, got %d", maliciousPath, rec.Code)
		}
		loc := rec.Header().Get("Location")
		parsed, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("path %q: invalid redirect Location %q: %v", maliciousPath, loc, err)
		}
		if parsed.Scheme != "https" || parsed.Host != "app.company.local" {
			t.Fatalf("path %q: open redirect detected! Location=%q", maliciousPath, loc)
		}
		if strings.HasPrefix(parsed.Path, "//") {
			t.Fatalf("path %q: unsanitized double-slash path in Location=%q", maliciousPath, loc)
		}
	}

	// Cover empty and non-slash-prefixed paths in sanitizeRedirectPath
	if got := sanitizeRedirectPath(""); got != "/" {
		t.Fatalf("sanitizeRedirectPath(\"\") = %q, want \"/\"", got)
	}
	if got := sanitizeRedirectPath("login"); got != "/login" {
		t.Fatalf("sanitizeRedirectPath(\"login\") = %q, want \"/login\"", got)
	}

	// Cover relative URL normalization in normalizeCFTarget (with and without Host)
	h1, p1, u1, ext1 := normalizeCFTarget("/ads/banner.js", "cdn.example.com")
	if h1 != "cdn.example.com" || p1 != "/ads/banner.js" || u1 != "cdn.example.com/ads/banner.js" || ext1 != ".js" {
		t.Fatalf("unexpected normalizeCFTarget with host: host=%q path=%q url=%q ext=%q", h1, p1, u1, ext1)
	}
	h2, p2, u2, _ := normalizeCFTarget("/local/path", "")
	if h2 != "localhost" || p2 != "/local/path" || u2 != "localhost/local/path" {
		t.Fatalf("unexpected normalizeCFTarget without host: host=%q path=%q url=%q", h2, p2, u2)
	}
}
