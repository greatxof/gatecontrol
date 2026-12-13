package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
)

// Stats holds runtime counters for the transparent antivirus/SSL/content-filter proxy.
type Stats struct {
	RequestsTotal  uint64 `json:"requestsTotal"`
	ScannedTotal   uint64 `json:"scannedTotal"`
	BlockedTotal   uint64 `json:"blockedTotal"`
	CFBlockedTotal uint64 `json:"cfBlockedTotal"`
	BypassedTotal  uint64 `json:"bypassedTotal"`
	ErrorsTotal    uint64 `json:"errorsTotal"`
}

// Proxy implements a transparent HTTP/HTTPS (optional MITM) antivirus & content-filter proxy.
type Proxy struct {
	getConfig          func() *config.Config
	caMgr              *antivirus.CAManager
	lookupGroups       func(srcIP string) []string
	lookupUser         func(srcIP string) (string, []string)
	ResolveOriginalDst func(conn net.Conn) (string, error)
	DialUpstream       func(ctx context.Context, network, addr string) (net.Conn, error)
	UpstreamTLSConfig  *tls.Config
	OnBlock            func(srcIP, host, signature, errMsg string)
	OnContentFilter    ContentFilterSink

	certMu    sync.RWMutex
	certCache map[string]*tls.Certificate

	requestsTotal  atomic.Uint64
	scannedTotal   atomic.Uint64
	blockedTotal   atomic.Uint64
	cfBlockedTotal atomic.Uint64
	bypassedTotal  atomic.Uint64
	errorsTotal    atomic.Uint64
	lastErr        atomic.Value
}

// New constructs a transparent HTTP/HTTPS proxy wired to config, Root CA, and user groups.
func New(getConfig func() *config.Config, caMgr *antivirus.CAManager, lookupGroups func(srcIP string) []string) *Proxy {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &Proxy{
		getConfig:          getConfig,
		caMgr:              caMgr,
		lookupGroups:       lookupGroups,
		ResolveOriginalDst: GetOriginalDst,
		DialUpstream:       dialer.DialContext,
		certCache:          make(map[string]*tls.Certificate, 64),
	}
}

// SetSessionLookup configures a resolver returning (username, groups) for a client IP.
func (p *Proxy) SetSessionLookup(fn func(srcIP string) (string, []string)) {
	p.lookupUser = fn
}

func (p *Proxy) recordError(err error) {
	p.errorsTotal.Add(1)
	if err != nil {
		p.lastErr.Store(err.Error())
	}
}

// LastError returns the most recent proxy error message, if any.
func (p *Proxy) LastError() string {
	v, _ := p.lastErr.Load().(string)
	return v
}

// Stats returns a snapshot of proxy counters.
func (p *Proxy) Stats() Stats {
	return Stats{
		RequestsTotal:  p.requestsTotal.Load(),
		ScannedTotal:   p.scannedTotal.Load(),
		BlockedTotal:   p.blockedTotal.Load(),
		CFBlockedTotal: p.cfBlockedTotal.Load(),
		BypassedTotal:  p.bypassedTotal.Load(),
		ErrorsTotal:    p.errorsTotal.Load(),
	}
}

// ServeHTTP accepts transparent HTTP connections until ctx is canceled.
func (p *Proxy) ServeHTTP(ctx context.Context, ln net.Listener) error {
	return p.serveLoop(ctx, ln, p.handleHTTPConn)
}

// ServeHTTPS accepts transparent HTTPS connections until ctx is canceled.
func (p *Proxy) ServeHTTPS(ctx context.Context, ln net.Listener) error {
	return p.serveLoop(ctx, ln, p.handleHTTPSConn)
}

func (p *Proxy) serveLoop(ctx context.Context, ln net.Listener, handler func(context.Context, net.Conn)) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go handler(ctx, conn)
	}
}

func (p *Proxy) handleHTTPConn(ctx context.Context, clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(60 * time.Second))

	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	cfg := p.currentConfig()
	p.requestsTotal.Add(1)
	host := stripPort(req.Host)
	if host == "" && req.URL != nil {
		host = stripPort(req.URL.Host)
	}
	srcIP := ""
	if clientConn.RemoteAddr() != nil {
		srcIP = stripPort(clientConn.RemoteAddr().String())
	}
	fullURL := buildRequestURL("http", host, req)
	if !p.checkContentFilter(clientConn, cfg, srcIP, host, fullURL, "") {
		return
	}

	targetAddr := p.resolveTargetAddr(clientConn, req.Host, "80")
	if targetAddr == "" {
		p.errorsTotal.Add(1)
		return
	}

	upConn, err := p.DialUpstream(ctx, "tcp", targetAddr)
	if err != nil {
		p.errorsTotal.Add(1)
		return
	}
	defer upConn.Close()

	if p.shouldBypass(cfg, clientConn.RemoteAddr(), host) {
		p.bypassedTotal.Add(1)
		if err := req.Write(upConn); err != nil {
			p.errorsTotal.Add(1)
			return
		}
		spliceConns(clientConn, upConn, br)
		return
	}

	p.forwardAndScanHTTP(ctx, clientConn, upConn, req, cfg, host, srcIP, fullURL)
}

func (p *Proxy) handleHTTPSConn(ctx context.Context, clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(60 * time.Second))

	peekBuf := make([]byte, 4096)
	n, err := clientConn.Read(peekBuf)
	if n == 0 && err != nil {
		return
	}
	helloBytes := peekBuf[:n]
	prefixed := &prefixConn{Conn: clientConn, reader: io.MultiReader(bytes.NewReader(helloBytes), clientConn)}

	sni, _ := appcontrol.ExtractTLSSNI(helloBytes)
	targetAddr := p.resolveTargetAddr(clientConn, sni, "443")
	if targetAddr == "" {
		p.errorsTotal.Add(1)
		return
	}

	cfg := p.currentConfig()
	p.requestsTotal.Add(1)
	srcIP := ""
	if clientConn.RemoteAddr() != nil {
		srcIP = stripPort(clientConn.RemoteAddr().String())
	}
	if sni != "" && cfg != nil && cfg.ContentFilter.Enabled {
		if !p.checkContentFilter(nil, cfg, srcIP, sni, "https://"+sni+"/", "") {
			return
		}
	}
	if !p.canInspectHTTPS(cfg, clientConn.RemoteAddr(), sni) {
		p.bypassedTotal.Add(1)
		upConn, dialErr := p.DialUpstream(ctx, "tcp", targetAddr)
		if dialErr != nil {
			p.errorsTotal.Add(1)
			return
		}
		defer upConn.Close()
		spliceConns(prefixed, upConn, nil)
		return
	}

	leaf, err := p.getOrMintLeafCert(sni)
	if err != nil {
		p.errorsTotal.Add(1)
		return
	}

	tlsClient := tls.Server(prefixed, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsClient.HandshakeContext(ctx); err != nil {
		p.errorsTotal.Add(1)
		return
	}
	defer tlsClient.Close()

	br := bufio.NewReader(tlsClient)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	rawUp, err := p.DialUpstream(ctx, "tcp", targetAddr)
	if err != nil {
		p.errorsTotal.Add(1)
		return
	}
	defer rawUp.Close()

	upTLS := p.upstreamTLSConfig(sni)
	tlsUp := tls.Client(rawUp, upTLS)
	if err := tlsUp.HandshakeContext(ctx); err != nil {
		p.errorsTotal.Add(1)
		return
	}
	defer tlsUp.Close()

	host := stripPort(req.Host)
	if host == "" {
		host = sni
	}
	fullURL := buildRequestURL("https", host, req)
	if !p.checkContentFilter(tlsClient, cfg, srcIP, host, fullURL, "") {
		return
	}
	p.forwardAndScanHTTP(ctx, tlsClient, tlsUp, req, cfg, host, srcIP, fullURL)
}

func (p *Proxy) forwardAndScanHTTP(ctx context.Context, clientWriter io.Writer, upConn io.ReadWriteCloser, req *http.Request, cfg *config.Config, host, srcIP, fullURL string) {
	if req.URL != nil && req.URL.IsAbs() {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	if err := req.Write(upConn); err != nil {
		p.recordError(err)
		return
	}

	upReader := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(upReader, req)
	if err != nil {
		p.recordError(err)
		return
	}
	defer resp.Body.Close()

	if cfg != nil && cfg.ContentFilter.Enabled {
		if mimeType := resp.Header.Get("Content-Type"); mimeType != "" {
			if !p.checkContentFilter(clientWriter, cfg, srcIP, host, fullURL, mimeType) {
				return
			}
		}
	}

	av := cfg.Antivirus
	maxBytes := int64(av.ClamAVMaxFileSizeMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 25 * 1024 * 1024
	}

	if resp.ContentLength > maxBytes {
		p.bypassedTotal.Add(1)
		_ = resp.Write(clientWriter)
		return
	}

	bodyBuf, exceeded, readErr := readUpToLimit(resp.Body, maxBytes)
	if readErr != nil {
		p.recordError(readErr)
		return
	}
	if exceeded {
		p.bypassedTotal.Add(1)
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBuf), resp.Body))
		_ = resp.Write(clientWriter)
		return
	}

	p.scannedTotal.Add(1)
	client := antivirus.NewClamAVClient(av.ClamAVAddress, av.ClamAVTimeoutSec, av.ClamAVMaxFileSizeMB, av.ClamAVFailPolicy)
	scanRes := client.ScanStream(ctx, bytes.NewReader(bodyBuf), int64(len(bodyBuf)))
	if scanRes.Action == "block" {
		p.blockedTotal.Add(1)
		if p.OnBlock != nil {
			p.OnBlock(srcIP, host, scanRes.Signature, scanRes.Error)
		}
		writeBlockResponse(clientWriter, host, scanRes.Signature, scanRes.Error)
		return
	}

	resp.Body = io.NopCloser(bytes.NewReader(bodyBuf))
	resp.ContentLength = int64(len(bodyBuf))
	resp.Header.Del("Transfer-Encoding")
	_ = resp.Write(clientWriter)
}

func readUpToLimit(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			if int64(buf.Len()+n) > limit {
				buf.Write(chunk[:n])
				return buf.Bytes(), true, nil
			}
			buf.Write(chunk[:n])
		}
		if err == io.EOF {
			return buf.Bytes(), false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
}

func writeBlockResponse(w io.Writer, host, signature, errMsg string) {
	body := RenderBlockPage(host, signature, errMsg)
	hdr := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nX-GateControl-AV: blocked\r\n\r\n",
		len(body),
	)
	_, _ = io.WriteString(w, hdr)
	_, _ = io.WriteString(w, body)
}

// RenderBlockPage returns a self-contained HTML block page showing the threat signature.
func RenderBlockPage(host, signature, errMsg string) string {
	safeHost := html.EscapeString(host)
	if safeHost == "" {
		safeHost = "unknown"
	}
	reason := "Malware signature detected"
	detail := html.EscapeString(signature)
	if detail == "" {
		reason = "Antivirus inspection failed (fail-closed policy)"
		detail = html.EscapeString(errMsg)
		if detail == "" {
			detail = "ClamAV scanner unavailable"
		}
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GateControl — Access Blocked</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:40px 16px}
.card{max-width:560px;margin:40px auto;background:#1e293b;border:1px solid #ef4444;border-radius:12px;padding:28px}
h1{margin:0 0 12px;font-size:22px;color:#f87171}
p{line-height:1.5;color:#cbd5e1}
.meta{background:#0f172a;border-radius:8px;padding:12px 16px;margin-top:16px;font-family:monospace;font-size:14px}
</style>
</head>
<body>
<div class="card">
<h1>Blocked by GateControl Antivirus</h1>
<p>%s</p>
<div class="meta">
<div><strong>Host:</strong> %s</div>
<div><strong>Signature / Detail:</strong> %s</div>
</div>
</div>
</body>
</html>`, reason, safeHost, detail)
}

func (p *Proxy) currentConfig() *config.Config {
	if p.getConfig == nil {
		return nil
	}
	return p.getConfig()
}

func (p *Proxy) resolveTargetAddr(conn net.Conn, hostHint, defaultPort string) string {
	if p.ResolveOriginalDst != nil {
		if dst, err := p.ResolveOriginalDst(conn); err == nil && dst != "" {
			return dst
		}
	}
	h := strings.TrimSpace(hostHint)
	if h == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	return net.JoinHostPort(h, defaultPort)
}

func (p *Proxy) shouldBypass(cfg *config.Config, remoteAddr net.Addr, host string) bool {
	if cfg == nil || !cfg.Antivirus.ClamAVEnabled {
		return true
	}
	if p.isClientExempt(cfg, remoteAddr) {
		return true
	}
	return antivirus.ShouldBypass(host, cfg.Antivirus.SSLBypassDomains)
}

func (p *Proxy) canInspectHTTPS(cfg *config.Config, remoteAddr net.Addr, sni string) bool {
	if cfg == nil || !cfg.Antivirus.ClamAVEnabled || !cfg.Antivirus.SSLInspectionEnabled {
		return false
	}
	if sni == "" || p.caMgr == nil || !p.caMgr.Status().Exists {
		return false
	}
	if p.isClientExempt(cfg, remoteAddr) {
		return false
	}
	return !antivirus.ShouldBypass(sni, cfg.Antivirus.SSLBypassDomains)
}

func (p *Proxy) isClientExempt(cfg *config.Config, remoteAddr net.Addr) bool {
	if p.lookupGroups == nil || len(cfg.Antivirus.ExemptGroups) == 0 || remoteAddr == nil {
		return false
	}
	srcIP := stripPort(remoteAddr.String())
	groups := p.lookupGroups(srcIP)
	if len(groups) == 0 {
		return false
	}
	exempt := make(map[string]bool, len(cfg.Antivirus.ExemptGroups))
	for _, eg := range cfg.Antivirus.ExemptGroups {
		exempt[strings.ToLower(strings.TrimSpace(eg))] = true
	}
	for _, g := range groups {
		if exempt[strings.ToLower(strings.TrimSpace(g))] {
			return true
		}
	}
	return false
}

func (p *Proxy) getOrMintLeafCert(host string) (*tls.Certificate, error) {
	key := strings.ToLower(strings.TrimSpace(host))
	p.certMu.RLock()
	if cert, ok := p.certCache[key]; ok {
		p.certMu.RUnlock()
		return cert, nil
	}
	p.certMu.RUnlock()

	cert, err := p.caMgr.MintLeafCert(host)
	if err != nil {
		return nil, err
	}

	p.certMu.Lock()
	if len(p.certCache) >= 512 {
		p.certCache = make(map[string]*tls.Certificate, 64)
	}
	p.certCache[key] = cert
	p.certMu.Unlock()
	return cert, nil
}

func (p *Proxy) upstreamTLSConfig(serverName string) *tls.Config {
	if p.UpstreamTLSConfig != nil {
		clone := p.UpstreamTLSConfig.Clone()
		if clone.ServerName == "" {
			clone.ServerName = serverName
		}
		if clone.MinVersion == 0 {
			clone.MinVersion = tls.VersionTLS12
		}
		return clone
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
}

func spliceConns(client net.Conn, upstream net.Conn, clientReader *bufio.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if clientReader != nil {
			_, _ = io.Copy(upstream, clientReader)
		} else {
			_, _ = io.Copy(upstream, client)
		}
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.TrimSpace(hostport)
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (p *Proxy) resolveSessionUserAndGroups(srcIP string) (string, []string) {
	if p.lookupUser != nil {
		return p.lookupUser(srcIP)
	}
	if p.lookupGroups != nil {
		return "", p.lookupGroups(srcIP)
	}
	return "", nil
}

func (p *Proxy) checkContentFilter(w io.Writer, cfg *config.Config, srcIP, host, fullURL, mimeType string) bool {
	if cfg == nil || !cfg.ContentFilter.Enabled {
		return true
	}
	user, groups := p.resolveSessionUserAndGroups(srcIP)
	dec := EvaluateContentFilter(cfg, ContentFilterInput{
		URL:    fullURL,
		Host:   host,
		User:   user,
		Groups: groups,
		MIME:   mimeType,
		SrcIP:  srcIP,
	}, time.Now())
	if dec.Action == "log_only" && dec.Matched {
		if p.OnContentFilter != nil {
			p.OnContentFilter(srcIP, user, fullURL, dec.Action, dec.RuleName, dec.Reason)
		}
		return true
	}
	if !dec.Allowed {
		p.cfBlockedTotal.Add(1)
		if p.OnContentFilter != nil {
			p.OnContentFilter(srcIP, user, fullURL, dec.Action, dec.RuleName, dec.Reason)
		}
		if w != nil {
			WriteContentFilterBlockResponse(w, dec, host, fullURL)
		}
		return false
	}
	return true
}

func buildRequestURL(scheme, host string, req *http.Request) string {
	if req == nil || req.URL == nil {
		return scheme + "://" + host + "/"
	}
	if req.URL.IsAbs() {
		return req.URL.String()
	}
	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	return scheme + "://" + host + reqPath
}
