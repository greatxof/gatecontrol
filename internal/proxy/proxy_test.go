package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/config"
)

const mockMalwareSample = "GATECONTROL-MOCK-MALWARE-PAYLOAD-TEST"

func startMockClamd(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock clamd listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockClamdConn(conn)
		}
	}()
	return ln.Addr().String()
}

func handleMockClamdConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	cmd, err := br.ReadString('\x00')
	if err != nil {
		return
	}
	cmd = strings.TrimRight(cmd, "\x00")
	if cmd == "zPING" {
		_, _ = conn.Write([]byte("PONG\x00"))
		return
	}
	if cmd != "zINSTREAM" {
		return
	}
	var payload bytes.Buffer
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		sz := binary.BigEndian.Uint32(hdr[:])
		if sz == 0 {
			break
		}
		chunk := make([]byte, sz)
		if _, err := io.ReadFull(br, chunk); err != nil {
			return
		}
		payload.Write(chunk)
	}
	if strings.Contains(payload.String(), mockMalwareSample) {
		_, _ = conn.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
		return
	}
	_, _ = conn.Write([]byte("stream: OK\x00"))
}

func TestTransparentHTTPProxy(t *testing.T) {
	clamAddr := startMockClamd(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/virus" {
			_, _ = w.Write([]byte(mockMalwareSample))
			return
		}
		_, _ = w.Write([]byte("hello clean world"))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	cfg := config.DefaultConfig()
	cfg.Antivirus.ClamAVEnabled = true
	cfg.Antivirus.ClamAVAddress = clamAddr
	cfg.Antivirus.ClamAVFailPolicy = "fail_closed"
	cfg.Antivirus.SSLBypassDomains = []string{"trusted.local"}

	p := New(func() *config.Config { return cfg }, nil, nil)
	p.ResolveOriginalDst = func(_ net.Conn) (string, error) { return upAddr, nil }
	t.Cleanup(func() { t.Logf("proxy stats: %+v lastErr=%q", p.Stats(), p.LastError()) })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.ServeHTTP(ctx, ln) }()

	// 1. Clean request -> 200
	respBody, status := doRawHTTPGet(t, ln.Addr().String(), "example.com", "/clean")
	if status != 200 || respBody != "hello clean world" {
		t.Fatalf("expected 200 clean, got status=%d body=%q", status, respBody)
	}

	// 2. Infected request -> 403 HTML block page with signature
	respBody, status = doRawHTTPGet(t, ln.Addr().String(), "example.com", "/virus")
	if status != 403 || !strings.Contains(respBody, "Eicar-Test-Signature") {
		t.Fatalf("expected 403 Eicar block page, got status=%d body=%q", status, respBody)
	}

	// 3. Bypass domain -> 200 even on /virus
	respBody, status = doRawHTTPGet(t, ln.Addr().String(), "trusted.local", "/virus")
	if status != 200 || respBody != mockMalwareSample {
		t.Fatalf("expected 200 bypass on trusted.local, got status=%d", status)
	}

	// 4. Unreachable clamd with fail_closed -> 403
	cfg.Antivirus.ClamAVAddress = "127.0.0.1:1"
	cfg.Antivirus.ClamAVTimeoutSec = 1
	respBody, status = doRawHTTPGet(t, ln.Addr().String(), "example.com", "/clean")
	if status != 403 || !strings.Contains(respBody, "fail-closed") {
		t.Fatalf("expected 403 fail-closed, got status=%d body=%q", status, respBody)
	}

	// 5. Unreachable clamd with fail_open -> 200
	cfg.Antivirus.ClamAVFailPolicy = "fail_open"
	respBody, status = doRawHTTPGet(t, ln.Addr().String(), "example.com", "/clean")
	if status != 200 || respBody != "hello clean world" {
		t.Fatalf("expected 200 fail-open, got status=%d body=%q", status, respBody)
	}
}

func doRawHTTPGet(t *testing.T, proxyAddr, host, path string) (string, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	req, _ := http.NewRequest(http.MethodGet, "http://"+host+path, nil)
	req.Host = host
	if err := req.Write(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.StatusCode
}

func TestTransparentHTTPSProxyMITMAndSplice(t *testing.T) {
	clamAddr := startMockClamd(t)
	caMgr := antivirus.NewCAManager(t.TempDir())
	if _, err := caMgr.Generate("GateControl Test CA"); err != nil {
		t.Fatalf("generate test CA: %v", err)
	}
	caPEM, err := caMgr.ExportCertPEM()
	if err != nil {
		t.Fatalf("export CA PEM: %v", err)
	}
	mitmPool := x509.NewCertPool()
	if !mitmPool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to parse test CA PEM")
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/virus" {
			_, _ = w.Write([]byte(mockMalwareSample))
			return
		}
		_, _ = w.Write([]byte("https-clean-ok"))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	cfg := config.DefaultConfig()
	cfg.Antivirus.ClamAVEnabled = true
	cfg.Antivirus.ClamAVAddress = clamAddr
	cfg.Antivirus.SSLInspectionEnabled = true
	cfg.Antivirus.SSLBypassDomains = []string{"bypass.example.com"}

	p := New(func() *config.Config { return cfg }, caMgr, nil)
	var blockedHosts []string
	p.OnBlock = func(srcIP, host, signature, errMsg string) {
		blockedHosts = append(blockedHosts, host+":"+signature)
	}
	p.ResolveOriginalDst = func(_ net.Conn) (string, error) { return upAddr, nil }
	p.UpstreamTLSConfig = &tls.Config{
		RootCAs:    upPool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("https proxy listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.ServeHTTPS(ctx, ln) }()

	// 1. MITM enabled: clean HTTPS verified against GateControl Root CA
	body, status := doRawHTTPSGet(t, ln.Addr().String(), "scan.example.com", "/ok", mitmPool)
	if status != 200 || body != "https-clean-ok" {
		t.Fatalf("expected 200 MITM clean, got status=%d body=%q", status, body)
	}

	// 2. MITM enabled: EICAR blocked with 403 HTML block page
	body, status = doRawHTTPSGet(t, ln.Addr().String(), "scan.example.com", "/virus", mitmPool)
	if status != 403 || !strings.Contains(body, "Eicar-Test-Signature") {
		t.Fatalf("expected 403 MITM EICAR block, got status=%d body=%q", status, body)
	}

	// 3. Bypass domain: spliced directly to upstream cert (verified with upPool, NOT mitmPool)
	body, status = doRawHTTPSGet(t, ln.Addr().String(), "bypass.example.com", "/virus", upPool)
	if status != 200 || body != mockMalwareSample {
		t.Fatalf("expected 200 spliced bypass, got status=%d", status)
	}

	// 4. SSLInspectionEnabled = false: spliced directly
	cfg.Antivirus.SSLInspectionEnabled = false
	body, status = doRawHTTPSGet(t, ln.Addr().String(), "scan.example.com", "/ok", upPool)
	if status != 200 || body != "https-clean-ok" {
		t.Fatalf("expected 200 spliced when SSL inspection off, got status=%d", status)
	}
	if len(blockedHosts) != 1 || blockedHosts[0] != "scan.example.com:Eicar-Test-Signature" {
		t.Fatalf("expected OnBlock callback for EICAR, got %+v", blockedHosts)
	}
}

func doRawHTTPSGet(t *testing.T, proxyAddr, sni, path string, rootCAs *x509.CertPool) (string, int) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial https proxy: %v", err)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: sni,
		RootCAs:    rootCAs,
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("tls handshake (sni=%s): %v", sni, err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+sni+path, nil)
	req.Host = sni
	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write https request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read https response: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.StatusCode
}
