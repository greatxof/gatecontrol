package antivirus

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"strings"
	"testing"
)

func startMockClamd(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock clamd: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockClamdConn(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func handleMockClamdConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	cmd, err := r.ReadString('\x00')
	if err != nil {
		return
	}
	cmd = strings.TrimRight(cmd, "\x00")
	switch cmd {
	case "zPING":
		_, _ = conn.Write([]byte("PONG\x00"))
	case "zINSTREAM":
		var payload bytes.Buffer
		var lenBuf [4]byte
		for {
			if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
				return
			}
			sz := binary.BigEndian.Uint32(lenBuf[:])
			if sz == 0 {
				break
			}
			chunk := make([]byte, sz)
			if _, err := io.ReadFull(r, chunk); err != nil {
				return
			}
			payload.Write(chunk)
		}
		if bytes.Contains(payload.Bytes(), []byte("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")) {
			_, _ = conn.Write([]byte("stream: Win.Test.EICAR_HDB-1 FOUND\x00"))
		} else {
			_, _ = conn.Write([]byte("stream: OK\x00"))
		}
	}
}

func TestClamAVPingAndScanStream(t *testing.T) {
	addr, stop := startMockClamd(t)
	defer stop()

	client := NewClamAVClient(addr, 5, 1, "fail_open")
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	// Clean scan
	resClean := client.ScanStream(context.Background(), strings.NewReader("hello world clean file"), 22)
	if !resClean.Clean || resClean.Infected || resClean.Action != "allow" {
		t.Fatalf("expected clean allow, got %+v", resClean)
	}

	// EICAR infected scan
	eicar := "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	resInf := client.ScanStream(context.Background(), strings.NewReader(eicar), int64(len(eicar)))
	if resInf.Clean || !resInf.Infected || resInf.Action != "block" || !strings.Contains(resInf.Signature, "EICAR") {
		t.Fatalf("expected EICAR block, got %+v", resInf)
	}

	// Max file size skip
	resSkip := client.ScanStream(context.Background(), strings.NewReader("abc"), 10*1024*1024)
	if !resSkip.Skipped || resSkip.Action != "allow" {
		t.Fatalf("expected skipped allow for oversized file, got %+v", resSkip)
	}

	// Unreachable clamd: fail_open vs fail_closed
	badOpen := NewClamAVClient("127.0.0.1:1", 1, 5, "fail_open")
	rOpen := badOpen.ScanStream(context.Background(), strings.NewReader("data"), 4)
	if rOpen.Action != "allow" || rOpen.Error == "" {
		t.Fatalf("expected fail_open allow with error, got %+v", rOpen)
	}

	badClosed := NewClamAVClient("127.0.0.1:1", 1, 5, "fail_closed")
	rClosed := badClosed.ScanStream(context.Background(), strings.NewReader("data"), 4)
	if rClosed.Action != "block" || rClosed.Error == "" {
		t.Fatalf("expected fail_closed block with error, got %+v", rClosed)
	}
}

func TestSSLCAManagerAndBypass(t *testing.T) {
	dir := t.TempDir()
	mgr := NewCAManager(dir)
	if mgr.Status().Exists {
		t.Fatal("expected Exists=false before generation")
	}

	info, err := mgr.Generate("GateControl Test CA")
	if err != nil {
		t.Fatalf("Generate CA: %v", err)
	}
	if !info.Exists || info.CommonName != "GateControl Test CA" || info.FingerprintSHA256 == "" {
		t.Fatalf("unexpected CAInfo: %+v", info)
	}

	pemBytes, err := mgr.ExportCertPEM()
	if err != nil || !strings.Contains(string(pemBytes), "BEGIN CERTIFICATE") {
		t.Fatalf("ExportCertPEM failed: %v", err)
	}
	blk, _ := pem.Decode(pemBytes)
	caCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	leaf, err := mgr.MintLeafCert("example.com")
	if err != nil {
		t.Fatalf("MintLeafCert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := leafCert.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: pool}); err != nil {
		t.Fatalf("leaf cert failed verification against Root CA: %v", err)
	}

	bypass := []string{"online.sberbank.ru", "*.gosuslugi.ru"}
	if !ShouldBypass("online.sberbank.ru", bypass) || !ShouldBypass("lk.gosuslugi.ru", bypass) {
		t.Fatal("expected bypass match for banking/gov domains")
	}
	if ShouldBypass("evil-download.example.net", bypass) {
		t.Fatal("did not expect bypass for arbitrary domain")
	}
}

func TestSSLCABundleExportImport(t *testing.T) {
	src := NewCAManager(t.TempDir())
	c, k, err := src.ExportBundlePEM()
	if err != nil || c != nil || k != nil {
		t.Fatalf("expected nil bundle before CA generation, got err=%v", err)
	}
	if _, err := src.Generate("Bundle CA"); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	certPEM, keyPEM, err := src.ExportBundlePEM()
	if err != nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatalf("ExportBundlePEM failed: %v", err)
	}
	if err := ValidateCABundlePEM(certPEM, []byte("bad key")); err == nil {
		t.Fatal("expected error for invalid key PEM")
	}

	dst := NewCAManager(t.TempDir())
	if err := dst.ImportBundlePEM(certPEM, keyPEM); err != nil {
		t.Fatalf("ImportBundlePEM: %v", err)
	}
	if info := dst.Status(); !info.Exists || info.CommonName != "Bundle CA" {
		t.Fatalf("unexpected imported CA status: %+v", info)
	}
}

func TestClamAVVersionAndParse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				cmd, _ := r.ReadString('\x00')
				cmd = strings.TrimRight(cmd, "\x00")
				if cmd == "zVERSION" {
					_, _ = c.Write([]byte("ClamAV 1.3.1/27250/Thu Apr 18 09:20:00 2024\x00"))
				}
			}(conn)
		}
	}()

	client := NewClamAVClient(ln.Addr().String(), 5, 5, "fail_open")
	ver, err := client.Version(context.Background())
	if err != nil {
		t.Fatalf("Version() failed: %v", err)
	}
	if ver.EngineVersion != "1.3.1" || ver.DBVersion != "27250" || ver.DBDate != "Thu Apr 18 09:20:00 2024" {
		t.Fatalf("unexpected VersionInfo: %+v", ver)
	}

	mockVer := MockVersionInfo()
	if !mockVer.Mock || mockVer.EngineVersion == "" || mockVer.DBVersion == "" {
		t.Fatalf("unexpected MockVersionInfo: %+v", mockVer)
	}
}
