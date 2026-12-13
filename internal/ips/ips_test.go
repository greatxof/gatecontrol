package ips

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

func TestParseFeedLinesAll5Formats(t *testing.T) {
	// 1. Feodo (plain)
	feodo, err := ParseFeedLines("plain", strings.NewReader(MockFeedData("feodo")))
	if err != nil || len(feodo) != 3 {
		t.Fatalf("feodo parse failed: len=%d err=%v", len(feodo), err)
	}

	// 2. DShield (tab-separated)
	dshield, err := ParseFeedLines("dshield", strings.NewReader(MockFeedData("dshield")))
	if err != nil || len(dshield) != 2 || dshield[0] != "198.51.100.0/24" {
		t.Fatalf("dshield parse failed: %v err=%v", dshield, err)
	}

	// 3. Compromised (plain with comments/duplicates)
	compRaw := MockFeedData("compromised") + "192.0.2.44 # dup\nnot_an_ip\n2001:db8::1\n"
	comp, err := ParseFeedLines("plain", strings.NewReader(compRaw))
	if err != nil || len(comp) != 3 {
		t.Fatalf("compromised parse failed: %v err=%v", comp, err)
	}

	// 4. Spamhaus DROP (; SBL...)
	drop, err := ParseFeedLines("spamhaus_drop", strings.NewReader(MockFeedData("spamhaus_drop")))
	if err != nil || len(drop) != 2 || drop[0] != "192.0.2.0/24" {
		t.Fatalf("spamhaus_drop parse failed: %v err=%v", drop, err)
	}

	// 5. Tor exit nodes
	tor, err := ParseFeedLines("tor", strings.NewReader(MockFeedData("tor")))
	if err != nil || len(tor) != 2 || tor[0] != "203.0.113.200" {
		t.Fatalf("tor parse failed: %v err=%v", tor, err)
	}
}

func TestManagerCacheFallbackAndCheckIP(t *testing.T) {
	tmp := t.TempDir()
	drv, err := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	if err != nil {
		t.Fatalf("mock driver: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.IPS.Enabled = true
	cfg.IPS.Mode = "drop"
	cfg.IPS.WhitelistCIDRs = []string{"203.0.113.50"}
	cfg.GeoIP.Enabled = true
	cfg.GeoIP.Mode = "block"
	cfg.GeoIP.Countries = []string{"CN", "RU"}

	mgr := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "ips"))
	var eventsRecorded int32
	mgr.SetEventSink(func(action, severity, srcIP, target, message string) {
		atomic.AddInt32(&eventsRecorded, 1)
	})

	// Initial update in mock mode populates feeds + GeoIP and writes disk cache
	st, err := mgr.UpdateNow(context.Background())
	if err != nil {
		t.Fatalf("UpdateNow: %v", err)
	}
	if st.TotalThreatEntries == 0 || st.GeoIP.TotalCIDRs == 0 {
		t.Fatalf("expected non-empty threat and geoip entries, got %+v", st)
	}
	if atomic.LoadInt32(&eventsRecorded) == 0 {
		t.Fatalf("expected update event to be recorded")
	}

	// Verify disk cache exists
	if _, err := os.Stat(filepath.Join(tmp, "ips", "feeds", "feodo.txt")); err != nil {
		t.Fatalf("expected cached feodo.txt: %v", err)
	}

	// Simulate broken/empty upstream fetch: working cache must NOT be overwritten
	mgr.SetFeedFetcher(func(_ context.Context, _ config.IPSFeed) ([]byte, error) {
		return []byte("# empty response\n"), nil
	})
	mgr.SetGeoIPProvider(func(_ context.Context, _ string) ([]byte, error) {
		return nil, fmt.Errorf("upstream timeout")
	})

	st2, err := mgr.UpdateNow(context.Background())
	if err != nil {
		t.Fatalf("UpdateNow fallback: %v", err)
	}
	if st2.TotalThreatEntries != st.TotalThreatEntries {
		t.Fatalf("expected cache preserved (%d != %d)", st2.TotalThreatEntries, st.TotalThreatEntries)
	}
	if !st2.Feeds[0].FromCache || st2.Feeds[0].LastError == "" {
		t.Fatalf("expected FromCache=true and LastError set on feed[0], got %+v", st2.Feeds[0])
	}

	// CheckIP: whitelisted IP must be allowed even if in feed
	resWL, err := mgr.CheckIP("203.0.113.50")
	if err != nil || !resWL.Whitelisted || resWL.Verdict != "allow" {
		t.Fatalf("expected whitelisted allow, got %+v err=%v", resWL, err)
	}

	// CheckIP: threat IP (feodo) -> drop
	resThreat, err := mgr.CheckIP("198.51.100.10")
	if err != nil || !resThreat.MatchedThreat || resThreat.Verdict != "drop" {
		t.Fatalf("expected threat drop, got %+v err=%v", resThreat, err)
	}

	// CheckIP: log_only mode
	cfg.IPS.Mode = "log_only"
	resLog, err := mgr.CheckIP("198.51.100.10")
	if err != nil || resLog.Verdict != "log_only" {
		t.Fatalf("expected log_only verdict, got %+v err=%v", resLog, err)
	}

	// CheckIP: GeoIP block (CN: 1.0.1.5)
	resGeo, err := mgr.CheckIP("1.0.1.5")
	if err != nil || !resGeo.MatchedGeoIP || resGeo.MatchedCountry != "CN" || resGeo.Verdict != "drop" {
		t.Fatalf("expected CN GeoIP block, got %+v err=%v", resGeo, err)
	}

	// CheckIP: GeoIP allow_only for clean IP outside CN/RU
	cfg.GeoIP.Mode = "allow_only"
	resAllowOnly, err := mgr.CheckIP("9.9.9.9")
	if err != nil || resAllowOnly.Verdict != "drop" {
		t.Fatalf("expected allow_only drop for 9.9.9.9, got %+v err=%v", resAllowOnly, err)
	}

	// CheckIP: invalid IP
	if _, err := mgr.CheckIP("not-an-ip"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}

	// SyncConfig reloads from disk cache into a fresh manager
	mgr2 := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "ips"))
	mgr2.SyncConfig(cfg)
	if s2 := mgr2.Status(); s2.TotalThreatEntries == 0 {
		t.Fatalf("expected SyncConfig to load cached threat entries")
	}
}

func TestHTTPFeedAndGeoIPProvidersAndStartCancel(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "fail") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("198.51.100.1\n198.51.100.2\n"))
	}))
	defer ts.Close()

	raw, err := DefaultHTTPFeedFetcher(context.Background(), config.IPSFeed{ID: "t", URL: ts.URL + "/ok"})
	if err != nil || !strings.Contains(string(raw), "198.51.100.1") {
		t.Fatalf("DefaultHTTPFeedFetcher failed: %v", err)
	}
	if _, err := DefaultHTTPFeedFetcher(context.Background(), config.IPSFeed{ID: "t", URL: ts.URL + "/fail"}); err == nil {
		t.Fatalf("expected HTTP 500 error")
	}

	if z := MockGeoIPZone("ZZ"); z == "" {
		t.Fatalf("expected fallback mock zone for ZZ")
	}

	drv, _ := driver.NewMockDriver(t.TempDir())
	cfg := config.DefaultConfig()
	cfg.IPS.Enabled = true
	mgr := NewManager(drv, func() *config.Config { return cfg }, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.Start(ctx)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Start did not exit on context cancel")
	}
}
