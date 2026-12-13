package accounting

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

func TestParseConntrackBytes(t *testing.T) {
	sample := `
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.10.50 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=2048 src=1.1.1.1 dst=192.168.10.50 sport=443 dport=51234 packets=20 bytes=16384 [ASSURED]
ipv4     2 udp      17 29 src=192.168.10.50 dst=8.8.8.8 sport=40000 dport=53 packets=1 bytes=64 src=8.8.8.8 dst=192.168.10.50 sport=53 dport=40000 packets=1 bytes=128
`
	res := ParseConntrackBytes(sample)
	got := res["192.168.10.50"]
	if got[0] != 16384+128 || got[1] != 2048+64 {
		t.Fatalf("unexpected parsed conntrack bytes: %+v", got)
	}
}

func TestAccountingQuotaEnforcementAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	drv, err := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	if err != nil {
		t.Fatal(err)
	}
	_ = drv.AuthorizeSession(driver.ActiveSession{
		IP:       "192.168.10.55",
		Username: "ivan",
		Groups:   []string{"grp_staff"},
	})

	cfg := config.DefaultConfig()
	cfg.Accounting.Enabled = true
	cfg.Accounting.QuotaAction = "block"
	cfg.Accounting.ResetDayOfMonth = 1
	cfg.Users[0].QuotaGB = 1 // ivan: 1 GB

	var evMu sync.Mutex
	var events []string

	mgr := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "accounting"))
	mgr.SetEventSink(func(action, severity, srcIP, user, message string) {
		evMu.Lock()
		events = append(events, action+":"+severity+":"+srcIP+":"+user)
		evMu.Unlock()
	})

	// Record 1.5 GB for 192.168.10.55
	mgr.RecordTraffic("192.168.10.55", 1024*1024*1024, 512*1024*1024)

	snap := mgr.GetSnapshot()
	if snap.ExceededCount != 1 || len(snap.Hosts) != 1 {
		t.Fatalf("expected 1 exceeded host, got %+v", snap)
	}
	if !snap.Hosts[0].Exceeded || snap.Hosts[0].Action != "block" || snap.Hosts[0].QuotaGB != 1 {
		t.Fatalf("unexpected host state: %+v", snap.Hosts[0])
	}

	rawSets, err := os.ReadFile(filepath.Join(tmp, "sandbox", "sets.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rawSets) == "" || !containsStr(string(rawSets), "192.168.10.55") {
		t.Fatalf("expected 192.168.10.55 in quota_exceeded_v4 sets.json, got:\n%s", string(rawSets))
	}

	evMu.Lock()
	if len(events) != 1 || events[0] != "quota_exceeded:block:192.168.10.55:ivan" {
		t.Fatalf("unexpected events: %+v", events)
	}
	evMu.Unlock()

	// Switch to throttle and verify quota_throttled_v4 sync
	cfg.Accounting.QuotaAction = "throttle"
	mgr.SyncConfig(cfg)
	rawSets, _ = os.ReadFile(filepath.Join(tmp, "sandbox", "sets.json"))
	if !containsStr(string(rawSets), "quota_throttled_v4") {
		t.Fatalf("expected quota_throttled_v4 in sets.json:\n%s", string(rawSets))
	}

	// Reload from disk in a new Manager instance
	mgr2 := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "accounting"))
	snap2 := mgr2.GetSnapshot()
	if len(snap2.Hosts) != 1 || snap2.Hosts[0].MonthlyTotal != 1536*1024*1024 {
		t.Fatalf("expected persisted monthly total after reload, got %+v", snap2)
	}

	// Manual reset
	if err := mgr2.Reset("all"); err != nil {
		t.Fatal(err)
	}
	snap3 := mgr2.GetSnapshot()
	if snap3.ExceededCount != 0 || snap3.TotalMonthly != 0 {
		t.Fatalf("expected zeroed counters after reset, got %+v", snap3)
	}
}

func TestAccountingDailyAndMonthlyRolloverAndGroupQuota(t *testing.T) {
	tmp := t.TempDir()
	drv, _ := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	_ = drv.AuthorizeSession(driver.ActiveSession{
		IP:       "192.168.10.77",
		Username: "guest_user",
		Groups:   []string{"grp_staff"},
	})

	cfg := config.DefaultConfig()
	cfg.Accounting.Enabled = true
	cfg.Accounting.ResetDayOfMonth = 15
	cfg.Groups[1].QuotaGB = 2 // grp_staff = 2 GB

	curTime := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	mgr := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "accounting"))
	mgr.SetClock(func() time.Time { return curTime })

	mgr.RecordTraffic("192.168.10.77", 1000, 500)
	snap := mgr.GetSnapshot()
	if snap.Hosts[0].QuotaGB != 2 {
		t.Fatalf("expected group fallback quota 2 GB, got %d", snap.Hosts[0].QuotaGB)
	}

	// Advance to reset day (15th) -> monthly & daily should roll over
	curTime = time.Date(2026, 12, 15, 0, 5, 0, 0, time.UTC)
	mgr.RecordTraffic("192.168.10.77", 200, 100)
	snap2 := mgr.GetSnapshot()
	if snap2.Hosts[0].MonthlyTotal != 300 || snap2.Hosts[0].DailyRx != 200 {
		t.Fatalf("expected monthly rollover on ResetDayOfMonth=15, got %+v", snap2.Hosts[0])
	}
}

func TestAccountingPollOnceMock(t *testing.T) {
	tmp := t.TempDir()
	drv, _ := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	cfg := config.DefaultConfig()
	cfg.Accounting.Enabled = true

	mgr := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "accounting"))
	mgr.PollOnce()
	snap := mgr.GetSnapshot()
	if len(snap.Hosts) == 0 || snap.TotalMonthly == 0 {
		t.Fatalf("expected PollOnce in mock mode to record sample traffic, got %+v", snap)
	}
}

func TestAccountingConntrackDeltasDailyResetAndDHCPReservation(t *testing.T) {
	tmp := t.TempDir()
	drv, _ := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	cfg := config.DefaultConfig()
	cfg.Accounting.Enabled = true
	cfg.Accounting.ResetDayOfMonth = 20
	cfg.DHCP.Reservations = []config.DHCPReservation{
		{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.10.90", Hostname: "pc-ivan", UserID: "usr_ivan"},
	}

	mgr := NewManager(drv, func() *config.Config { return cfg }, filepath.Join(tmp, "accounting"))
	d1 := mgr.computeConntrackDeltas(map[string][2]uint64{
		"192.168.10.90": {1000, 500},
	})
	if d1["192.168.10.90"][0] != 1000 || d1["192.168.10.90"][1] != 500 {
		t.Fatalf("unexpected initial delta: %+v", d1)
	}
	d2 := mgr.computeConntrackDeltas(map[string][2]uint64{
		"192.168.10.90": {1500, 700},
	})
	if d2["192.168.10.90"][0] != 500 || d2["192.168.10.90"][1] != 200 {
		t.Fatalf("unexpected incremental delta: %+v", d2)
	}
	// Counter wrap/reset
	d3 := mgr.computeConntrackDeltas(map[string][2]uint64{
		"192.168.10.90": {100, 50},
	})
	if d3["192.168.10.90"][0] != 100 || d3["192.168.10.90"][1] != 50 {
		t.Fatalf("unexpected wrapped delta: %+v", d3)
	}

	mgr.RecordTraffic("192.168.10.90", 2000, 1000)
	snap := mgr.GetSnapshot()
	if snap.Hosts[0].Username != "ivan" {
		t.Fatalf("expected DHCP reservation user mapping to 'ivan', got %q", snap.Hosts[0].Username)
	}
	if err := mgr.Reset("daily"); err != nil {
		t.Fatal(err)
	}
	snapAfter := mgr.GetSnapshot()
	if snapAfter.Hosts[0].DailyRx != 0 || snapAfter.Hosts[0].MonthlyRx != 2000 {
		t.Fatalf("expected daily reset to preserve monthly total, got %+v", snapAfter.Hosts[0])
	}
	if key := billingCycleKey(time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC), 20); key != "2025-12-20" {
		t.Fatalf("expected previous year cycle key 2025-12-20, got %s", key)
	}
}

func containsStr(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexStr(haystack, needle) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
