package driver

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gatecontrol/internal/config"
)

func TestMockDriverSessionsAndSets(t *testing.T) {
	dir := t.TempDir()
	drv, err := NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}

	now := time.Now()
	err = drv.AuthorizeSession(ActiveSession{
		IP:        "192.168.10.50",
		Username:  "ivan",
		UserID:    "usr_ivan",
		Groups:    []string{"grp_staff"},
		StartedAt: now,
		ExpiresAt: now.Add(5 * time.Minute),
		Source:    "captive_portal",
	})
	if err != nil {
		t.Fatalf("AuthorizeSession: %v", err)
	}

	// Expired session should be pruned automatically
	err = drv.AuthorizeSession(ActiveSession{
		IP:        "192.168.10.51",
		Username:  "expired",
		UserID:    "usr_exp",
		StartedAt: now.Add(-10 * time.Minute),
		ExpiresAt: now.Add(-1 * time.Second),
		Source:    "captive_portal",
	})
	if err != nil {
		t.Fatalf("AuthorizeSession expired: %v", err)
	}

	list := drv.ListActiveSessions()
	if len(list) != 1 || list[0].IP != "192.168.10.50" {
		t.Fatalf("expected 1 active session for 192.168.10.50, got %+v", list)
	}

	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); err != nil {
		t.Fatalf("expected sessions.json in sandbox: %v", err)
	}

	if err := drv.RevokeSession("192.168.10.50"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if got := drv.ListActiveSessions(); len(got) != 0 {
		t.Fatalf("expected 0 active sessions after revoke, got %d", len(got))
	}

	if err := drv.SyncSetElements("l7_remote_desktop_v4", []string{"195.201.0.0/16", "185.100.84.0/24"}); err != nil {
		t.Fatalf("SyncSetElements: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sets.json")); err != nil {
		t.Fatalf("expected sets.json in sandbox: %v", err)
	}

	if err := drv.ApplyRoutes([]config.StaticRoute{
		{ID: "rt_1", Name: "Office Branch", Enabled: true, Network: "192.168.87.0/24", Gateway: "192.168.0.240", Interface: "eth1", Metric: 1},
	}); err != nil {
		t.Fatalf("ApplyRoutes: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "routes.json")); err != nil {
		t.Fatalf("expected routes.json in sandbox: %v", err)
	}
	routes := drv.ListActiveRoutes()
	if len(routes) < 3 {
		t.Fatalf("expected >= 3 active routes, got %d", len(routes))
	}
	if counters := drv.GetRuleCounters(); len(counters) == 0 {
		t.Fatalf("expected non-empty mock rule counters")
	}

	// Stage 8: Mock WireGuard + parseWGShowDump
	wgIfaces := []config.WireGuardInterface{
		{
			ID:         "wg_0",
			Name:       "wg0",
			Enabled:    true,
			ListenPort: 51820,
			Address:    "10.8.0.1/24",
			PrivateKey: "SECRET_MUST_NOT_APPEAR",
			PublicKey:  "PUB_SRV",
			Peers: []config.WireGuardPeer{
				{
					ID:           "p1",
					Name:         "laptop",
					Enabled:      true,
					PublicKey:    "PUB_CLI",
					PrivateKey:   "SECRET_CLI_MUST_NOT_APPEAR",
					PresharedKey: "SECRET_PSK_MUST_NOT_APPEAR",
					AllowedIPs:   []string{"10.8.0.2/32"},
				},
			},
		},
	}
	if err := drv.ApplyWireGuard(wgIfaces); err != nil {
		t.Fatalf("ApplyWireGuard: %v", err)
	}
	rawWG, err := os.ReadFile(filepath.Join(dir, "wireguard.json"))
	if err != nil {
		t.Fatalf("expected wireguard.json: %v", err)
	}
	if len(rawWG) == 0 {
		t.Fatal("wireguard.json is empty")
	}
	for _, secret := range []string{"SECRET_MUST_NOT_APPEAR", "SECRET_CLI_MUST_NOT_APPEAR", "SECRET_PSK_MUST_NOT_APPEAR"} {
		if containsBytes(rawWG, secret) {
			t.Fatalf("wireguard.json leaked secret %s", secret)
		}
	}
	st := drv.ListWireGuardStatus()
	if len(st) != 1 || !st[0].LinkUp || len(st[0].Peers) != 1 || !st[0].Peers[0].Connected {
		t.Fatalf("unexpected mock WG status: %+v", st)
	}

	dump := "wg0\tpriv\tPUB_SRV\t51820\toff\nwg0\tPUB_CLI\t(none)\t1.2.3.4:12345\t10.8.0.2/32\t1700000000\t1024\t2048\t25\n"
	parsed := parseWGShowDump(dump, wgIfaces)
	if len(parsed) != 1 || parsed[0].ListenPort != 51820 || len(parsed[0].Peers) != 1 || parsed[0].Peers[0].RxBytes != 1024 {
		t.Fatalf("unexpected parseWGShowDump output: %+v", parsed)
	}
}

func TestStage12QoSDriverAndParser(t *testing.T) {
	dir := t.TempDir()
	drv, err := NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	cmds := []string{
		"tc qdisc del dev eth0 root",
		"tc qdisc add dev eth0 root handle 1: htb default 990",
		"tc class add dev eth0 parent 1: classid 1:1 htb rate 100mbit ceil 100mbit",
		"tc class add dev eth0 parent 1:1 classid 1:10 htb rate 2000kbit ceil 10000kbit prio 1",
		"tc class add dev eth0 parent 1:1 classid 1:999 htb rate 512kbit ceil 512kbit prio 4",
	}
	if err := drv.ApplyQoS(cmds); err != nil {
		t.Fatalf("ApplyQoS: %v", err)
	}
	rawQoS, err := os.ReadFile(filepath.Join(dir, "qos.json"))
	if err != nil || !containsBytes(rawQoS, "1:999") {
		t.Fatalf("expected qos.json with 1:999, err=%v", err)
	}
	stats := drv.GetQoSStats([]string{"eth0"})
	if len(stats) != 2 || stats[0].ClassID != "1:10" || stats[1].ClassID != "1:999" {
		t.Fatalf("unexpected mock GetQoSStats: %+v", stats)
	}

	tcJSON := `[{"kind":"htb","handle":"1:1","parent":"root","bytes":1000,"packets":10},{"kind":"htb","handle":"1:10","parent":"1:1","bytes":50000,"packets":40,"drops":1,"overlimits":2,"backlog":0,"options":{"rate":"2Mbit","ceil":"10Mbit"}}]`
	parsed := parseTCClassStatsJSON("eth0", []byte(tcJSON))
	if len(parsed) != 1 || parsed[0].ClassID != "1:10" || parsed[0].Bytes != 50000 || parsed[0].Drops != 1 {
		t.Fatalf("unexpected parseTCClassStatsJSON: %+v", parsed)
	}
}

func containsBytes(b []byte, sub string) bool {
	return len(sub) > 0 && len(b) >= len(sub) && string(b) != "" && (func() bool {
		for i := 0; i+len(sub) <= len(b); i++ {
			if string(b[i:i+len(sub)]) == sub {
				return true
			}
		}
		return false
	})()
}
