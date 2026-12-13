package netservices

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

func TestCompileDnsmasqConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DHCP.Reservations = []config.DHCPReservation{
		{MAC: "00:11:22:33:44:55", IP: "192.168.10.50", Hostname: "srv-db"},
		{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.10.51"},
	}
	cfg.DNS.ConditionalForwarders = []config.DNSConditionalForwarder{
		{Domain: "corp.local", UpstreamIP: "10.10.0.53"},
	}
	cfg.DNS.NFTSetMappings = []config.DNSNFTSetMapping{
		{Domain: "blocked.example", SetName: "vpn_domains_v4", Enabled: true},
		{Domain: "disabled.example", SetName: "ignored_set", Enabled: false},
	}

	out, err := CompileDnsmasqConfig(cfg, "/tmp/test.leases")
	if err != nil {
		t.Fatalf("CompileDnsmasqConfig failed: %v", err)
	}

	mustContain := []string{
		"bind-interfaces",
		"interface=eth1",
		"except-interface=eth0",
		"no-dhcp-interface=eth0",
		"except-interface=eth2",
		"no-dhcp-interface=eth2",
		"port=53",
		"cache-size=2048",
		"domain=office.local",
		"local=/office.local/",
		"server=1.1.1.1",
		"address=/gw.office.local/192.168.10.1",
		"server=/corp.local/10.10.0.53",
		"nftset=/blocked.example/4#inet#gatecontrol#vpn_domains_v4",
		"dhcp-authoritative",
		"dhcp-leasefile=/tmp/test.leases",
		"dhcp-range=set:set_eth1,192.168.10.100,192.168.10.220,24h",
		"dhcp-option=tag:set_eth1,option:router,192.168.10.1",
		"dhcp-option=tag:set_eth1,option:dns-server,192.168.10.1",
		"dhcp-host=00:11:22:33:44:55,192.168.10.50,srv-db",
		"dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.51",
	}
	for _, want := range mustContain {
		if !strings.Contains(out, want) {
			t.Errorf("expected compiled dnsmasq.conf to contain %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "disabled.example") {
		t.Errorf("disabled nftset mapping should not be emitted")
	}

	// Disabled DNS/DHCP
	cfg.DNS.Enabled = false
	cfg.DHCP.Enabled = false
	out2, err := CompileDnsmasqConfig(cfg, "")
	if err != nil {
		t.Fatalf("CompileDnsmasqConfig disabled failed: %v", err)
	}
	if !strings.Contains(out2, "port=0") || strings.Contains(out2, "dhcp-range=") {
		t.Fatalf("expected port=0 and no dhcp-range when disabled:\n%s", out2)
	}

	// WAN DHCP pool rejection
	cfg.DHCP.Enabled = true
	cfg.DHCP.Pools[0].Interface = "eth0"
	if _, err := CompileDnsmasqConfig(cfg, ""); err == nil {
		t.Fatalf("expected error when binding DHCP pool to WAN interface")
	}
}

func TestParseDnsmasqLeasesAndMarkStatic(t *testing.T) {
	raw := `
# comment
1760000000 00:11:22:33:44:55 192.168.10.105 pc-01 01:00:11:22:33:44:55
0 AA:BB:CC:DD:EE:FF 192.168.10.50 * *
bad line
`
	leases := ParseDnsmasqLeases(raw)
	if len(leases) != 2 {
		t.Fatalf("expected 2 parsed leases, got %d", len(leases))
	}
	if leases[0].Hostname != "pc-01" || leases[0].ClientID != "01:00:11:22:33:44:55" {
		t.Fatalf("unexpected first lease: %+v", leases[0])
	}
	if leases[1].Expires != "infinite" || leases[1].Hostname != "" || leases[1].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected second lease: %+v", leases[1])
	}

	marked := MarkStaticLeases(leases, []config.DHCPReservation{
		{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.10.50", Hostname: "nas-01"},
	})
	if !marked[1].Static || marked[1].Hostname != "nas-01" || marked[0].Static {
		t.Fatalf("unexpected static marking: %+v", marked)
	}
}

func TestDnsmasqSupervisorMockLifecycle(t *testing.T) {
	workDir := t.TempDir()
	sup := NewDnsmasqSupervisor("mock", workDir)
	cfg := config.DefaultConfig()
	cfg.DHCP.Reservations = []config.DHCPReservation{
		{MAC: "00:11:22:33:44:99", IP: "192.168.10.99", Hostname: "printer"},
	}

	if err := sup.Apply(cfg); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	st := sup.Status()
	if !st.Enabled || !st.Running || !st.Healthy || st.Mode != "mock" {
		t.Fatalf("unexpected status after Apply: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(workDir, "dnsmasq.conf")); err != nil {
		t.Fatalf("expected dnsmasq.conf to be written: %v", err)
	}

	leases := sup.ListLeases()
	if len(leases) < 3 {
		t.Fatalf("expected seeded mock leases + reservation, got %d", len(leases))
	}

	if err := sup.FlushCache(); err != nil {
		t.Fatalf("FlushCache failed: %v", err)
	}
	if sup.Status().FlushCount != 1 {
		t.Fatalf("expected FlushCount == 1, got %d", sup.Status().FlushCount)
	}

	if err := sup.Restart(); err != nil {
		t.Fatalf("Restart failed: %v", err)
	}

	prev, err := sup.ConfigPreview(nil)
	if err != nil || !strings.Contains(prev, "interface=eth1") {
		t.Fatalf("ConfigPreview(nil) failed: %v", err)
	}

	cfg.DHCP.Enabled = false
	cfg.DNS.Enabled = false
	if err := sup.Apply(cfg); err != nil {
		t.Fatalf("Apply disable failed: %v", err)
	}
	if sup.Status().Running {
		t.Fatalf("expected Running=false when both DHCP and DNS disabled")
	}
	if err := sup.FlushCache(); err == nil {
		t.Fatalf("expected FlushCache error when disabled")
	}
	_ = sup.Stop()
}

func TestMultiWANFailoverAndRecoveryHysteresis(t *testing.T) {
	sandbox := t.TempDir()
	drv, err := driver.NewMockDriver(sandbox)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.MultiWAN.Enabled = true
	cfg.MultiWAN.FailThreshold = 2
	cfg.MultiWAN.RecoverThreshold = 2
	cfg.MultiWAN.Channels = []config.MultiWANChannel{
		{ID: "wan1", Interface: "eth0", Name: "ISP-1", Gateway: "185.12.44.1", Priority: 1, Weight: 100, Enabled: true},
		{ID: "wan2", Interface: "eth2", Name: "ISP-2", Gateway: "198.51.100.1", Priority: 2, Weight: 50, Enabled: true},
	}

	mgr := NewMultiWANManager(drv, func() *config.Config { return cfg })

	var recorded []string
	mgr.SetEventSink(func(action, severity, target, message string) {
		// Verify lock-free callback: Status() must not deadlock!
		_ = mgr.Status()
		recorded = append(recorded, action+":"+target)
	})

	wan1Up := true
	mgr.SetProbeFunc(func(_ context.Context, ch config.MultiWANChannel, _ []string) (int, error) {
		if ch.ID == "wan1" && !wan1Up {
			return 0, fmt.Errorf("timeout")
		}
		return 12, nil
	})

	ctx := context.Background()
	st, err := mgr.ProbeNow(ctx)
	if err != nil {
		t.Fatalf("initial ProbeNow: %v", err)
	}
	if st.ActiveChannelID != "wan1" {
		t.Fatalf("expected wan1 active initially, got %s", st.ActiveChannelID)
	}

	// Simulate wan1 failure: 1st fail -> degraded (not down yet, still active)
	wan1Up = false
	st, _ = mgr.ProbeNow(ctx)
	if st.Channels[0].State != StateDegraded || st.ActiveChannelID != "wan1" {
		t.Fatalf("expected wan1 degraded & still active on 1st fail, got state=%s active=%s", st.Channels[0].State, st.ActiveChannelID)
	}

	// 2nd fail -> down & failover to wan2
	st, err = mgr.ProbeNow(ctx)
	if err != nil {
		t.Fatalf("2nd ProbeNow: %v", err)
	}
	if st.Channels[0].State != StateDown || st.ActiveChannelID != "wan2" {
		t.Fatalf("expected wan1 down & wan2 active on 2nd fail, got state=%s active=%s", st.Channels[0].State, st.ActiveChannelID)
	}

	// Verify ApplyRoutes updated default route to wan2
	routes := drv.ListActiveRoutes()
	foundWan2Default := false
	for _, r := range routes {
		if r.Destination == "0.0.0.0" && r.Gateway == "198.51.100.1" && r.Interface == "eth2" {
			foundWan2Default = true
		}
	}
	if !foundWan2Default {
		t.Fatalf("expected default route switched to wan2 (198.51.100.1 via eth2), got: %+v", routes)
	}

	// Simulate wan1 recovery: 1st ok -> still down due to RecoverThreshold=2
	wan1Up = true
	st, _ = mgr.ProbeNow(ctx)
	if st.Channels[0].State != StateDown || st.ActiveChannelID != "wan2" {
		t.Fatalf("expected wan1 still down after 1st ok (hysteresis), got state=%s active=%s", st.Channels[0].State, st.ActiveChannelID)
	}

	// 2nd ok -> wan1 up & failback to wan1
	st, _ = mgr.ProbeNow(ctx)
	if st.Channels[0].State != StateUp || st.ActiveChannelID != "wan1" {
		t.Fatalf("expected wan1 recovered & active after 2nd ok, got state=%s active=%s", st.Channels[0].State, st.ActiveChannelID)
	}

	if len(recorded) < 3 {
		t.Fatalf("expected wan_down, wan_failover, wan_recovered events, got: %v", recorded)
	}

	// ForceActiveChannel to wan2
	st, err = mgr.ForceActiveChannel(ctx, "wan2")
	if err != nil || st.ActiveChannelID != "wan2" {
		t.Fatalf("ForceActiveChannel wan2 failed: err=%v active=%s", err, st.ActiveChannelID)
	}

	// SetSimulatedDown test
	if err := mgr.SetSimulatedDown("wan2", true); err != nil {
		t.Fatalf("SetSimulatedDown: %v", err)
	}
	_, _ = mgr.ProbeNow(ctx)
	st, _ = mgr.ProbeNow(ctx)
	if st.ActiveChannelID != "wan1" {
		t.Fatalf("expected fallback to wan1 when wan2 simulated down, got %s", st.ActiveChannelID)
	}

	// Start/cancel loop smoke test
	loopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	mgr.Start(loopCtx)
}

func TestNetServicesEdgeCasesAndProbes(t *testing.T) {
	// 1. resolveChannels fallback from Interfaces when MultiWAN.Channels is empty
	cfg := config.DefaultConfig()
	cfg.MultiWAN.Channels = nil
	derived := resolveChannels(cfg)
	if len(derived) != 2 || derived[0].Interface != "eth0" || derived[1].Interface != "eth2" {
		t.Fatalf("expected 2 derived WAN channels from Interfaces, got: %+v", derived)
	}

	// 2. Mock defaultProbe and nil-driver TCP loopback defaultProbe
	sandbox := t.TempDir()
	drv, _ := driver.NewMockDriver(sandbox)
	mgrMock := NewMultiWANManager(drv, func() *config.Config { return cfg })
	rtt1, err := mgrMock.defaultProbe(context.Background(), config.MultiWANChannel{Priority: 1}, []string{"1.1.1.1"})
	if err != nil || rtt1 != 14 {
		t.Fatalf("expected mock prio 1 RTT 14, got %d err=%v", rtt1, err)
	}
	rtt2, err := mgrMock.defaultProbe(context.Background(), config.MultiWANChannel{Priority: 2}, []string{"1.1.1.1"})
	if err != nil || rtt2 != 26 {
		t.Fatalf("expected mock prio 2 RTT 26, got %d err=%v", rtt2, err)
	}

	// TCP loopback probe (nil drv exercises real dialer)
	mgrTCP := NewMultiWANManager(nil, nil)
	if _, err := mgrTCP.ProbeNow(context.Background()); err != nil {
		t.Fatalf("ProbeNow with nil getConfig should succeed: %v", err)
	}
	mgrTCP.SyncConfig(nil)
	mgrTCP.SetProbeFunc(nil)

	// Unreachable target & reachable TCP loopback listener
	if _, err := mgrTCP.defaultProbe(context.Background(), config.MultiWANChannel{ID: "w1"}, []string{"", "127.0.0.1:1"}); err == nil {
		t.Fatalf("expected error for unreachable probe target")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		go func() {
			c, _ := ln.Accept()
			if c != nil {
				_ = c.Close()
			}
		}()
		rtt, perr := mgrTCP.defaultProbe(context.Background(), config.MultiWANChannel{ID: "w1"}, []string{ln.Addr().String()})
		_ = ln.Close()
		if perr != nil || rtt < 1 {
			t.Fatalf("expected TCP loopback probe success, got rtt=%d err=%v", rtt, perr)
		}
	}

	// Tie-breaking by Weight and ID in selectBestChannelLocked
	tie := map[string]*WANChannelStatus{
		"a": {ID: "a", Enabled: true, State: StateUp, Priority: 1, Weight: 50},
		"b": {ID: "b", Enabled: true, State: StateUp, Priority: 1, Weight: 100},
	}
	if best := selectBestChannelLocked(tie, []string{"a", "b"}, ""); best != "b" {
		t.Fatalf("expected higher weight 'b' to win tie, got %s", best)
	}

	// 3. ForceActiveChannel & SetSimulatedDown error cases
	if err := mgrMock.SetSimulatedDown("missing", true); err == nil {
		t.Fatalf("expected error for missing channel in SetSimulatedDown")
	}
	if _, err := mgrMock.ForceActiveChannel(context.Background(), "missing"); err == nil {
		t.Fatalf("expected error for missing channel in ForceActiveChannel")
	}
	if _, err := mgrMock.ForceActiveChannel(context.Background(), "if_wan2"); err == nil {
		t.Fatalf("expected error for disabled channel in ForceActiveChannel")
	}

	// 4. DnsmasqSupervisor edge cases
	sup := NewDnsmasqSupervisor("mock", t.TempDir())
	if err := sup.Apply(nil); err == nil {
		t.Fatalf("expected error on Apply(nil)")
	}
	if err := sup.Restart(); err == nil {
		t.Fatalf("expected error on Restart when disabled")
	}
	prev, err := sup.ConfigPreview(cfg)
	if err != nil || !strings.Contains(prev, "bind-interfaces") {
		t.Fatalf("ConfigPreview(cfg) failed: %v", err)
	}
}
