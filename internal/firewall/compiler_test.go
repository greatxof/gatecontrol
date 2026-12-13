package firewall

import (
	"strings"
	"testing"

	"gatecontrol/internal/config"
)

func TestCompileDefaultNFTables(t *testing.T) {
	cfg := config.DefaultConfig()
	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	mustContain := []string{
		"table inet gatecontrol",
		"set wan_autobanned_v4",
		"chain raw_prerouting",
		"chain input",
		"policy drop;",
		"tcp dport { 27520, 17510 } accept",
		"table ip gatecontrol_nat",
		"masquerade",
	}
	for _, needle := range mustContain {
		if !strings.Contains(script, needle) {
			t.Fatalf("compiled nftables missing %q\n---\n%s", needle, script)
		}
	}
}

func TestCompileStage3CaptivePortalAndL7(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.CaptivePortal.Enabled = true
	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	mustContain := []string{
		"set l7_torrents_v4",
		"set l7_remote_desktop_v4",
		"set captive_walled_garden_v4",
		"Captive Portal HTTP Intercept",
		"redirect to :17510",
		"Captive Portal: unauthorized drop",
		"ip saddr @group_grp_it_v4 counter accept",
		"ip daddr @l7_torrents_v4 counter drop",
		"ip daddr @l7_remote_desktop_v4 counter drop",
		"ct original packets <= 8 queue num 100 bypass",
	}
	for _, needle := range mustContain {
		if !strings.Contains(script, needle) {
			t.Fatalf("compiled Stage 3 nftables missing %q\n---\n%s", needle, script)
		}
	}
}

func TestCompileStage4AntivirusProxy(t *testing.T) {
	// Default: ClamAV disabled -> no proxy redirects
	cfg := config.DefaultConfig()
	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile default failed: %v", err)
	}
	if strings.Contains(script, "Antivirus Transparent") {
		t.Fatalf("expected no antivirus proxy redirect when ClamAV disabled")
	}

	// ClamAV enabled, SSL inspection disabled -> HTTP 80 only -> :18080
	cfg.Antivirus.ClamAVEnabled = true
	cfg.Antivirus.SSLInspectionEnabled = false
	script, err = Compile(cfg)
	if err != nil {
		t.Fatalf("Compile HTTP-only failed: %v", err)
	}
	if !strings.Contains(script, "tcp dport 80 redirect to :18080") {
		t.Fatalf("expected HTTP redirect to :18080\n---\n%s", script)
	}
	if strings.Contains(script, "tcp dport 443 redirect") {
		t.Fatalf("did not expect HTTPS redirect when SSL inspection is disabled\n---\n%s", script)
	}

	// ClamAV + SSL inspection enabled + exempt group
	cfg.Antivirus.SSLInspectionEnabled = true
	cfg.Antivirus.ExemptGroups = []string{"grp_it"}
	script, err = Compile(cfg)
	if err != nil {
		t.Fatalf("Compile HTTP+HTTPS failed: %v", err)
	}
	for _, needle := range []string{
		"tcp dport { 18080, 18081 } accept",
		"ip saddr @group_grp_it_v4 tcp dport { 80, 443 } return",
		"ip daddr != @ssl_inspection_bypass_v4 tcp dport 80 redirect to :18080",
		"ip daddr != @ssl_inspection_bypass_v4 tcp dport 443 redirect to :18081",
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("compiled Stage 4 nftables missing %q\n---\n%s", needle, script)
		}
	}
}

func TestCompileStage7DefinitionsAndSimulator(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Firewall.Rules = append(cfg.Firewall.Rules,
		config.FirewallRule{
			ID:             "rule_vpn_in",
			Name:           "Allow WireGuard to Firewall",
			Enabled:        true,
			Order:          0,
			Source:         "WAN",
			Destination:    "FIREWALL",
			Services:       []string{"WireGuard"},
			TimeIntervalID: "ti_workhours",
			Action:         "allow",
			NAT:            "none",
		},
		config.FirewallRule{
			ID:          "rule_srv_out",
			Name:        "Allow Servers Mail",
			Enabled:     true,
			Order:       0,
			Source:      "@ipgroup:ipgrp_servers",
			Destination: "WAN",
			Service:     "Mail Services",
			Action:      "allow",
			NAT:         "masquerade",
		},
	)

	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile Stage 7 failed: %v", err)
	}
	for _, needle := range []string{
		"set ipgroup_ipgrp_servers_v4 { type ipv4_addr; flags interval; elements = { 192.168.10.10-192.168.10.50 }; }",
		"ip saddr @ipgroup_ipgrp_servers_v4 oifname \"eth0\" tcp dport { 25,465,587,993,995 } counter accept comment \"Allow Servers Mail\"",
		"udp dport { 51820 } meta day { \"Monday\", \"Tuesday\", \"Wednesday\", \"Thursday\", \"Friday\" } meta hour \"09:00\"-\"18:00\" counter accept comment \"Allow WireGuard to Firewall\"",
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("compiled Stage 7 nftables missing %q\n---\n%s", needle, script)
		}
	}

	res := SimulatePacket(cfg, PacketTestRequest{
		SrcIP:    "192.168.10.25",
		DstIP:    "8.8.8.8",
		SrcZone:  "LAN",
		DstZone:  "WAN",
		Protocol: "tcp",
		DstPort:  587,
	})
	if !res.Matched || res.RuleID != "rule_srv_out" || res.Action != "allow" {
		t.Fatalf("unexpected simulation result for server mail: %+v", res)
	}

	resIn := SimulatePacket(cfg, PacketTestRequest{
		SrcIP:    "1.2.3.4",
		DstIP:    "185.12.44.10",
		SrcZone:  "WAN",
		DstZone:  "FIREWALL",
		Protocol: "udp",
		DstPort:  51820,
		Day:      "mon",
		Time:     "10:30",
	})
	if !resIn.Matched || resIn.RuleID != "rule_vpn_in" || resIn.Action != "allow" {
		t.Fatalf("unexpected simulation result for firewall input: %+v", resIn)
	}
}

func TestCompileStage8SmartRoutingAndWireGuard(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.VPN.WireGuard.Interfaces = []config.WireGuardInterface{
		{
			ID:         "wg_0",
			Name:       "wg0",
			Enabled:    true,
			ListenPort: 51822,
			Address:    "10.8.0.1/24",
		},
	}
	cfg.VPN.SmartRouting = config.SmartRoutingConfig{
		Enabled:       true,
		Mode:          "tproxy",
		TProxyPort:    17893,
		RoutingMark:   666,
		DNSListenPort: 1053,
	}

	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	for _, want := range []string{
		`udp dport 51822 accept comment "WireGuard VPN"`,
		`iifname "wg0" accept comment "WireGuard VPN input"`,
		`iifname "wg0" accept comment "WireGuard VPN forward"`,
		`chain mangle_prerouting`,
		`meta mark 0x29a return comment "Mihomo routing-mark loop prevention"`,
		`tcp dport { 27520, 17510 } return comment "Exclude GateControl perimeter ports"`,
		`192.168.0.0/16`,
		`tproxy ip to 127.0.0.1:17893 meta mark set 0x1 accept comment "Mihomo TProxy Intercept"`,
		`chain mangle_output`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in compiled script:\n%s", want, script)
		}
	}

	cfg.VPN.SmartRouting.Mode = "tun"
	tunScript, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile tun: %v", err)
	}
	if !strings.Contains(tunScript, `iifname "mihomo0" accept`) || strings.Contains(tunScript, "tproxy ip to") {
		t.Fatalf("expected mihomo0 forward and no tproxy in tun mode:\n%s", tunScript)
	}
}

func TestSafeDefaultFirewallRulesAndSimulation(t *testing.T) {
	cfg := config.DefaultConfig()
	script, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile default config: %v", err)
	}

	for _, want := range []string{
		`iifname "lo" accept`,
		`ct state invalid drop`,
		`ct state established,related accept`,
		`tcp flags syn tcp option maxseg size set rt mtu comment "TCP MSS Clamping"`,
		`limit rate 20/second burst 40 packets accept`,
		`ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16 } counter drop`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("default nftables missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, `udp dport 51820 accept`) {
		t.Fatalf("WireGuard UDP port should not be open on WAN when disabled:\n%s", script)
	}

	cases := []struct {
		name    string
		req     PacketTestRequest
		wantAct string
	}{
		{"LAN->WAN HTTPS", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "1.1.1.1", SrcZone: "LAN", DstZone: "WAN", Protocol: "tcp", DstPort: 443}, "allow"},
		{"LAN->WAN HTTP", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "1.1.1.1", SrcZone: "LAN", DstZone: "WAN", Protocol: "tcp", DstPort: 80}, "allow"},
		{"LAN->WAN DNS", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "8.8.8.8", SrcZone: "LAN", DstZone: "WAN", Protocol: "udp", DstPort: 53}, "allow"},
		{"LAN->FW WebUI", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 27520}, "allow"},
		{"LAN->FW Portal", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 17510}, "allow"},
		{"LAN->FW DNS", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "udp", DstPort: 53}, "allow"},
		{"LAN->FW DHCP", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "udp", DstPort: 67}, "allow"},
		{"LAN->FW ICMP", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "icmp", DstPort: 0}, "allow"},
		{"LAN->FW Mihomo", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 17893}, "drop"},
		{"LAN->FW ClamAV", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 3310}, "drop"},
		{"LAN->FW SSH", PacketTestRequest{SrcIP: "192.168.10.25", DstIP: "192.168.10.1", SrcZone: "LAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 22}, "drop"},
		{"WAN->FW WebUI", PacketTestRequest{SrcIP: "203.0.113.5", DstIP: "185.12.44.10", SrcZone: "WAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 27520}, "drop"},
		{"WAN->FW Portal", PacketTestRequest{SrcIP: "203.0.113.5", DstIP: "185.12.44.10", SrcZone: "WAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 17510}, "drop"},
		{"WAN->FW DNS", PacketTestRequest{SrcIP: "203.0.113.5", DstIP: "185.12.44.10", SrcZone: "WAN", DstZone: "FIREWALL", Protocol: "udp", DstPort: 53}, "drop"},
		{"WAN->FW SSH", PacketTestRequest{SrcIP: "203.0.113.5", DstIP: "185.12.44.10", SrcZone: "WAN", DstZone: "FIREWALL", Protocol: "tcp", DstPort: 22}, "drop"},
		{"WAN->LAN New", PacketTestRequest{SrcIP: "203.0.113.5", DstIP: "192.168.10.25", SrcZone: "WAN", DstZone: "LAN", Protocol: "tcp", DstPort: 80}, "drop"},
	}
	for _, tc := range cases {
		res := SimulatePacket(cfg, tc.req)
		if res.Action != tc.wantAct {
			t.Fatalf("%s: got action %q (%s), want %q", tc.name, res.Action, res.Explanation, tc.wantAct)
		}
	}
}

func TestCompileVLESSInboundWANPort(t *testing.T) {
	cfg := config.DefaultConfig()
	// Disabled by default -> port must NOT be opened on WAN
	nftOff, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile disabled: %v", err)
	}
	if strings.Contains(nftOff, "VLESS-Reality Inbound") {
		t.Fatalf("expected VLESS-Reality Inbound port closed when disabled:\n%s", nftOff)
	}

	// Enabled -> opens configured tcp dport on WAN in chain input
	cfg.VPN.VLESSInbound.Enabled = true
	cfg.VPN.VLESSInbound.ListenPort = 8443
	nftOn, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile enabled: %v", err)
	}
	want := `iifname "eth0" tcp dport 8443 accept comment "VLESS-Reality Inbound"`
	if !strings.Contains(nftOn, want) {
		t.Fatalf("expected %q in nftables output:\n%s", want, nftOn)
	}
}

func TestCompileStage10ReverseAndExplicitProxy(t *testing.T) {
	cfg := config.DefaultConfig()
	nftOff, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile disabled: %v", err)
	}
	if strings.Contains(nftOff, "Reverse Proxy") || strings.Contains(nftOff, "Explicit HTTP/CONNECT Proxy") {
		t.Fatalf("expected proxy ports closed when disabled:\n%s", nftOff)
	}

	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.HTTPPort = 80
	cfg.ReverseProxy.HTTPSPort = 443
	cfg.ExplicitProxy.Enabled = true
	cfg.ExplicitProxy.ListenPort = 3128
	cfg.ExplicitProxy.AllowedInterfaces = []string{"eth1", "eth0"} // eth0 is WAN, must NOT be opened
	cfg.VPN.SmartRouting.Enabled = true

	nftOn, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile enabled: %v", err)
	}
	if !strings.Contains(nftOn, `iifname "eth0" tcp dport { 80, 443 } accept comment "Reverse Proxy"`) {
		t.Fatalf("expected Reverse Proxy WAN rule in:\n%s", nftOn)
	}
	if !strings.Contains(nftOn, `iifname "eth1" tcp dport 3128 accept comment "Explicit HTTP/CONNECT Proxy"`) {
		t.Fatalf("expected Explicit Proxy LAN rule in:\n%s", nftOn)
	}
	if strings.Contains(nftOn, `iifname "eth0" tcp dport 3128`) {
		t.Fatalf("Explicit Proxy must NEVER be opened on WAN:\n%s", nftOn)
	}
	if !strings.Contains(nftOn, `tcp dport 3128 return comment "Exclude Explicit Proxy"`) {
		t.Fatalf("expected mangle_prerouting exclusion for Explicit Proxy:\n%s", nftOn)
	}
}

func TestCompileStage11IPSMACConnLimitsGeoIP(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.IPS.Enabled = true
	cfg.IPS.Mode = "drop"
	cfg.IPS.AnomalyProfile = "high"
	cfg.IPS.WhitelistCIDRs = []string{"203.0.113.10"}
	cfg.DHCP.Reservations = []config.DHCPReservation{
		{MAC: "AA:BB:CC:DD:EE:01", IP: "192.168.10.50", Hostname: "srv1"},
	}
	cfg.MACFilter.Interfaces = []config.MACFilterInterface{
		{Interface: "eth1", Mode: "allowlist", MACs: []string{"11:22:33:44:55:66"}, LinkWithDHCP: true},
	}
	cfg.ConnLimits = config.ConnLimitsConfig{
		Enabled:           true,
		MaxConnPerHost:    256,
		NewConnRatePerSec: 50,
		Burst:             100,
		ExemptIPGroups:    []string{"ipgrp_admins"},
	}
	cfg.GeoIP = config.GeoIPConfig{
		Enabled:   true,
		Mode:      "block",
		Countries: []string{"CN"},
		Direction: "both",
	}

	nft, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	expected := []string{
		"set ips_threat_v4 { type ipv4_addr; flags interval; }",
		"set geoip_blocked_v4 { type ipv4_addr; flags interval; }",
		"set ips_whitelist_v4 { type ipv4_addr; flags interval; elements = { 203.0.113.10 }; }",
		"set mac_filter_eth1 { type ether_addr; elements = { 11:22:33:44:55:66, aa:bb:cc:dd:ee:01 }; }",
		"ip saddr != @ips_whitelist_v4 ip saddr @ips_threat_v4 log prefix \"GC_IPS_THREAT: \" counter drop",
		"IPS Anomaly: XMAS scan",
		"IPS Anomaly: FIN scan",
		"IPS Anomaly: IP fragment",
		"IPS Anomaly: RST flood",
		`iifname "eth1" ether saddr != @mac_filter_eth1 counter drop comment "MAC Allowlist: eth1"`,
		"ct state new jump conn_limits",
		"chain conn_limits {",
		`ip saddr @ipgroup_ipgrp_admins_v4 return comment "ConnLimits Exempt"`,
		"meter conn_count_v4 { ip saddr ct count over 256 } counter drop",
		"meter conn_rate_v4 { ip saddr limit rate over 50/second burst 100 packets } counter drop",
		`comment "GeoIP Block Inbound"`,
		`comment "GeoIP Block Outbound"`,
	}
	for _, needle := range expected {
		if !strings.Contains(nft, needle) {
			t.Fatalf("missing %q in compiled nftables:\n%s", needle, nft)
		}
	}

	// Verify log_only + allow_only + low anomaly profile
	cfg.IPS.Mode = "log_only"
	cfg.IPS.AnomalyProfile = "low"
	cfg.GeoIP.Mode = "allow_only"
	nftLog, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile log_only failed: %v", err)
	}
	if !strings.Contains(nftLog, `comment "IPS Threat Feed (log_only)"`) {
		t.Fatalf("expected log_only IPS rule:\n%s", nftLog)
	}
	if strings.Contains(nftLog, "IPS Anomaly: FIN scan") || strings.Contains(nftLog, "IPS Anomaly: IP fragment") {
		t.Fatalf("low profile must not include medium/high anomaly rules:\n%s", nftLog)
	}
	if !strings.Contains(nftLog, `ip saddr != @geoip_blocked_v4 counter drop comment "GeoIP Allow-Only Inbound"`) {
		t.Fatalf("expected GeoIP Allow-Only Inbound rule:\n%s", nftLog)
	}
}

func TestCompileStage12QoSAndAccounting(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.QoS = config.QoSConfig{
		Enabled:      true,
		UploadMbps:   100,
		DownloadMbps: 100,
		Rules: []config.QoSRule{
			{
				ID:           "qos_staff_web",
				Order:        1,
				Name:         "Staff Web QoS",
				Enabled:      true,
				SourceGroups: []string{"grp_staff"},
				Services:     []string{"HTTP/HTTPS"},
				Priority:     1,
				PacketMark:   0x10001,
			},
		},
	}
	cfg.Accounting = config.AccountingConfig{
		Enabled:           true,
		ResetDayOfMonth:   1,
		PollIntervalSec:   30,
		QuotaAction:       "throttle",
		QuotaThrottleKbps: 512,
	}

	nft, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	for _, want := range []string{
		"set quota_exceeded_v4 { type ipv4_addr; }",
		"set quota_throttled_v4 { type ipv4_addr; }",
		"chain mangle_postrouting {",
		`meta mark 0x29a return comment "Preserve Mihomo routing-mark"`,
		`ip saddr @quota_throttled_v4 meta mark set 0x10fff counter comment "Accounting: Quota Throttled Outbound"`,
		`ip daddr @quota_throttled_v4 meta mark set 0x10fff counter comment "Accounting: Quota Throttled Inbound"`,
		`ip saddr @group_grp_staff_v4 tcp dport { 80,443 } meta mark set 0x10001 counter comment "QoS: Staff Web QoS"`,
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("missing %q in compiled nftables:\n%s", want, nft)
		}
	}

	cfg.Accounting.QuotaAction = "block"
	nftBlock, err := Compile(cfg)
	if err != nil {
		t.Fatalf("Compile block failed: %v", err)
	}
	if !strings.Contains(nftBlock, `ip saddr @quota_exceeded_v4 counter drop comment "Accounting: Quota Exceeded"`) {
		t.Fatalf("expected quota_exceeded_v4 drop rule:\n%s", nftBlock)
	}
}
