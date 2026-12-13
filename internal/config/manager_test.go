package config

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestManagerApplyAndRollback(t *testing.T) {
	dir := t.TempDir()
	var appliedPort int
	mgr, err := NewManager(dir, func(cfg *Config) error {
		appliedPort = cfg.System.AdminPort
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	next := mgr.Get()
	next.System.AdminPort = 31500
	if err := mgr.ApplyPending(next, 150*time.Millisecond); err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	if appliedPort != 31500 {
		t.Fatalf("expected appliedPort=31500, got %d", appliedPort)
	}
	if !mgr.TransactionState().Pending {
		t.Fatal("expected pending transaction")
	}

	// Wait for auto-rollback
	time.Sleep(300 * time.Millisecond)
	if mgr.TransactionState().Pending {
		t.Fatal("expected transaction to auto-rollback")
	}
	if appliedPort != 27520 || mgr.Get().System.AdminPort != 27520 {
		t.Fatalf("expected rollback to 27520, got applied=%d current=%d", appliedPort, mgr.Get().System.AdminPort)
	}
}

func TestManagerApplyAndConfirm(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	next := mgr.Get()
	next.System.Hostname = "gw-office-01"
	if err := mgr.ApplyPending(next, 2*time.Second); err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	if err := mgr.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}
	if mgr.TransactionState().Pending {
		t.Fatal("expected pending=false after confirm")
	}
	if mgr.Get().System.Hostname != "gw-office-01" {
		t.Fatalf("expected updated hostname")
	}
}

func TestConfigRejectsPort443(t *testing.T) {
	cfg := DefaultConfig()
	cfg.System.AdminPort = 8443
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for port 8443")
	}
}

func TestManagerPreservesUserPasswordHashOnApply(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	next := mgr.Get()
	if len(next.Users) == 0 || next.Users[0].PasswordHash == "" {
		t.Fatal("expected default users with password hash")
	}
	origHash := next.Users[0].PasswordHash

	// Simulate JSON payload where PasswordHash (`json:"-"`) is omitted
	next.Users[0].PasswordHash = ""
	next.Users[0].FullName = "Иван Обновлённый"

	if err := mgr.ApplyPending(next, 2*time.Second); err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	if err := mgr.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	got := mgr.Get()
	if got.Users[0].PasswordHash != origHash {
		t.Fatalf("expected user password hash to be preserved")
	}
	if !got.Users[0].HasPassword {
		t.Fatalf("expected HasPassword=true")
	}
}

func TestManagerUpdateImmediateAndStage3Validation(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	err = mgr.UpdateImmediate(func(cfg *Config) error {
		cfg.Groups = append(cfg.Groups, Group{ID: "grp_sales", Name: "Отдел продаж"})
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateImmediate: %v", err)
	}
	if mgr.TransactionState().Pending {
		t.Fatal("UpdateImmediate must not trigger 60s rollback transaction")
	}

	// Duplicate username should fail validation
	bad := mgr.Get()
	bad.Users = append(bad.Users, User{ID: "usr_dup", Username: "ivan", Enabled: true})
	if err := bad.Validate(); err == nil {
		t.Fatal("expected duplicate username validation error")
	}

	// Invalid ClamAV fail policy should fail validation
	bad2 := mgr.Get()
	bad2.Antivirus.ClamAVFailPolicy = "invalid_policy"
	if err := bad2.Validate(); err == nil {
		t.Fatal("expected invalid clamavFailPolicy validation error")
	}
}

func TestManagerEventSink(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, func(cfg *Config) error { return nil })
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	var actions []string
	mgr.SetEventSink(func(action, severity, message string) {
		actions = append(actions, action)
	})

	cfg := mgr.Get()
	cfg.System.Hostname = "gw-events-test"
	if err := mgr.ApplyPending(cfg, 5*time.Second); err != nil {
		t.Fatalf("ApplyPending: %v", err)
	}
	if err := mgr.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}
	cfg2 := mgr.Get()
	cfg2.System.Hostname = "gw-events-rb"
	if err := mgr.ApplyPending(cfg2, 5*time.Second); err != nil {
		t.Fatalf("ApplyPending 2: %v", err)
	}
	if err := mgr.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	expected := []string{"apply_pending", "commit", "apply_pending", "rollback"}
	if len(actions) != len(expected) {
		t.Fatalf("expected actions %v, got %v", expected, actions)
	}
	for i := range expected {
		if actions[i] != expected[i] {
			t.Fatalf("action[%d] = %q, want %q", i, actions[i], expected[i])
		}
	}
}

func TestStage8VPNSecretPreservationAndValidation(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	cfg := mgr.Get()
	cfg.VPN.WireGuard.Interfaces = []WireGuardInterface{
		{
			ID:         "wg_0",
			Name:       "wg0",
			Enabled:    true,
			ListenPort: 51820,
			Address:    "10.8.0.1/24",
			PrivateKey: "secret-srv-priv",
			PublicKey:  "pub-srv",
			Peers: []WireGuardPeer{
				{
					ID:           "p1",
					Name:         "client1",
					Enabled:      true,
					PublicKey:    "pub-cli",
					PrivateKey:   "secret-cli-priv",
					PresharedKey: "secret-psk",
					AllowedIPs:   []string{"10.8.0.2/32"},
				},
			},
		},
	}
	cfg.VPN.SmartRouting.ControllerSecret = "ctrl-secret"
	if err := mgr.ApplyPending(cfg, 2*time.Second); err != nil {
		t.Fatalf("ApplyPending initial VPN: %v", err)
	}
	_ = mgr.ConfirmCommit()

	// Simulate UI payload where json:"-" secret fields are empty
	next := mgr.Get()
	next.VPN.WireGuard.Interfaces[0].PrivateKey = ""
	next.VPN.WireGuard.Interfaces[0].Peers[0].PrivateKey = ""
	next.VPN.WireGuard.Interfaces[0].Peers[0].PresharedKey = ""
	next.VPN.SmartRouting.ControllerSecret = ""
	if err := mgr.ApplyPending(next, 2*time.Second); err != nil {
		t.Fatalf("ApplyPending omit secrets: %v", err)
	}
	_ = mgr.ConfirmCommit()

	got := mgr.Get()
	if got.VPN.WireGuard.Interfaces[0].PrivateKey != "secret-srv-priv" {
		t.Fatalf("lost WG interface private key")
	}
	if got.VPN.WireGuard.Interfaces[0].Peers[0].PrivateKey != "secret-cli-priv" ||
		got.VPN.WireGuard.Interfaces[0].Peers[0].PresharedKey != "secret-psk" {
		t.Fatalf("lost WG peer secrets")
	}
	if got.VPN.SmartRouting.ControllerSecret != "ctrl-secret" {
		t.Fatalf("lost SmartRouting controller secret")
	}

	// Validation error on invalid WG CIDR
	bad := mgr.Get()
	bad.VPN.WireGuard.Interfaces[0].Address = "not-a-cidr"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "CIDR") {
		t.Fatalf("expected CIDR validation error, got %v", err)
	}
}

func TestVLESSInboundValidationCloneAndSecretPreservation(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	cfg := mgr.Get()
	cfg.VPN.VLESSInbound = VLESSInboundConfig{
		Enabled:     true,
		ListenPort:  443,
		ServerHost:  "vpn.example.com",
		Dest:        "www.microsoft.com:443",
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  "secret-vless-priv",
		PublicKey:   "pub-vless-key",
		ShortIDs:    []string{"1a2b3c4d"},
		Clients: []VLESSInboundClient{
			{ID: "vc1", Name: "alice", UUID: "550e8400-e29b-41d4-a716-446655440000", Flow: "xtls-rprx-vision", Enabled: true},
		},
	}
	if err := mgr.ApplyPending(cfg, 5*time.Second); err != nil {
		t.Fatalf("ApplyPending valid VLESSInbound: %v", err)
	}
	_ = mgr.ConfirmCommit()

	// Clone deep-copy check
	cloned := mgr.Get().Clone()
	cloned.VPN.VLESSInbound.ServerNames[0] = "changed.example.com"
	cloned.VPN.VLESSInbound.ShortIDs[0] = "deadbeef"
	cloned.VPN.VLESSInbound.Clients[0].Name = "mutated"
	orig := mgr.Get()
	if orig.VPN.VLESSInbound.ServerNames[0] != "www.microsoft.com" ||
		orig.VPN.VLESSInbound.ShortIDs[0] != "1a2b3c4d" ||
		orig.VPN.VLESSInbound.Clients[0].Name != "alice" ||
		!orig.VPN.VLESSInbound.HasPrivateKey {
		t.Fatalf("Clone mutated original VLESSInbound: %+v", orig.VPN.VLESSInbound)
	}

	// Secret preservation when PrivateKey is omitted on Safe-Apply
	upd := mgr.Get()
	upd.VPN.VLESSInbound.PrivateKey = ""
	upd.VPN.VLESSInbound.ServerHost = "vpn2.example.com"
	if err := mgr.ApplyPending(upd, 5*time.Second); err != nil {
		t.Fatalf("ApplyPending omit PrivateKey: %v", err)
	}
	_ = mgr.ConfirmCommit()
	if got := mgr.Get(); got.VPN.VLESSInbound.PrivateKey != "secret-vless-priv" {
		t.Fatalf("lost VLESSInbound.PrivateKey on Safe-Apply: got %q", got.VPN.VLESSInbound.PrivateKey)
	}

	// Validation error cases
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"port collision admin", func(c *Config) { c.VPN.VLESSInbound.ListenPort = c.System.AdminPort }},
		{"port collision portal", func(c *Config) { c.VPN.VLESSInbound.ListenPort = c.System.PortalPort }},
		{"invalid port", func(c *Config) { c.VPN.VLESSInbound.ListenPort = 70000 }},
		{"invalid dest", func(c *Config) { c.VPN.VLESSInbound.Dest = "no-port" }},
		{"empty serverNames", func(c *Config) { c.VPN.VLESSInbound.ServerNames = nil }},
		{"empty publicKey", func(c *Config) { c.VPN.VLESSInbound.PublicKey = "" }},
		{"invalid shortId hex", func(c *Config) { c.VPN.VLESSInbound.ShortIDs = []string{"zz"} }},
		{"odd shortId len", func(c *Config) { c.VPN.VLESSInbound.ShortIDs = []string{"abc"} }},
		{"empty client name", func(c *Config) { c.VPN.VLESSInbound.Clients[0].Name = "" }},
		{"empty client uuid", func(c *Config) { c.VPN.VLESSInbound.Clients[0].UUID = "" }},
		{"duplicate client uuid", func(c *Config) {
			c.VPN.VLESSInbound.Clients = append(c.VPN.VLESSInbound.Clients, VLESSInboundClient{
				ID: "vc2", Name: "bob", UUID: c.VPN.VLESSInbound.Clients[0].UUID, Enabled: true,
			})
		}},
	}
	for _, tc := range cases {
		bad := mgr.Get()
		tc.edit(bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestStage9NetServicesValidationAndClone(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should validate: %v", err)
	}

	// Clone deep-copy check
	cfg.DHCP.Reservations = []DHCPReservation{{MAC: "00:11:22:33:44:55", IP: "192.168.10.50", Hostname: "srv"}}
	cfg.DNS.ConditionalForwarders = []DNSConditionalForwarder{{Domain: "corp.local", UpstreamIP: "10.0.0.53"}}
	cfg.DNS.NFTSetMappings = []DNSNFTSetMapping{{Domain: "example.com", SetName: "vpn_v4", Enabled: true}}
	cp := cfg.Clone()
	cp.DHCP.Pools[0].DNSServers[0] = "9.9.9.9"
	cp.DHCP.Reservations[0].Hostname = "mutated"
	cp.DNS.Hosts[0].IP = "10.0.0.1"
	cp.MultiWAN.Channels[0].Gateway = "1.2.3.4"
	if cfg.DHCP.Pools[0].DNSServers[0] == "9.9.9.9" || cfg.DHCP.Reservations[0].Hostname == "mutated" ||
		cfg.DNS.Hosts[0].IP == "10.0.0.1" || cfg.MultiWAN.Channels[0].Gateway == "1.2.3.4" {
		t.Fatalf("Clone did not deep-copy Stage 9 slices")
	}

	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"dhcp pool on wan", func(c *Config) { c.DHCP.Pools[0].Interface = "eth0" }},
		{"dhcp invalid range", func(c *Config) { c.DHCP.Pools[0].RangeStart = "192.168.10.250"; c.DHCP.Pools[0].RangeEnd = "192.168.10.100" }},
		{"dhcp invalid leaseTime", func(c *Config) { c.DHCP.Pools[0].LeaseTime = "forever" }},
		{"dhcp invalid mac", func(c *Config) { c.DHCP.Reservations = []DHCPReservation{{MAC: "bad-mac", IP: "192.168.10.50"}} }},
		{"dhcp duplicate ip", func(c *Config) {
			c.DHCP.Reservations = []DHCPReservation{
				{MAC: "00:11:22:33:44:55", IP: "192.168.10.50"},
				{MAC: "00:11:22:33:44:56", IP: "192.168.10.50"},
			}
		}},
		{"dns invalid upstream", func(c *Config) { c.DNS.UpstreamServers = []string{"not-an-ip"} }},
		{"dns invalid host", func(c *Config) { c.DNS.Hosts = []DNSHostEntry{{Hostname: "bad/host", IP: "192.168.10.2"}} }},
		{"dns invalid nftset", func(c *Config) { c.DNS.NFTSetMappings = []DNSNFTSetMapping{{Domain: "ex.com", SetName: "bad-name!", Enabled: true}} }},
		{"multiwan bad mode", func(c *Config) { c.MultiWAN.Mode = "magic" }},
		{"multiwan duplicate iface", func(c *Config) { c.MultiWAN.Channels[1].Interface = "eth0" }},
	}
	for _, tc := range cases {
		bad := cfg.Clone()
		tc.edit(bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestStage10ProxyConfigValidationAndClone(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ContentFilter.Enabled || cfg.ReverseProxy.Enabled || cfg.ExplicitProxy.Enabled {
		t.Fatalf("Stage 10 proxies must be disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	cfg.Definitions.SSLCertificates = []SSLCertificateMeta{
		{ID: "cert_app", Name: "App Cert", Source: "self_signed", Domains: []string{"app.example.com"}},
	}
	cfg.ContentFilter = ContentFilterConfig{
		Enabled: true,
		Rules: []ContentFilterRule{
			{
				ID:                "cf1",
				Order:             1,
				Name:              "Block Ads & Exe",
				Enabled:           true,
				SourceGroups:      []string{"grp_staff"},
				URLGroupIDs:       []string{"urlgrp_ads"},
				BlockedExtensions: []string{".exe"},
				Action:            "deny",
			},
		},
	}
	cfg.ReverseProxy = ReverseProxyConfig{
		Enabled:   true,
		HTTPPort:  80,
		HTTPSPort: 443,
		Rules: []ReverseProxyRule{
			{
				ID:              "rp1",
				Name:            "App",
				Enabled:         true,
				Host:            "app.example.com",
				UpstreamURL:     "http://192.168.10.20:8080",
				CertID:          "cert_app",
				ForceHTTPS:      true,
				PreserveHost:    true,
				AllowedIPGroups: []string{"ipgrp_admins"},
				WebSocket:       true,
			},
		},
	}
	cfg.ExplicitProxy = ExplicitProxyConfig{
		Enabled:           true,
		ListenPort:        3128,
		RequireAuth:       true,
		AllowedInterfaces: []string{"eth1"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid Stage 10 config failed: %v", err)
	}

	cloned := cfg.Clone()
	cloned.ContentFilter.Rules[0].BlockedExtensions[0] = ".zip"
	cloned.ReverseProxy.Rules[0].AllowedIPGroups[0] = "other"
	cloned.ExplicitProxy.AllowedInterfaces[0] = "eth9"
	if cfg.ContentFilter.Rules[0].BlockedExtensions[0] != ".exe" ||
		cfg.ReverseProxy.Rules[0].AllowedIPGroups[0] != "ipgrp_admins" ||
		cfg.ExplicitProxy.AllowedInterfaces[0] != "eth1" {
		t.Fatalf("Clone() did not deep-copy Stage 10 slices")
	}

	cases := []struct {
		name string
		edit func(c *Config)
	}{
		{"cf invalid action", func(c *Config) { c.ContentFilter.Rules[0].Action = "drop_all" }},
		{"cf invalid redirect", func(c *Config) { c.ContentFilter.Rules[0].RedirectURL = "ftp://bad" }},
		{"rp port conflict admin", func(c *Config) { c.ReverseProxy.HTTPPort = c.System.AdminPort }},
		{"rp port conflict vless", func(c *Config) {
			c.VPN.VLESSInbound.Enabled = true
			c.VPN.VLESSInbound.ListenPort = 443
			c.VPN.VLESSInbound.PublicKey = "pub"
		}},
		{"rp invalid upstream", func(c *Config) { c.ReverseProxy.Rules[0].UpstreamURL = "not-a-url" }},
		{"rp unknown certId", func(c *Config) { c.ReverseProxy.Rules[0].CertID = "missing_cert" }},
		{"ep port conflict tproxy", func(c *Config) { c.ExplicitProxy.ListenPort = 17893 }},
		{"ep wan interface forbidden", func(c *Config) { c.ExplicitProxy.AllowedInterfaces = []string{"eth0"} }},
		{"ep wan literal forbidden", func(c *Config) { c.ExplicitProxy.AllowedInterfaces = []string{"wan"} }},
	}
	for _, tc := range cases {
		bad := cfg.Clone()
		tc.edit(bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestStage11IPSConfigValidationAndClone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.IPS.Enabled = true
	cfg.IPS.WhitelistCIDRs = []string{"203.0.113.10", "198.51.100.0/24"}
	cfg.MACFilter.Interfaces = []MACFilterInterface{
		{Interface: "eth1", Mode: "allowlist", MACs: []string{"aa:bb:cc:dd:ee:ff"}, LinkWithDHCP: true},
	}
	cfg.ConnLimits = ConnLimitsConfig{
		Enabled:           true,
		MaxConnPerHost:    256,
		NewConnRatePerSec: 50,
		Burst:             100,
		ExemptIPGroups:    []string{"ipgrp_admins"},
	}
	cfg.GeoIP = GeoIPConfig{
		Enabled:   true,
		Mode:      "block",
		Countries: []string{"CN", "KP"},
		Direction: "both",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid Stage 11 config failed: %v", err)
	}

	cloned := cfg.Clone()
	cloned.IPS.Feeds[0].Name = "mutated"
	cloned.IPS.WhitelistCIDRs[0] = "1.2.3.4"
	cloned.MACFilter.Interfaces[0].MACs[0] = "11:22:33:44:55:66"
	cloned.ConnLimits.ExemptIPGroups[0] = "other"
	cloned.GeoIP.Countries[0] = "US"
	if cfg.IPS.Feeds[0].Name == "mutated" ||
		cfg.IPS.WhitelistCIDRs[0] != "203.0.113.10" ||
		cfg.MACFilter.Interfaces[0].MACs[0] != "aa:bb:cc:dd:ee:ff" ||
		cfg.ConnLimits.ExemptIPGroups[0] != "ipgrp_admins" ||
		cfg.GeoIP.Countries[0] != "CN" {
		t.Fatalf("Clone() did not deep-copy Stage 11 slices")
	}

	cases := []struct {
		name string
		edit func(c *Config)
	}{
		{"ips invalid mode", func(c *Config) { c.IPS.Mode = "block_all" }},
		{"ips invalid anomalyProfile", func(c *Config) { c.IPS.AnomalyProfile = "ultra" }},
		{"ips invalid interval", func(c *Config) { c.IPS.UpdateIntervalHours = 999 }},
		{"ips invalid whitelist", func(c *Config) { c.IPS.WhitelistCIDRs = []string{"bad-cidr"} }},
		{"ips duplicate feed id", func(c *Config) { c.IPS.Feeds = append(c.IPS.Feeds, c.IPS.Feeds[0]) }},
		{"ips invalid feed url", func(c *Config) { c.IPS.Feeds[0].URL = "ftp://bad" }},
		{"mac invalid mode", func(c *Config) { c.MACFilter.Interfaces[0].Mode = "strict" }},
		{"mac invalid addr", func(c *Config) { c.MACFilter.Interfaces[0].MACs = []string{"not-a-mac"} }},
		{"connLimits enabled zero", func(c *Config) { c.ConnLimits.MaxConnPerHost = 0; c.ConnLimits.NewConnRatePerSec = 0 }},
		{"geoip invalid mode", func(c *Config) { c.GeoIP.Mode = "deny" }},
		{"geoip invalid direction", func(c *Config) { c.GeoIP.Direction = "outbound" }},
		{"geoip invalid country", func(c *Config) { c.GeoIP.Countries = []string{"RUS"} }},
	}
	for _, tc := range cases {
		bad := cfg.Clone()
		tc.edit(bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestStage12QoSAndAccountingValidationAndClone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.QoS = QoSConfig{
		Enabled:      true,
		UploadMbps:   100,
		DownloadMbps: 200,
		WANLimits: []QoSWANLimit{
			{Interface: "eth0", UploadMbps: 80, DownloadMbps: 160},
		},
		Rules: []QoSRule{
			{
				ID:             "qos_voip",
				Order:          1,
				Name:           "VoIP",
				Enabled:        true,
				SourceGroups:   []string{"grp_staff"},
				IPGroups:       []string{"ipgrp_admins"},
				Services:       []string{"HTTP/HTTPS"},
				AppIDs:         []string{"AnyDesk"},
				Priority:       1,
				GuaranteedKbps: 2000,
				CeilingKbps:    10000,
				PacketMark:     0x10001,
			},
		},
	}
	cfg.Accounting = AccountingConfig{
		Enabled:           true,
		ResetDayOfMonth:   15,
		PollIntervalSec:   30,
		QuotaAction:       "throttle",
		QuotaThrottleKbps: 512,
	}
	cfg.Groups[1].QuotaGB = 50
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid Stage 12 config, got: %v", err)
	}

	cloned := cfg.Clone()
	cloned.QoS.WANLimits[0].UploadMbps = 999
	cloned.QoS.Rules[0].SourceGroups[0] = "changed"
	cloned.QoS.Rules[0].Services[0] = "changed"
	if cfg.QoS.WANLimits[0].UploadMbps == 999 || cfg.QoS.Rules[0].SourceGroups[0] == "changed" || cfg.QoS.Rules[0].Services[0] == "changed" {
		t.Fatal("Clone() did not deep-copy Stage 12 QoS slices")
	}

	cases := []struct {
		name string
		edit func(c *Config)
	}{
		{"negative user quota", func(c *Config) { c.Users[0].QuotaGB = -1 }},
		{"negative group quota", func(c *Config) { c.Groups[0].QuotaGB = -5 }},
		{"qos duplicate wan", func(c *Config) { c.QoS.WANLimits = append(c.QoS.WANLimits, c.QoS.WANLimits[0]) }},
		{"qos invalid priority", func(c *Config) { c.QoS.Rules[0].Priority = 5 }},
		{"qos guar > ceil", func(c *Config) { c.QoS.Rules[0].GuaranteedKbps = 20000 }},
		{"qos mark collides with mihomo 0x29a", func(c *Config) { c.QoS.Rules[0].PacketMark = 0x29a }},
		{"qos mark out of range", func(c *Config) { c.QoS.Rules[0].PacketMark = 0x999 }},
		{"qos duplicate mark", func(c *Config) {
			r2 := c.QoS.Rules[0]
			r2.ID = "r2"
			r2.Name = "Dup"
			c.QoS.Rules = append(c.QoS.Rules, r2)
		}},
		{"accounting invalid reset day", func(c *Config) { c.Accounting.ResetDayOfMonth = 30 }},
		{"accounting invalid poll interval", func(c *Config) { c.Accounting.PollIntervalSec = 2 }},
		{"accounting invalid action", func(c *Config) { c.Accounting.QuotaAction = "drop_all" }},
		{"accounting throttle too low", func(c *Config) { c.Accounting.QuotaThrottleKbps = 16 }},
	}
	for _, tc := range cases {
		bad := cfg.Clone()
		tc.edit(bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestStage13ApplianceConfigHelpers(t *testing.T) {
	dir := t.TempDir()
	if err := InitApplianceConfig(dir); err != nil {
		t.Fatalf("InitApplianceConfig: %v", err)
	}

	mgr, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager after InitApplianceConfig: %v", err)
	}
	cfg := mgr.Get()
	if len(cfg.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces in appliance config, got %d", len(cfg.Interfaces))
	}
	if cfg.Interfaces[0].Name != "eth0" || cfg.Interfaces[0].Role != "wan" || cfg.Interfaces[0].Mode != "dhcp" {
		t.Fatalf("unexpected WAN interface: %+v", cfg.Interfaces[0])
	}
	if cfg.Interfaces[1].Name != "eth1" || cfg.Interfaces[1].Role != "lan" || cfg.Interfaces[1].Address != "192.168.100.1/24" {
		t.Fatalf("unexpected LAN interface: %+v", cfg.Interfaces[1])
	}
	if cfg.MultiWAN.Enabled {
		t.Fatal("expected MultiWAN.Enabled=false in 2-interface appliance config")
	}

	// SetLANAddress valid & invalid
	if err := mgr.SetLANAddress("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	if err := mgr.SetLANAddress("10.20.30.1/24"); err != nil {
		t.Fatalf("SetLANAddress valid: %v", err)
	}
	updated := mgr.Get()
	if updated.Interfaces[1].Address != "10.20.30.1/24" {
		t.Fatalf("expected LAN address 10.20.30.1/24, got %s", updated.Interfaces[1].Address)
	}
	if updated.DHCP.Pools[0].Gateway != "10.20.30.1" {
		t.Fatalf("expected DHCP pool gateway 10.20.30.1, got %s", updated.DHCP.Pools[0].Gateway)
	}

	// ResetAdminAuth clears TOTP and restores InitialAdminAccess()
	if err := mgr.UpdateSystemAuth(func(sys *SystemConfig) {
		sys.AdminPasswordHash = "custom-hash"
		sys.AdminTOTPSecret = "JBSWY3DPEHPK3PXP"
		sys.AdminTOTPEnabled = true
		sys.DefaultPassword = false
	}); err != nil {
		t.Fatalf("UpdateSystemAuth: %v", err)
	}
	if err := mgr.ResetAdminAuth(); err != nil {
		t.Fatalf("ResetAdminAuth: %v", err)
	}
	resetCfg := mgr.Get()
	if resetCfg.System.AdminTOTPEnabled || resetCfg.System.AdminTOTPSecret != "" {
		t.Fatal("expected 2FA TOTP to be disabled and secret cleared")
	}
	if !resetCfg.System.DefaultPassword {
		t.Fatal("expected DefaultPassword=true after ResetAdminAuth")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(resetCfg.System.AdminPasswordHash), []byte(InitialAdminAccess())); err != nil {
		t.Fatalf("expected default password hash to match InitialAdminAccess(): %v", err)
	}
}

func TestStage14SetupCompletedPersistenceAndClone(t *testing.T) {
	def := DefaultConfig()
	if def.SetupCompleted {
		t.Fatal("expected DefaultConfig().SetupCompleted == false")
	}

	def.SetupCompleted = true
	cloned := def.Clone()
	if !cloned.SetupCompleted {
		t.Fatal("expected Clone() to preserve SetupCompleted == true")
	}

	dir := t.TempDir()
	applyCalls := 0
	mgr, err := NewManager(dir, func(cfg *Config) error {
		applyCalls++
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if mgr.Get().SetupCompleted {
		t.Fatal("expected initial Manager.Get().SetupCompleted == false")
	}

	if err := mgr.MarkSetupCompleted(); err != nil {
		t.Fatalf("MarkSetupCompleted: %v", err)
	}
	if !mgr.Get().SetupCompleted {
		t.Fatal("expected SetupCompleted == true after MarkSetupCompleted")
	}
	if applyCalls != 0 {
		t.Fatalf("expected MarkSetupCompleted not to invoke applyFn, got %d calls", applyCalls)
	}

	// Reload from disk to verify YAML persistence
	mgr2, err := NewManager(dir, nil)
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if !mgr2.Get().SetupCompleted {
		t.Fatal("expected reloaded config.yaml to persist setup_completed: true")
	}
}

func TestInitialAdminAccessEnvOverride(t *testing.T) {
	t.Setenv("GATECONTROL_INIT_CREDENTIAL", "EnvBootstrap!2026")
	if got := InitialAdminAccess(); got != "EnvBootstrap!2026" {
		t.Fatalf("expected env override credential, got %q", got)
	}
	t.Setenv("GATECONTROL_INIT_CREDENTIAL", "")
	if got := InitialAdminAccess(); got == "" {
		t.Fatal("expected non-empty fallback bootstrap credential")
	}
}
