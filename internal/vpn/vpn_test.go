package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gatecontrol/internal/config"
)

func TestWireGuardAndRealityKeysAndConf(t *testing.T) {
	srvKP, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeyPair: %v", err)
	}
	derived, err := DeriveWireGuardPublicKey(srvKP.PrivateKey)
	if err != nil || derived != srvKP.PublicKey {
		t.Fatalf("DeriveWireGuardPublicKey mismatch: got %q want %q (err=%v)", derived, srvKP.PublicKey, err)
	}
	if _, err := DeriveWireGuardPublicKey("not-base64!"); err == nil {
		t.Fatal("expected error for invalid base64 private key")
	}

	cliKP, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil || psk == "" {
		t.Fatalf("GeneratePresharedKey: %v", err)
	}

	iface := config.WireGuardInterface{
		ID:           "wg_main",
		Name:         "wg0",
		Enabled:      true,
		ListenPort:   51820,
		Address:      "10.8.0.1/24",
		MTU:          1420,
		PublicKey:    srvKP.PublicKey,
		EndpointHost: "vpn.example.com",
		DNS:          []string{"1.1.1.1"},
	}
	peer := config.WireGuardPeer{
		ID:                  "peer_1",
		Name:                "alice",
		Enabled:             true,
		PublicKey:           cliKP.PublicKey,
		PrivateKey:          cliKP.PrivateKey,
		PresharedKey:        psk,
		AllowedIPs:          []string{"10.8.0.2/32"},
		PersistentKeepalive: 25,
	}

	conf, err := BuildWireGuardClientConfig(iface, peer, "")
	if err != nil {
		t.Fatalf("BuildWireGuardClientConfig: %v", err)
	}
	for _, want := range []string{
		"[Interface]",
		"PrivateKey = " + cliKP.PrivateKey,
		"Address = 10.8.0.2/32",
		"DNS = 1.1.1.1",
		"MTU = 1420",
		"[Peer]",
		"PublicKey = " + srvKP.PublicKey,
		"PresharedKey = " + psk,
		"Endpoint = vpn.example.com:51820",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("client conf missing %q:\n%s", want, conf)
		}
	}

	// Missing private key error
	peerNoKey := peer
	peerNoKey.PrivateKey = ""
	if _, err := BuildWireGuardClientConfig(iface, peerNoKey, ""); err == nil {
		t.Fatal("expected error when client private key missing")
	}

	// X25519 Reality keys, ShortID, UUID
	rk, err := GenerateX25519KeyPair()
	if err != nil || rk.PrivateKey == "" || rk.PublicKey == "" || strings.Contains(rk.PublicKey, "=") {
		t.Fatalf("unexpected Reality keypair: %+v err=%v", rk, err)
	}
	sid, err := GenerateShortID(8)
	if err != nil || len(sid) != 16 {
		t.Fatalf("unexpected shortId: %q err=%v", sid, err)
	}
	uid, err := GenerateUUIDv4()
	if err != nil || len(uid) != 36 {
		t.Fatalf("unexpected uuid: %q err=%v", uid, err)
	}
}

func TestVLESSParserAndBuilder(t *testing.T) {
	uri := "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef0&sid=1a2b3c4d&type=tcp&flow=xtls-rprx-vision#Frankfurt%20Node"
	prof, err := ParseVLESSURI(uri)
	if err != nil {
		t.Fatalf("ParseVLESSURI: %v", err)
	}
	if prof.Server != "198.51.100.10" || prof.Port != 443 || prof.SNI != "www.microsoft.com" ||
		prof.ShortID != "1a2b3c4d" || prof.Flow != "xtls-rprx-vision" || prof.Name != "Frankfurt Node" {
		t.Fatalf("unexpected parsed VLESS profile: %+v", prof)
	}

	rebuilt := BuildVLESSURI(prof)
	reparsed, err := ParseVLESSURI(rebuilt)
	if err != nil {
		t.Fatalf("re-parse BuildVLESSURI: %v", err)
	}
	if reparsed.Server != prof.Server || reparsed.PublicKey != prof.PublicKey || reparsed.UUID != prof.UUID {
		t.Fatalf("round-trip mismatch: %+v vs %+v", reparsed, prof)
	}

	for _, bad := range []string{
		"vmess://abc@1.2.3.4:443",
		"vless://@1.2.3.4:443?pbk=abc",
		"vless://uuid@:443?pbk=abc",
		"vless://uuid@1.2.3.4:99999?pbk=abc",
		"vless://uuid@1.2.3.4:443?sni=a.com",
	} {
		if _, err := ParseVLESSURI(bad); err == nil {
			t.Fatalf("expected error for invalid URI %q", bad)
		}
	}
}

func TestCompileMihomoConfigAndSupervisor(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Definitions.URLGroups = append(cfg.Definitions.URLGroups,
		config.URLGroup{
			ID:   "ug_child",
			Name: "Child",
			Entries: []config.URLGroupEntry{
				{Pattern: "*.openai.com", Enabled: true},
				{Pattern: "*chatgpt*", Enabled: true},
			},
			ChildGroupIDs: []string{"ug_parent"}, // cycle guard test
		},
		config.URLGroup{
			ID:            "ug_parent",
			Name:          "AI",
			Entries:       []config.URLGroupEntry{{Pattern: "claude.ai", Enabled: true}},
			ChildGroupIDs: []string{"ug_child"},
		},
	)
	cfg.Definitions.IPGroups = append(cfg.Definitions.IPGroups, config.IPGroup{
		ID:    "ig_custom",
		Name:  "Custom",
		CIDRs: []string{"10.20.0.0/16", "10.20.1.5"},
	})
	cfg.VPN.VLESSOutbounds = []config.VLESSProfile{
		{
			ID:        "vless_1",
			Name:      "DE-Reality",
			Enabled:   true,
			Server:    "198.51.100.10",
			Port:      443,
			UUID:      "550e8400-e29b-41d4-a716-446655440000",
			Flow:      "xtls-rprx-vision",
			SNI:       "www.microsoft.com",
			PublicKey: "pbk_test_123",
			ShortID:   "abcd",
		},
	}
	cfg.VPN.SmartRouting = config.SmartRoutingConfig{
		Enabled:         true,
		Mode:            "tproxy",
		TProxyPort:      17893,
		MixedPort:       17890,
		RoutingMark:     666,
		DefaultOutbound: "DIRECT",
		DNSMode:         "fake-ip",
		FakeIPRange:     "198.18.0.1/16",
		DNSListenPort:   1053,
		DNSUpstreams:    []string{"1.1.1.1"},
		SnifferEnabled:  true,
		ControllerAddr:  "127.0.0.1:19090",
		Rules: []config.SmartRoutingRule{
			{ID: "r1", Name: "AI", Enabled: true, Order: 1, MatchType: "url_group", MatchValue: "ug_parent", Target: "vless_1"},
			{ID: "r2", Name: "LAN", Enabled: true, Order: 2, MatchType: "ip_group", MatchValue: "ig_custom", Target: "DIRECT"},
			{ID: "r3", Name: "Geo", Enabled: true, Order: 3, MatchType: "geoip", MatchValue: "ru", Target: "DIRECT"},
			{ID: "r4", Name: "Suffix", Enabled: true, Order: 4, MatchType: "domain_suffix", MatchValue: "github.com", Target: "PROXY"},
		},
	}

	yamlOut, err := CompileMihomoConfig(cfg)
	if err != nil {
		t.Fatalf("CompileMihomoConfig: %v", err)
	}
	for _, want := range []string{
		"tproxy-port: 17893",
		"routing-mark: 666",
		"enhanced-mode: fake-ip",
		"name: DE-Reality",
		"public-key: pbk_test_123",
		"DOMAIN,claude.ai,DE-Reality",
		"DOMAIN-SUFFIX,openai.com,DE-Reality",
		"DOMAIN-KEYWORD,chatgpt,DE-Reality",
		"IP-CIDR,10.20.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,10.20.1.5/32,DIRECT,no-resolve",
		"GEOIP,RU,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,github.com,PROXY",
		"MATCH,DIRECT",
	} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("compiled mihomo.yaml missing %q:\n%s", want, yamlOut)
		}
	}

	// TUN mode check
	cfg.VPN.SmartRouting.Mode = "tun"
	cfg.VPN.SmartRouting.DNSMode = "redir-host"
	tunYAML, err := CompileMihomoConfig(cfg)
	if err != nil {
		t.Fatalf("CompileMihomoConfig tun: %v", err)
	}
	if !strings.Contains(tunYAML, "device: mihomo0") || !strings.Contains(tunYAML, "enhanced-mode: redir-host") {
		t.Fatalf("expected tun + redir-host in mihomo.yaml:\n%s", tunYAML)
	}

	// Mock supervisor lifecycle
	dir := t.TempDir()
	sup := NewMihomoSupervisor("mock", dir)
	if err := sup.Apply(cfg); err != nil {
		t.Fatalf("sup.Apply: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mihomo.yaml")); err != nil {
		t.Fatalf("expected mihomo.yaml on disk: %v", err)
	}
	st := sup.Status()
	if !st.Enabled || !st.Running || !st.Healthy {
		t.Fatalf("expected running healthy mock supervisor, got %+v", st)
	}
	if err := sup.Restart(); err != nil {
		t.Fatalf("sup.Restart: %v", err)
	}
	if err := sup.Stop(); err != nil {
		t.Fatalf("sup.Stop: %v", err)
	}
	if sup.Status().Running {
		t.Fatal("expected stopped status after Stop")
	}

	// Disabled Apply & Restart error
	cfg.VPN.SmartRouting.Enabled = false
	if err := sup.Apply(cfg); err != nil {
		t.Fatalf("sup.Apply disabled: %v", err)
	}
	if err := sup.Restart(); err == nil {
		t.Fatal("expected error restarting disabled smart routing")
	}

	// Linux supervisor with missing binary
	linuxSup := NewMihomoSupervisor("linux", dir)
	cfg.VPN.SmartRouting.Enabled = true
	cfg.VPN.SmartRouting.BinaryPath = "nonexistent-mihomo-binary-xyz"
	if err := linuxSup.Apply(cfg); err != nil {
		t.Fatalf("linuxSup.Apply missing binary should not fail Safe-Apply: %v", err)
	}
	lst := linuxSup.Status()
	if lst.BinaryFound || lst.Running || lst.LastError == "" {
		t.Fatalf("expected BinaryFound=false and LastError, got %+v", lst)
	}
	if err := linuxSup.Restart(); err == nil {
		t.Fatal("expected error restarting with missing binary")
	}
}

func TestCompileMihomoDefaultsAndEdgeCases(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.VPN.SmartRouting = config.SmartRoutingConfig{
		Enabled: true,
		Rules: []config.SmartRoutingRule{
			{ID: "k1", Name: "KW", Enabled: true, Order: 1, MatchType: "domain_keyword", MatchValue: "tracker", Target: "REJECT"},
			{ID: "c1", Name: "CIDR", Enabled: true, Order: 2, MatchType: "ip_cidr", MatchValue: "2001:db8::1", Target: "DIRECT"},
			{ID: "u1", Name: "MissingUG", Enabled: true, Order: 3, MatchType: "url_group", MatchValue: "missing", Target: "PROXY"},
			{ID: "i1", Name: "MissingIG", Enabled: true, Order: 4, MatchType: "ip_group", MatchValue: "missing", Target: "PROXY"},
			{ID: "d1", Name: "Disabled", Enabled: false, Order: 5, MatchType: "domain_suffix", MatchValue: "skip.com", Target: "PROXY"},
		},
	}
	out, err := CompileMihomoConfig(cfg)
	if err != nil {
		t.Fatalf("CompileMihomoConfig defaults: %v", err)
	}
	for _, want := range []string{
		"mixed-port: 17890",
		"tproxy-port: 17893",
		"routing-mark: 666",
		"DOMAIN-KEYWORD,tracker,REJECT",
		"IP-CIDR,2001:db8::1/128,DIRECT,no-resolve",
		"MATCH,DIRECT",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if r := urlPatternToMihomoRule("https://sub.example.com/path", "PROXY"); r != "DOMAIN,sub.example.com,PROXY" {
		t.Fatalf("unexpected urlPatternToMihomoRule: %q", r)
	}
	if c := normalizeCIDR("192.168.1.1-192.168.1.10"); c != "" {
		t.Fatalf("expected empty CIDR for range, got %q", c)
	}
}

func TestVLESSInboundCompilerSupervisorURIAndQR(t *testing.T) {
	cfg := config.DefaultConfig()
	kp, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}
	sid, err := GenerateShortID(4)
	if err != nil {
		t.Fatalf("GenerateShortID: %v", err)
	}
	uid, err := GenerateUUIDv4()
	if err != nil {
		t.Fatalf("GenerateUUIDv4: %v", err)
	}

	// Disabled inbound should not emit listeners
	yamlOff, err := CompileMihomoConfig(cfg)
	if err != nil {
		t.Fatalf("CompileMihomoConfig off: %v", err)
	}
	if strings.Contains(yamlOff, "listeners:") {
		t.Fatalf("expected no listeners when VLESSInbound disabled:\n%s", yamlOff)
	}

	// Enabled inbound
	cfg.VPN.VLESSInbound = config.VLESSInboundConfig{
		Enabled:     true,
		ListenPort:  443,
		ServerHost:  "vpn.example.com",
		Dest:        "www.microsoft.com:443",
		ServerNames: []string{"www.microsoft.com"},
		PrivateKey:  kp.PrivateKey,
		PublicKey:   kp.PublicKey,
		ShortIDs:    []string{sid},
		Clients: []config.VLESSInboundClient{
			{ID: "vc1", Name: "alice", UUID: uid, Flow: "xtls-rprx-vision", Enabled: true},
			{ID: "vc2", Name: "disabled-user", UUID: "00000000-0000-4000-8000-000000000002", Enabled: false},
		},
	}

	yamlOn, err := CompileMihomoConfig(cfg)
	if err != nil {
		t.Fatalf("CompileMihomoConfig on: %v", err)
	}
	for _, want := range []string{
		"listeners:",
		"name: vless-reality-in",
		"type: vless",
		"port: 443",
		"username: alice",
		"uuid: " + uid,
		"dest: www.microsoft.com:443",
		"private-key: " + kp.PrivateKey,
		"www.microsoft.com",
	} {
		if !strings.Contains(yamlOn, want) {
			t.Fatalf("missing %q in mihomo.yaml:\n%s", want, yamlOn)
		}
	}
	if strings.Contains(yamlOn, "disabled-user") {
		t.Fatalf("disabled client should not be emitted in mihomo listeners")
	}

	// Supervisor should be active even when SmartRouting.Enabled is false if VLESSInbound.Enabled is true
	sup := NewMihomoSupervisor("mock", filepath.Join(t.TempDir(), "mh"))
	if err := sup.Apply(cfg); err != nil {
		t.Fatalf("sup.Apply inbound only: %v", err)
	}
	st := sup.Status()
	if !st.Enabled || !st.Running || !st.Healthy {
		t.Fatalf("expected active mihomo supervisor for VLESSInbound, got %+v", st)
	}

	// BuildInboundClientURI
	uri, err := BuildInboundClientURI(cfg.VPN.VLESSInbound, cfg.VPN.VLESSInbound.Clients[0])
	if err != nil {
		t.Fatalf("BuildInboundClientURI: %v", err)
	}
	if !strings.HasPrefix(uri, "vless://"+uid+"@vpn.example.com:443?") || !strings.Contains(uri, "pbk="+kp.PublicKey) {
		t.Fatalf("unexpected inbound client URI: %q", uri)
	}
	if _, err := BuildInboundClientURI(cfg.VPN.VLESSInbound, config.VLESSInboundClient{Name: "no-uuid"}); err == nil {
		t.Fatal("expected error when client UUID is empty")
	}
	// Fallback cases for BuildInboundClientURI
	fbInb := config.VLESSInboundConfig{
		ListenPort: 443,
		Dest:       "example.org:443",
		PublicKey:  kp.PublicKey,
	}
	fbURI, err := BuildInboundClientURI(fbInb, config.VLESSInboundClient{ID: "vc_fb", UUID: uid})
	if err != nil || !strings.Contains(fbURI, "YOUR_GATEWAY_PUBLIC_IP:443") || !strings.Contains(fbURI, "sni=example.org") {
		t.Fatalf("unexpected fallback URI: %q err=%v", fbURI, err)
	}
	if _, err := BuildInboundClientURI(config.VLESSInboundConfig{ListenPort: 443}, config.VLESSInboundClient{UUID: uid}); err == nil {
		t.Fatal("expected error when publicKey is empty")
	}
	if _, err := BuildInboundClientURI(config.VLESSInboundConfig{PublicKey: kp.PublicKey, ListenPort: 0}, config.VLESSInboundClient{UUID: uid}); err == nil {
		t.Fatal("expected error when listenPort is invalid")
	}

	// QR SVG, DataURI, PNG
	svg, err := GenerateQRSVG(uri)
	if err != nil || !strings.Contains(svg, "<svg") || !strings.Contains(svg, "<path") {
		t.Fatalf("GenerateQRSVG failed: err=%v svg=%q", err, svg)
	}
	dataURI, err := GenerateQRSVGDataURI(uri)
	if err != nil || !strings.HasPrefix(dataURI, "data:image/svg+xml;base64,") {
		t.Fatalf("GenerateQRSVGDataURI failed: err=%v uri=%q", err, dataURI)
	}
	pngBytes, err := GenerateQRPNG(uri, 256)
	if err != nil || len(pngBytes) < 100 || string(pngBytes[:4]) != "\x89PNG" {
		t.Fatalf("GenerateQRPNG failed: err=%v len=%d", err, len(pngBytes))
	}
	if _, err := GenerateQRSVG("  "); err == nil {
		t.Fatal("expected error for empty QR content")
	}
	if _, err := GenerateQRSVGDataURI(""); err == nil {
		t.Fatal("expected error for empty QR DataURI content")
	}
	if _, err := GenerateQRPNG("", 0); err == nil {
		t.Fatal("expected error for empty QR PNG content")
	}
}
