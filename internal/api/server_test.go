package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"gatecontrol/internal/accounting"
	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/events"
	"gatecontrol/internal/security"
)

func newTestAPIServer(t *testing.T) (http.Handler, []*http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	mgr, err := config.NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	eng := appcontrol.NewEngine()
	ca := antivirus.NewCAManager(dir)
	srv := NewServer(mgr, drv, eng, ca)
	srv.SetCertStore(security.NewCertStore(filepath.Join(dir, "custom-certs")))
	h := srv.Handler()

	// Login as admin
	body := `{"username":"admin","password":"` + config.InitialAdminAccess() + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rec.Code, rec.Body.String())
	}
	return h, rec.Result().Cookies()
}

func doAPI(t *testing.T, h http.Handler, cookies []*http.Cookie, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader *bytes.Reader
	if payload != nil {
		raw, _ := json.Marshal(payload)
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStage3APIEndpoints(t *testing.T) {
	h, cookies := newTestAPIServer(t)

	// 1. Groups CRUD
	rec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/groups", map[string]string{
		"id":      "grp_finance",
		"name":    "Бухгалтерия",
		"comment": "Strict policy",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "grp_finance") {
		t.Fatalf("create group failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Users CRUD
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "elena",
		"fullName": "Елена Смирнова",
		"password": "StrongUser!123",
		"groups":   []string{"grp_finance"},
		"enabled":  true,
		"quotaGb":  20,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "elena") {
		t.Fatalf("create user failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Sessions authorize / list / revoke
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/sessions", map[string]any{
		"ip":         "192.168.10.77",
		"username":   "elena",
		"groups":     []string{"grp_finance"},
		"timeoutMin": 120,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "192.168.10.77") {
		t.Fatalf("create session failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodDelete, "/api/v1/sessions/192.168.10.77", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "192.168.10.77") {
		t.Fatalf("revoke session failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. AppControl catalog & test
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/appcontrol/catalog", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "AnyDesk") {
		t.Fatalf("appcontrol catalog failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/appcontrol/test", map[string]any{
		"domain":     "relay-1.net.anydesk.com",
		"userGroups": []string{"grp_staff"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allowed":false`) {
		t.Fatalf("expected AnyDesk blocked for grp_staff: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Antivirus status & Root CA generate / download
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/antivirus/ca/generate", map[string]string{
		"commonName": "GateControl Smoke CA",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GateControl Smoke CA") {
		t.Fatalf("CA generate failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/antivirus/ca/download", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("CA download failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStage5EventsAndBackupAPI(t *testing.T) {
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	mgr, err := config.NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	eng := appcontrol.NewEngine()
	ca := antivirus.NewCAManager(dir)
	es, err := events.NewStore(events.StoreOptions{Capacity: 100})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer es.Close()

	srv := NewServer(mgr, drv, eng, ca)
	srv.SetEventStore(es)
	h := srv.Handler()

	// Login
	loginBody := `{"username":"admin","password":"` + config.InitialAdminAccess() + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", rec.Code)
	}
	cookies := rec.Result().Cookies()

	// Seed events across categories
	es.Record(events.Event{
		Type:     events.CategoryAppControl,
		Severity: events.SeverityBlock,
		Action:   "drop",
		SrcIP:    "192.168.10.42",
		Target:   "anydesk.com",
		Message:  "Blocked AnyDesk",
	})
	es.Record(events.Event{
		Type:     events.CategoryPortal,
		Severity: events.SeverityWarn,
		Action:   "login_fail",
		SrcIP:    "192.168.10.43",
		User:     "bob",
		Message:  "Failed portal login",
	})

	// 1. Events listing & filtering
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/events?type=appcontrol&ip=192.168.10.42&from=1h&limit=10", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Blocked AnyDesk") {
		t.Fatalf("GET /api/v1/events failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/events?from=not-a-time", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid from param, got %d", rec.Code)
	}

	// 2. Generate CA + Export encrypted backup
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/antivirus/ca/generate", map[string]string{
		"commonName": "Stage5 Backup CA",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("CA generate failed: %d", rec.Code)
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/backup/export", map[string]string{
		"password": "short",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short backup password, got %d", rec.Code)
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/backup/export", map[string]string{
		"password": "BackupSecret!2026",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GCBAK1") {
		t.Fatalf("backup export failed: %d %s", rec.Code, rec.Body.String())
	}
	backupPayload := rec.Body.String()

	// 3. Wrong password restore -> 400
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/backup/restore", map[string]string{
		"password": "WrongPassword!1",
		"backup":   backupPayload,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong restore password, got %d", rec.Code)
	}

	// 4. Valid restore -> pending_confirm + restoredCa=true
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/backup/restore", map[string]string{
		"password": "BackupSecret!2026",
		"backup":   backupPayload,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pending_confirm"`) || !strings.Contains(rec.Body.String(), `"restoredCa":true`) {
		t.Fatalf("backup restore failed: %d %s", rec.Code, rec.Body.String())
	}
	if !mgr.TransactionState().Pending {
		t.Fatal("expected Safe-Apply pending after backup restore")
	}
	_ = mgr.Rollback()

	// 5. Verify backup export & restore events were recorded
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/events?type=backup", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"export"`) || !strings.Contains(rec.Body.String(), `"restore"`) {
		t.Fatalf("expected backup events in /api/v1/events, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStage7DefinitionsRoutingAndFirewall(t *testing.T) {
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	mgr, err := config.NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv := NewServer(mgr, drv, appcontrol.NewEngine(), antivirus.NewCAManager(dir))
	srv.SetCertStore(security.NewCertStore(filepath.Join(dir, "custom-certs")))
	h := srv.Handler()

	loginBody := `{"username":"admin","password":"` + config.InitialAdminAccess() + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", rec.Code)
	}
	cookies := rec.Result().Cookies()

	// 1. Active routes
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/routing/active", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"0.0.0.0"`) {
		t.Fatalf("GET /api/v1/routing/active failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Firewall counters & rule tester
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/firewall/counters", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"rule_lan_web"`) {
		t.Fatalf("GET /api/v1/firewall/counters failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/firewall/test", map[string]any{
		"srcIp":    "192.168.10.25",
		"dstIp":    "1.1.1.1",
		"srcZone":  "LAN",
		"dstZone":  "WAN",
		"protocol": "tcp",
		"dstPort":  443,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allow"`) {
		t.Fatalf("POST /api/v1/firewall/test failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Custom SSL Certificates lifecycle
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/certs/generate", map[string]any{
		"id":      "mail_srv",
		"name":    "Mail Server",
		"domains": []string{"mail.office.local"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mail_srv"`) {
		t.Fatalf("POST /api/v1/certs/generate failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/certs", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mail.office.local"`) {
		t.Fatalf("GET /api/v1/certs failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodDelete, "/api/v1/certs/mail_srv", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/certs/mail_srv failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Reset firewall to safe defaults
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/firewall/reset-defaults", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"rule_lan_wan_allow"`) || !strings.Contains(rec.Body.String(), `"rule_fw_default_deny"`) {
		t.Fatalf("POST /api/v1/firewall/reset-defaults failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStage8VPNEndpoints(t *testing.T) {
	h, cookies := newTestAPIServer(t)

	// 1. WireGuard keygen
	rec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/wireguard/keygen", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"presharedKey"`) {
		t.Fatalf("WG keygen failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Create WireGuard interface + peer + fetch .conf
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/wireguard/interfaces", map[string]any{
		"id":           "wg_main",
		"name":         "wg0",
		"enabled":      true,
		"listenPort":   51820,
		"address":      "10.8.0.1/24",
		"endpointHost": "vpn.example.com",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"wg_main"`) {
		t.Fatalf("save WG interface failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/wireguard/interfaces/wg_main/peers", map[string]any{
		"id":              "peer_alice",
		"name":            "alice",
		"enabled":         true,
		"allowedIps":      []string{"10.8.0.2/32"},
		"usePresharedKey": true,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `[Interface]`) {
		t.Fatalf("save WG peer failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/wireguard/interfaces/wg_main/peers/peer_alice/config", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `Endpoint = vpn.example.com:51820`) {
		t.Fatalf("get WG peer config failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/wireguard/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get WG status failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. VLESS keygen, parse, import
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless/keygen", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"shortId"`) {
		t.Fatalf("VLESS keygen failed: %d %s", rec.Code, rec.Body.String())
	}
	vlessURI := "vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.10:443?security=reality&sni=www.microsoft.com&pbk=AbCdEf0123456789&sid=1a2b&fp=chrome#DE-Node"
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless/parse", map[string]string{"uri": vlessURI})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"DE-Node"`) {
		t.Fatalf("VLESS parse failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless/import", map[string]string{"uri": vlessURI})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"DE-Node"`) {
		t.Fatalf("VLESS import failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Smart Routing & Mihomo status/config/restart
	rec = doAPI(t, h, cookies, http.MethodPut, "/api/v1/vpn/smart-routing", map[string]any{
		"enabled":         true,
		"mode":            "tproxy",
		"tproxyPort":      17893,
		"routingMark":     666,
		"defaultOutbound": "DIRECT",
		"dnsMode":         "fake-ip",
		"fakeIpRange":     "198.18.0.1/16",
		"dnsListenPort":   1053,
		"rules": []map[string]any{
			{"id": "sr_1", "name": "GitHub", "enabled": true, "order": 1, "matchType": "domain_suffix", "matchValue": "github.com", "target": "PROXY"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/vpn/smart-routing failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/mihomo/config", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `DOMAIN-SUFFIX,github.com,PROXY`) {
		t.Fatalf("GET /api/v1/vpn/mihomo/config failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/mihomo/restart", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"running":true`) {
		t.Fatalf("POST /api/v1/vpn/mihomo/restart failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/mihomo/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/vpn/mihomo/status failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Routing Wizard validate & simulate
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/routing/wizard/validate", map[string]any{
		"rule": map[string]any{
			"id":         "wiz_loop",
			"name":       "LoopTest",
			"enabled":    true,
			"order":      1,
			"matchType":  "ip_cidr",
			"matchValue": "198.51.100.10/32",
			"target":     "PROXY",
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"LOOP_VPN_SERVER"`) {
		t.Fatalf("wizard validate loop test failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/routing/wizard/simulate", map[string]any{
		"target": "gist.github.com",
		"rule": map[string]any{
			"id":         "wiz_ok",
			"name":       "GitHub",
			"enabled":    true,
			"order":      1,
			"matchType":  "domain_suffix",
			"matchValue": "github.com",
			"target":     "PROXY",
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"PROXY"`) {
		t.Fatalf("wizard simulate test failed: %d %s", rec.Code, rec.Body.String())
	}

	// Stage 8 VLESS-Reality Inbound + QR endpoints
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless-inbound/keygen", map[string]any{"save": false})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"privateKey"`) {
		t.Fatalf("vless-inbound keygen(save=false) failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless-inbound/keygen", map[string]any{"save": true})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"publicKey"`) {
		t.Fatalf("vless-inbound keygen failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/commit", nil)

	// Invalid update (port collision with adminPort 27520)
	rec = doAPI(t, h, cookies, http.MethodPut, "/api/v1/vpn/vless-inbound", map[string]any{
		"enabled":    true,
		"listenPort": 27520,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for vless-inbound port collision, got %d", rec.Code)
	}

	rec = doAPI(t, h, cookies, http.MethodPut, "/api/v1/vpn/vless-inbound", map[string]any{
		"enabled":     true,
		"listenPort":  8443,
		"serverHost":  "vpn.example.com",
		"dest":        "www.microsoft.com:443",
		"serverNames": []string{"www.microsoft.com"},
		"shortIds":    []string{"1a2b3c4d"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hasPrivateKey":true`) {
		t.Fatalf("vless-inbound update failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/commit", nil)

	// Verify PrivateKey is never leaked in GET /api/v1/config
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/config", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"privateKey"`) {
		t.Fatalf("config leaked privateKey or failed: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid client (empty name)
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless-inbound/clients", map[string]any{"name": ""})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty client name, got %d", rec.Code)
	}

	// Create client (auto UUIDv4)
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless-inbound/clients", map[string]any{
		"name": "laptop-test",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"laptop-test"`) {
		t.Fatalf("vless-inbound client create failed: %d %s", rec.Code, rec.Body.String())
	}
	var clientResp struct {
		Client struct {
			ID string `json:"id"`
		} `json:"client"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &clientResp); err != nil || clientResp.Client.ID == "" {
		t.Fatalf("decode client create response: %v %s", err, rec.Body.String())
	}
	_ = doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/commit", nil)

	// Update existing client (upsert)
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/vpn/vless-inbound/clients", map[string]any{
		"id":      clientResp.Client.ID,
		"name":    "laptop-renamed",
		"enabled": true,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"laptop-renamed"`) {
		t.Fatalf("vless-inbound client upsert failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/commit", nil)

	// Share JSON
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/vless-inbound/clients/"+clientResp.Client.ID+"/share", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vless://") || !strings.Contains(rec.Body.String(), "data:image/svg+xml;base64,") {
		t.Fatalf("vless-inbound client share JSON failed: %d %s", rec.Code, rec.Body.String())
	}
	// Share SVG
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/vless-inbound/clients/"+clientResp.Client.ID+"/share?format=svg", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<svg") {
		t.Fatalf("vless-inbound client share SVG failed: %d", rec.Code)
	}
	// Share PNG
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/vless-inbound/clients/"+clientResp.Client.ID+"/share?format=png", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("vless-inbound client share PNG failed: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	// Share 404
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/vpn/vless-inbound/clients/missing/share", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing client share, got %d", rec.Code)
	}
	// Delete missing client 404
	rec = doAPI(t, h, cookies, http.MethodDelete, "/api/v1/vpn/vless-inbound/clients/missing", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleting missing client, got %d", rec.Code)
	}
	// Delete client
	rec = doAPI(t, h, cookies, http.MethodDelete, "/api/v1/vpn/vless-inbound/clients/"+clientResp.Client.ID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("vless-inbound client delete failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStage9NetServicesEndpoints(t *testing.T) {
	h, cookies := newTestAPIServer(t)

	// 1. GET DHCP leases
	rec := doAPI(t, h, cookies, http.MethodGet, "/api/v1/netservices/dhcp/leases", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "leases") {
		t.Fatalf("GET dhcp/leases failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. GET DNS status & dnsmasq.conf preview
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/netservices/dns/status", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bind-interfaces") {
		t.Fatalf("GET dns/status failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. POST DNS flush
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/netservices/dns/flush", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"flushed":true`) {
		t.Fatalf("POST dns/flush failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. GET Multi-WAN status
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/netservices/multiwan/status", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "channels") {
		t.Fatalf("GET multiwan/status failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. POST Multi-WAN probe + simulateDown
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/netservices/multiwan/probe", map[string]any{
		"simulateDown": map[string]any{"channelId": "wan1", "down": true},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"simulatedDown":true`) {
		t.Fatalf("POST multiwan/probe simulateDown failed: %d %s", rec.Code, rec.Body.String())
	}

	// Restore wan1
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/netservices/multiwan/probe", map[string]any{
		"simulateDown": map[string]any{"channelId": "wan1", "down": false},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST multiwan/probe restore failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStage10ProxyEndpoints(t *testing.T) {
	h, cookies := newTestAPIServer(t)

	// 1. GET /api/v1/proxy/status
	rec := doAPI(t, h, cookies, http.MethodGet, "/api/v1/proxy/status", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reverseProxy"`) || !strings.Contains(rec.Body.String(), `"explicitProxy"`) {
		t.Fatalf("GET /api/v1/proxy/status failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. POST /api/v1/proxy/content-filter/test
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/proxy/content-filter/test", map[string]any{
		"url":  "http://ad.example.com/banner",
		"user": "ivan",
		"contentFilter": map[string]any{
			"enabled": true,
			"rules": []map[string]any{
				{
					"id":           "r1",
					"order":        1,
					"name":         "Block Ads",
					"enabled":      true,
					"sourceGroups": []string{"grp_staff"},
					"urlGroupIds":  []string{"urlgrp_ads"},
					"action":       "deny",
				},
			},
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allowed":false`) || !strings.Contains(rec.Body.String(), `"Block Ads"`) {
		t.Fatalf("POST /api/v1/proxy/content-filter/test failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Cert generation syncs SSLCertificates into config
	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/certs/generate", map[string]any{
		"id":      "cert_stage10",
		"name":    "Stage10 Cert",
		"domains": []string{"app.example.com"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/certs/generate failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/config", nil)
	if !strings.Contains(rec.Body.String(), "cert_stage10") {
		t.Fatalf("expected cert_stage10 synced into config.definitions.sslCertificates: %s", rec.Body.String())
	}
}

func TestStage12QoSAndAccountingEndpoints(t *testing.T) {
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := config.NewManager(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(mgr, drv, appcontrol.NewEngine(), antivirus.NewCAManager(filepath.Join(dir, "certs")))
	accMgr := accounting.NewManager(drv, mgr.Get, filepath.Join(dir, "accounting"))
	srv.SetAccountingManager(accMgr)
	h := srv.Handler()
	loginBody := `{"username":"admin","password":"` + config.InitialAdminAccess() + `"}`
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()

	accMgr.RecordTraffic("192.168.10.50", 4096, 1024)

	rec := doAPI(t, h, cookies, http.MethodGet, "/api/v1/qos/status", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"plan"`) {
		t.Fatalf("GET /api/v1/qos/status failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodGet, "/api/v1/accounting/usage", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "192.168.10.50") {
		t.Fatalf("GET /api/v1/accounting/usage failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodPost, "/api/v1/accounting/reset", map[string]any{"scope": "all"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"totalMonthlyBytes":0`) {
		t.Fatalf("POST /api/v1/accounting/reset failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, h, cookies, http.MethodPut, "/api/v1/groups/grp_staff", map[string]any{
		"name":    "Сотрудники",
		"comment": "Updated quota",
		"quotaGb": 75,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"quotaGb":75`) {
		t.Fatalf("PUT /api/v1/groups/grp_staff quotaGb failed: %d %s", rec.Code, rec.Body.String())
	}
}
