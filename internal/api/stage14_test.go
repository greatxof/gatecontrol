package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"

	"golang.org/x/crypto/bcrypt"
)

func newSetupTestEnv(t *testing.T) (*config.Manager, http.Handler, []*http.Cookie) {
	t.Helper()
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	mgr, err := config.NewManager(dir, func(cfg *config.Config) error {
		return drv.ApplyInterfaces(cfg.Interfaces)
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv := NewServer(mgr, drv, appcontrol.NewEngine(), antivirus.NewCAManager(dir))
	h := srv.Handler()

	body := `{"username":"admin","password":"` + config.InitialAdminAccess() + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rec.Code, rec.Body.String())
	}
	return mgr, h, rec.Result().Cookies()
}

func TestStage14SetupStatusAndSkip(t *testing.T) {
	mgr, h, cookies := newSetupTestEnv(t)

	// 1. Unauthenticated request is rejected
	unauth := doAPI(t, h, nil, http.MethodGet, "/api/v1/setup/status", nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated setup/status, got %d", unauth.Code)
	}

	// 2. Initial status reports setupCompleted=false, defaultPassword=true, WAN/LAN interfaces, and audit
	rec := doAPI(t, h, cookies, http.MethodGet, "/api/v1/setup/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup/status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st struct {
		SetupCompleted  bool                     `json:"setupCompleted"`
		DefaultPassword bool                     `json:"defaultPassword"`
		PasswordChanged bool                     `json:"passwordChanged"`
		TOTPEnabled     bool                     `json:"totpEnabled"`
		AdminPort       int                      `json:"adminPort"`
		WANInterfaces   []config.InterfaceConfig `json:"wanInterfaces"`
		LANInterfaces   []config.InterfaceConfig `json:"lanInterfaces"`
		Audit           struct {
			Score int    `json:"score"`
			Grade string `json:"grade"`
		} `json:"audit"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.SetupCompleted || !st.DefaultPassword || st.PasswordChanged || st.TOTPEnabled {
		t.Fatalf("unexpected initial setup status flags: %+v", st)
	}
	if len(st.WANInterfaces) == 0 || len(st.LANInterfaces) == 0 {
		t.Fatalf("expected WAN and LAN interfaces in setup/status, got wan=%d lan=%d", len(st.WANInterfaces), len(st.LANInterfaces))
	}
	if st.Audit.Score <= 0 || st.Audit.Grade == "" {
		t.Fatalf("expected non-empty audit report, got %+v", st.Audit)
	}

	// 3. Skip without changing default password and without acknowledgement fails with 400 + requiresAcknowledgement
	skipNoAck := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/skip", nil)
	if skipNoAck.Code != http.StatusBadRequest || !strings.Contains(skipNoAck.Body.String(), `"requiresAcknowledgement":true`) {
		t.Fatalf("expected 400 requiresAcknowledgement on skip with default password, got %d %s", skipNoAck.Code, skipNoAck.Body.String())
	}
	if mgr.Get().SetupCompleted {
		t.Fatal("SetupCompleted should remain false after rejected skip")
	}

	// 4. Skip with invalid JSON fails with 400
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/skip", strings.NewReader("{bad-json"))
	for _, c := range cookies {
		badReq.AddCookie(c)
	}
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON on skip, got %d", badRec.Code)
	}

	// 5. Skip with explicit acknowledgement succeeds and emits warning
	skipAck := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/skip", map[string]any{
		"acknowledgeDefaultPassword": true,
	})
	if skipAck.Code != http.StatusOK || !strings.Contains(skipAck.Body.String(), `"warning"`) {
		t.Fatalf("expected 200 with warning on acknowledged skip, got %d %s", skipAck.Code, skipAck.Body.String())
	}
	if !mgr.Get().SetupCompleted {
		t.Fatal("expected SetupCompleted=true after acknowledged skip")
	}
}

func TestStage14SetupSkipAfterPasswordChange(t *testing.T) {
	mgr, h, cookies := newSetupTestEnv(t)

	// Change default password first
	pwRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/auth/password", map[string]string{
		"currentPassword": config.InitialAdminAccess(),
		"newPassword":     "NewStrongAdmin!2026",
	})
	if pwRec.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", pwRec.Code, pwRec.Body.String())
	}

	// Now skip succeeds cleanly without requiring acknowledgement or returning warning
	skipRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/skip", nil)
	if skipRec.Code != http.StatusOK {
		t.Fatalf("skip after password change failed: %d %s", skipRec.Code, skipRec.Body.String())
	}
	if strings.Contains(skipRec.Body.String(), `"warning"`) {
		t.Fatalf("did not expect default-password warning after password change: %s", skipRec.Body.String())
	}
	if !mgr.Get().SetupCompleted {
		t.Fatal("expected SetupCompleted=true")
	}
}

func TestStage14SetupCompleteValidationSecretPreservationAndSafeApply(t *testing.T) {
	mgr, h, cookies := newSetupTestEnv(t)

	// Seed json:"-" secrets across Admin TOTP, Users, WireGuard, VLESS Inbound, and Mihomo Controller
	if err := mgr.UpdateImmediate(func(cfg *config.Config) error {
		cfg.System.AdminTOTPSecret = "JBSWY3DPEHPK3PXP"
		cfg.System.AdminTOTPEnabled = true
		cfg.VPN.SmartRouting.ControllerSecret = "mihomo-secret-keep"
		cfg.VPN.VLESSInbound.PrivateKey = "vless-inbound-privkey-keep"
		cfg.VPN.VLESSInbound.PublicKey = "vless-inbound-pubkey-keep"
		cfg.VPN.WireGuard.Interfaces = []config.WireGuardInterface{
			{
				ID:         "wg_main",
				Name:       "wg0",
				Enabled:    false,
				ListenPort: 51820,
				Address:    "10.8.0.1/24",
				PrivateKey: "wg-server-privkey-keep",
				PublicKey:  "wg-server-pubkey-keep",
				Peers: []config.WireGuardPeer{
					{
						ID:           "peer_1",
						Name:         "Laptop",
						Enabled:      true,
						PublicKey:    "peer-pubkey-1",
						PrivateKey:   "peer-privkey-keep",
						PresharedKey: "peer-psk-keep",
						AllowedIPs:   []string{"10.8.0.2/32"},
					},
				},
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed secrets: %v", err)
	}
	origUserHash := mgr.Get().Users[0].PasswordHash
	if origUserHash == "" {
		t.Fatal("expected seeded user password hash")
	}

	// Verify TOTP setup endpoint now also returns qrDataUri
	totpRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/auth/totp/setup", nil)
	if totpRec.Code != http.StatusOK || !strings.Contains(totpRec.Body.String(), "data:image/svg+xml;base64,") {
		t.Fatalf("expected qrDataUri in totp/setup, got %d %s", totpRec.Code, totpRec.Body.String())
	}

	// 1. Zero-Fingerprint port violations (contains 443 or Kerio 4081) must fail with 400
	for _, badPort := range []int{443, 8443, 4081, 8080, 80} {
		rec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
			"adminPort": badPort,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for forbidden adminPort %d, got %d %s", badPort, rec.Code, rec.Body.String())
		}
	}

	// 2. Password validation errors (wrong currentPassword -> 401, short password -> 400, default password -> 400)
	wrongCur := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"currentPassword": "wrong-password",
		"newPassword":     "ValidNewPass!2026",
	})
	if wrongCur.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong currentPassword, got %d %s", wrongCur.Code, wrongCur.Body.String())
	}

	shortPw := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"currentPassword": config.InitialAdminAccess(),
		"newPassword":     "short",
	})
	if shortPw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short newPassword, got %d %s", shortPw.Code, shortPw.Body.String())
	}

	sameDefPw := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"currentPassword": config.InitialAdminAccess(),
		"newPassword":     config.InitialAdminAccess(),
	})
	if sameDefPw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when newPassword equals default password, got %d %s", sameDefPw.Code, sameDefPw.Body.String())
	}

	// 3. Invalid firewallPreset fails with 400
	badPreset := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"firewallPreset": "open_everything",
	})
	if badPreset.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid firewallPreset, got %d %s", badPreset.Code, badPreset.Body.String())
	}

	// 4. Full valid wizard completion passing serialized UI Config + overrides
	cfgRes := doAPI(t, h, cookies, http.MethodGet, "/api/v1/config", nil)
	var cfgPayload struct {
		Config config.Config `json:"config"`
	}
	if err := json.Unmarshal(cfgRes.Body.Bytes(), &cfgPayload); err != nil {
		t.Fatalf("unmarshal getConfig: %v", err)
	}

	completeRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"config":          cfgPayload.Config,
		"hostname":        "hq-gatecontrol",
		"currentPassword": config.InitialAdminAccess(),
		"newPassword":     "SuperAdmin!2026#Sec",
		"adminPort":       28620,
		"portalPort":      17510,
		"interfaces": []config.InterfaceConfig{
			{
				ID:      "if_wan1",
				Name:    "eth0",
				Role:    "wan",
				Mode:    "dhcp",
				MTU:     1500,
				Weight:  100,
				Enabled: true,
			},
			{
				ID:      "if_lan",
				Name:    "eth1",
				Role:    "lan",
				Mode:    "static",
				Address: "192.168.100.1/24",
				MTU:     1500,
				Enabled: true,
			},
		},
		"dhcp": map[string]any{
			"enabled": true,
			"pools": []map[string]any{
				{
					"interface":  "eth1",
					"rangeStart": "192.168.100.100",
					"rangeEnd":   "192.168.100.220",
					"leaseTime":  "24h",
					"gateway":    "192.168.100.1",
					"dnsServers": []string{"192.168.100.1"},
				},
			},
			"reservations": []any{},
		},
		"dns": map[string]any{
			"enabled":         true,
			"upstreamServers": []string{"1.1.1.1", "9.9.9.9"},
			"cacheSize":       2048,
			"localDomain":     "hq.local",
			"blockAdsMalware": true,
			"hosts": []map[string]any{
				{"hostname": "gw.hq.local", "ip": "192.168.100.1"},
			},
		},
		"firewallPreset": "safe_default",
		"captivePortal": map[string]any{
			"enabled":           true,
			"sessionTimeoutMin": 480,
			"brandTitle":        "HQ Corporate Wi-Fi",
			"allowedHosts":      []string{},
		},
		"ips": map[string]any{
			"enabled":             true,
			"mode":                "drop",
			"updateIntervalHours": 6,
			"anomalyProfile":      "medium",
		},
	})
	if completeRec.Code != http.StatusOK {
		t.Fatalf("setup/complete failed: %d %s", completeRec.Code, completeRec.Body.String())
	}

	var completeResp struct {
		Status         string `json:"status"`
		SetupCompleted bool   `json:"setupCompleted"`
		Transaction    struct {
			Pending     bool `json:"pending"`
			SecondsLeft int  `json:"secondsLeft"`
		} `json:"transaction"`
		Audit struct {
			Score int    `json:"score"`
			Grade string `json:"grade"`
		} `json:"audit"`
	}
	if err := json.Unmarshal(completeRec.Body.Bytes(), &completeResp); err != nil {
		t.Fatalf("unmarshal completeResp: %v", err)
	}
	if completeResp.Status != "pending_confirm" || !completeResp.SetupCompleted || !completeResp.Transaction.Pending {
		t.Fatalf("expected Safe-Apply pending_confirm with setupCompleted=true, got %+v", completeResp)
	}
	if completeResp.Audit.Score != 100 || completeResp.Audit.Grade != "A+" {
		t.Fatalf("expected 100 / A+ audit after safe_default + password change + 2FA, got %d / %s", completeResp.Audit.Score, completeResp.Audit.Grade)
	}

	// 5. Confirm Safe-Apply transaction and verify all json:"-" secrets were preserved!
	confirmRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/confirm", nil)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("confirm failed: %d %s", confirmRec.Code, confirmRec.Body.String())
	}

	finalCfg := mgr.Get()
	if !finalCfg.SetupCompleted || finalCfg.System.DefaultPassword {
		t.Fatalf("expected SetupCompleted=true and DefaultPassword=false, got setup=%v defPw=%v", finalCfg.SetupCompleted, finalCfg.System.DefaultPassword)
	}
	if finalCfg.System.Hostname != "hq-gatecontrol" || finalCfg.System.AdminPort != 28620 {
		t.Fatalf("unexpected system settings: %+v", finalCfg.System)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(finalCfg.System.AdminPasswordHash), []byte("SuperAdmin!2026#Sec")); err != nil {
		t.Fatalf("new admin password hash mismatch: %v", err)
	}
	if finalCfg.System.AdminTOTPSecret != "JBSWY3DPEHPK3PXP" || !finalCfg.System.AdminTOTPEnabled {
		t.Fatalf("TOTP secret was not preserved: secret=%q enabled=%v", finalCfg.System.AdminTOTPSecret, finalCfg.System.AdminTOTPEnabled)
	}
	if finalCfg.Users[0].PasswordHash != origUserHash {
		t.Fatal("User.PasswordHash was lost during setup/complete")
	}
	if finalCfg.VPN.SmartRouting.ControllerSecret != "mihomo-secret-keep" {
		t.Fatalf("ControllerSecret lost: %q", finalCfg.VPN.SmartRouting.ControllerSecret)
	}
	if finalCfg.VPN.VLESSInbound.PrivateKey != "vless-inbound-privkey-keep" {
		t.Fatalf("VLESSInbound.PrivateKey lost: %q", finalCfg.VPN.VLESSInbound.PrivateKey)
	}
	if len(finalCfg.VPN.WireGuard.Interfaces) != 1 ||
		finalCfg.VPN.WireGuard.Interfaces[0].PrivateKey != "wg-server-privkey-keep" ||
		finalCfg.VPN.WireGuard.Interfaces[0].Peers[0].PrivateKey != "peer-privkey-keep" ||
		finalCfg.VPN.WireGuard.Interfaces[0].Peers[0].PresharedKey != "peer-psk-keep" {
		t.Fatal("WireGuard private/preshared keys were lost during setup/complete")
	}
	if !finalCfg.IPS.Enabled || len(finalCfg.IPS.Feeds) != 5 {
		t.Fatalf("expected IPS enabled with 5 default feeds, got enabled=%v feeds=%d", finalCfg.IPS.Enabled, len(finalCfg.IPS.Feeds))
	}
	if !finalCfg.CaptivePortal.Enabled {
		t.Fatal("expected CaptivePortal enabled")
	}

	// 6. Re-run setup/complete with firewallPreset="keep", MultiWAN, AppControl, SmartRouting, and edge cases
	// Missing currentPassword when DefaultPassword is now false must fail with 400
	noCurAfterCustom := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"newPassword": "AnotherPassword!2026",
	})
	if noCurAfterCustom.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing custom password without currentPassword, got %d", noCurAfterCustom.Code)
	}

	// Invalid portalPort and invalid LAN CIDR (Validate() failure)
	badPortal := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"portalPort": 8443,
	})
	if badPortal.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for forbidden portalPort 8443, got %d", badPortal.Code)
	}

	badCIDR := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"interfaces": []config.InterfaceConfig{
			{ID: "if_lan", Name: "eth1", Role: "lan", Mode: "static", Address: "not-a-cidr", Enabled: true},
		},
	})
	if badCIDR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid interface CIDR, got %d", badCIDR.Code)
	}

	// Malformed JSON body on setup/complete
	malformedReq := httptest.NewRequest(http.MethodPost, "/api/v1/setup/complete", strings.NewReader("{invalid"))
	for _, c := range cookies {
		malformedReq.AddCookie(c)
	}
	malformedRec := httptest.NewRecorder()
	h.ServeHTTP(malformedRec, malformedReq)
	if malformedRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON on setup/complete, got %d", malformedRec.Code)
	}

	// Valid keep preset syncing management rule ports + MultiWAN + AppControl + SmartRouting
	keepRec := doAPI(t, h, cookies, http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"adminPort":      29720,
		"firewallPreset": "keep",
		"multiWan": map[string]any{
			"enabled":          false,
			"mode":             "failover",
			"probeTargets":     []string{"1.1.1.1"},
			"probeIntervalSec": 10,
		},
		"appControl": map[string]any{
			"blockTorrents":      true,
			"blockRemoteDesktop": false,
			"blockedApps":        []string{"BitTorrent"},
		},
		"smartRouting": map[string]any{
			"enabled":         false,
			"mode":            "tproxy",
			"tproxyPort":      17893,
			"routingMark":     666,
			"defaultOutbound": "DIRECT",
			"dnsMode":         "fake-ip",
			"fakeIpRange":     "198.18.0.1/16",
		},
	})
	if keepRec.Code != http.StatusOK {
		t.Fatalf("setup/complete keep preset failed: %d %s", keepRec.Code, keepRec.Body.String())
	}
	_ = doAPI(t, h, cookies, http.MethodPost, "/api/v1/config/confirm", nil)
	if mgr.Get().Firewall.Rules[0].Service != "tcp:29720" {
		t.Fatalf("expected syncMgmtRulePorts to update rule_lan_fw_mgmt service to tcp:29720, got %s", mgr.Get().Firewall.Rules[0].Service)
	}
}

func TestGetCertStoreLazyInitUsesTempDir(t *testing.T) {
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
	cs := srv.getCertStore()
	if cs == nil {
		t.Fatal("expected non-nil CertStore from lazy getCertStore()")
	}
	if certs, err := cs.List(); err != nil || len(certs) != 0 {
		t.Fatalf("expected empty CertStore list, got len=%d err=%v", len(certs), err)
	}
	if srv.getCertStore() != cs {
		t.Fatal("expected subsequent getCertStore() calls to return cached instance")
	}
}
