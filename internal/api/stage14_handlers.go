package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/events"
	"gatecontrol/internal/security"

	"golang.org/x/crypto/bcrypt"
)

// SetupCompleteRequest defines the payload accepted by POST /api/v1/setup/complete.
type SetupCompleteRequest struct {
	Config          *config.Config              `json:"config,omitempty"`
	Hostname        string                      `json:"hostname,omitempty"`
	CurrentPassword string                      `json:"currentPassword,omitempty"`
	NewPassword     string                      `json:"newPassword,omitempty"`
	AdminPort       int                         `json:"adminPort,omitempty"`
	PortalPort      int                         `json:"portalPort,omitempty"`
	Interfaces      []config.InterfaceConfig    `json:"interfaces,omitempty"`
	MultiWAN        *config.MultiWANConfig      `json:"multiWan,omitempty"`
	DHCP            *config.DHCPConfig          `json:"dhcp,omitempty"`
	DNS             *config.DNSConfig           `json:"dns,omitempty"`
	FirewallPreset  string                      `json:"firewallPreset,omitempty"` // "safe_default" | "keep"
	CaptivePortal   *config.CaptivePortalConfig `json:"captivePortal,omitempty"`
	IPS             *config.IPSConfig           `json:"ips,omitempty"`
	AppControl      *config.AppControlConfig    `json:"appControl,omitempty"`
	SmartRouting    *config.SmartRoutingConfig  `json:"smartRouting,omitempty"`
}

// SetupSkipRequest defines the optional payload for POST /api/v1/setup/skip.
type SetupSkipRequest struct {
	AcknowledgeDefaultPassword bool `json:"acknowledgeDefaultPassword"`
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	wanIfaces := make([]config.InterfaceConfig, 0)
	lanIfaces := make([]config.InterfaceConfig, 0)
	for _, iface := range cfg.Interfaces {
		switch iface.Role {
		case "wan":
			wanIfaces = append(wanIfaces, iface)
		case "lan", "dmz":
			lanIfaces = append(lanIfaces, iface)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"setupCompleted":  cfg.SetupCompleted,
		"defaultPassword": cfg.System.DefaultPassword,
		"passwordChanged": !cfg.System.DefaultPassword,
		"totpEnabled":     cfg.System.AdminTOTPEnabled,
		"hostname":        cfg.System.Hostname,
		"adminPort":       cfg.System.AdminPort,
		"portalPort":      cfg.System.PortalPort,
		"wanInterfaces":   wanIfaces,
		"lanInterfaces":   lanIfaces,
		"interfaces":      cfg.Interfaces,
		"audit":           s.buildAuditReport(cfg),
		"transaction":     s.mgr.TransactionState(),
	})
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	var req SetupCompleteRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	cur := s.mgr.Get()
	var next *config.Config
	if req.Config != nil {
		next = req.Config.Clone()
		// Preserve server-authoritative auth flags prior to explicit password mutation.
		next.System.DefaultPassword = cur.System.DefaultPassword
		next.System.AdminTOTPEnabled = cur.System.AdminTOTPEnabled
	} else {
		next = cur.Clone()
	}

	if err := applySetupRequestOverrides(cur, next, &req); err != nil {
		status := http.StatusBadRequest
		if err.Error() == "current password is incorrect" {
			status = http.StatusUnauthorized
		}
		writeError(w, status, err.Error())
		return
	}

	next.SetupCompleted = true
	if err := next.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.mgr.ApplyPending(next, 60*time.Second); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.warden.UpdatePolicy(
		next.Security.BruteforceMaxAttempts,
		time.Duration(next.Security.BruteforceWindowSec)*time.Second,
		time.Duration(next.Security.AutoBanDurationMin)*time.Minute,
	)
	if s.events != nil {
		s.events.Record(events.Event{
			Type:     events.CategoryConfig,
			Severity: events.SeverityInfo,
			Action:   "setup_complete_pending",
			User:     "admin",
			Message:  fmt.Sprintf("Initial Setup Wizard applied via Safe-Apply 60s (hostname=%s, adminPort=%d)", next.System.Hostname, next.System.AdminPort),
		})
	}

	applied := s.mgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "pending_confirm",
		"setupCompleted": applied.SetupCompleted,
		"config":         applied,
		"transaction":    s.mgr.TransactionState(),
		"audit":          s.buildAuditReport(applied),
	})
}

func applySetupRequestOverrides(cur, next *config.Config, req *SetupCompleteRequest) error {
	if h := strings.TrimSpace(req.Hostname); h != "" {
		next.System.Hostname = h
	}
	if req.AdminPort != 0 {
		next.System.AdminPort = req.AdminPort
	}
	if req.PortalPort != 0 {
		next.System.PortalPort = req.PortalPort
	}

	if err := security.ValidateManagementPort(next.System.AdminPort); err != nil {
		return fmt.Errorf("adminPort: %w", err)
	}
	if err := security.ValidateManagementPort(next.System.PortalPort); err != nil {
		return fmt.Errorf("portalPort: %w", err)
	}

	if req.NewPassword != "" {
		if err := applySetupPasswordChange(cur, next, req.CurrentPassword, req.NewPassword); err != nil {
			return err
		}
	}

	if len(req.Interfaces) > 0 {
		next.Interfaces = append([]config.InterfaceConfig(nil), req.Interfaces...)
	}
	if req.MultiWAN != nil {
		next.MultiWAN = *req.MultiWAN
	}
	if req.DHCP != nil {
		next.DHCP = *req.DHCP
	}
	if req.DNS != nil {
		next.DNS = *req.DNS
	}
	if err := applySetupFirewallPreset(next, req.FirewallPreset); err != nil {
		return err
	}
	if req.CaptivePortal != nil {
		next.CaptivePortal = *req.CaptivePortal
	}
	if req.IPS != nil {
		next.IPS = *req.IPS
		if len(next.IPS.Feeds) == 0 {
			next.IPS.Feeds = config.DefaultIPSFeeds()
		}
	}
	if req.AppControl != nil {
		next.AppControl = *req.AppControl
	}
	if req.SmartRouting != nil {
		next.VPN.SmartRouting = *req.SmartRouting
	}
	return nil
}

func applySetupPasswordChange(cur, next *config.Config, currentPass, newPass string) error {
	if currentPass != "" {
		if bcrypt.CompareHashAndPassword([]byte(cur.System.AdminPasswordHash), []byte(currentPass)) != nil {
			return fmt.Errorf("current password is incorrect")
		}
	} else if !cur.System.DefaultPassword {
		return fmt.Errorf("currentPassword is required to change custom administrator password")
	}
	if len(newPass) < 8 {
		return fmt.Errorf("new password must be at least 8 characters")
	}
	if newPass == config.DefaultAdminPasswordPlain {
		return fmt.Errorf("new password must differ from default password")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	next.System.AdminPasswordHash = string(hash)
	next.System.DefaultPassword = false
	return nil
}

func applySetupFirewallPreset(next *config.Config, preset string) error {
	switch strings.TrimSpace(preset) {
	case "", "keep":
		if len(next.Firewall.Rules) == 0 {
			next.Firewall.DefaultPolicy = "drop"
			next.Firewall.Rules = config.DefaultFirewallRules(next.System.AdminPort, next.System.PortalPort)
			return nil
		}
		syncMgmtRulePorts(next)
		return nil
	case "safe_default":
		next.Firewall.DefaultPolicy = "drop"
		next.Firewall.Rules = config.DefaultFirewallRules(next.System.AdminPort, next.System.PortalPort)
		next.System.AllowAdminOnWAN = false
		next.Security.StealthWAN = true
		next.Security.BlockWANPing = true
		next.Security.PortScanTrap = true
		next.Security.BogonFilter = true
		next.Security.ThreatFeedsEnabled = true
		return nil
	default:
		return fmt.Errorf("invalid firewallPreset %q (expected safe_default or keep)", preset)
	}
}

func syncMgmtRulePorts(next *config.Config) {
	adminSvc := fmt.Sprintf("tcp:%d", next.System.AdminPort)
	portalSvc := fmt.Sprintf("tcp:%d", next.System.PortalPort)
	for i := range next.Firewall.Rules {
		if next.Firewall.Rules[i].ID == "rule_lan_fw_mgmt" {
			next.Firewall.Rules[i].Service = adminSvc
			next.Firewall.Rules[i].Services = []string{adminSvc, portalSvc}
		}
	}
}

func (s *Server) handleSetupSkip(w http.ResponseWriter, r *http.Request) {
	var req SetupSkipRequest
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if err != nil {
			writeError(w, http.StatusBadRequest, "read body failed")
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON")
				return
			}
		}
	}

	cfg := s.mgr.Get()
	if cfg.System.DefaultPassword && !req.AcknowledgeDefaultPassword {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":                   "default administrator password is still in use; change password first or pass acknowledgeDefaultPassword=true",
			"requiresAcknowledgement": true,
			"defaultPassword":         true,
		})
		return
	}

	if err := s.mgr.MarkSetupCompleted(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := map[string]any{
		"status":          "skipped",
		"setupCompleted":  true,
		"defaultPassword": cfg.System.DefaultPassword,
	}
	if cfg.System.DefaultPassword {
		warnMsg := "Setup wizard skipped while default administrator password is still active. Change it immediately in Settings."
		resp["warning"] = warnMsg
		if s.events != nil {
			s.events.Record(events.Event{
				Type:     events.CategorySecurity,
				Severity: events.SeverityWarn,
				Action:   "setup_skipped_default_password",
				User:     "admin",
				Message:  warnMsg,
			})
		}
	} else if s.events != nil {
		s.events.Record(events.Event{
			Type:     events.CategoryConfig,
			Severity: events.SeverityInfo,
			Action:   "setup_skipped",
			User:     "admin",
			Message:  "Initial Setup Wizard marked as completed without network changes",
		})
	}
	writeJSON(w, http.StatusOK, resp)
}
