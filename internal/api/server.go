package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/accounting"
	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/events"
	"gatecontrol/internal/firewall"
	"gatecontrol/internal/ips"
	"gatecontrol/internal/netservices"
	"gatecontrol/internal/proxy"
	"gatecontrol/internal/security"
	"gatecontrol/internal/vpn"
	webassets "gatecontrol/web"

	"golang.org/x/crypto/bcrypt"
)

const sessionCookieName = "gc_session"

type session struct {
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type Server struct {
	mgr       *config.Manager
	drv       driver.SystemDriver
	warden    *security.BruteforceWarden
	engine    *appcontrol.Engine
	caMgr     *antivirus.CAManager
	certStore *security.CertStore
	mihomo    *vpn.MihomoSupervisor
	dnsmasq          *netservices.DnsmasqSupervisor
	multiwan         *netservices.MultiWANManager
	transparentProxy *proxy.Proxy
	reverseProxy     *proxy.ReverseProxy
	explicitProxy    *proxy.ExplicitProxy
	ipsMgr           *ips.Manager
	accountingMgr    *accounting.Manager
	events           *events.Store
	startTime time.Time

	mu          sync.RWMutex
	sessions    map[string]session
	pendingTOTP map[string]string // session/setup temporary secret
}

func NewServer(mgr *config.Manager, drv driver.SystemDriver, engine *appcontrol.Engine, caMgr *antivirus.CAManager) *Server {
	cfg := mgr.Get()
	warden := security.NewBruteforceWarden(
		cfg.Security.BruteforceMaxAttempts,
		time.Duration(cfg.Security.BruteforceWindowSec)*time.Second,
		time.Duration(cfg.Security.AutoBanDurationMin)*time.Minute,
		func(ip string, ttl time.Duration, reason string) error {
			return drv.BanIP(ip, ttl, reason)
		},
	)
	if engine == nil {
		engine = appcontrol.NewEngine()
	}
	es, _ := events.NewStore(events.StoreOptions{Capacity: 1000})
	return &Server{
		mgr:         mgr,
		drv:         drv,
		warden:      warden,
		engine:      engine,
		caMgr:       caMgr,
		events:      es,
		startTime:   time.Now(),
		sessions:    make(map[string]session),
		pendingTOTP: make(map[string]string),
	}
}

// SetEventStore replaces the default in-memory event store with a shared/persistent store.
func (s *Server) SetEventStore(es *events.Store) {
	if es != nil {
		s.events = es
	}
}

// SetCertStore sets the custom SSL certificate store.
func (s *Server) SetCertStore(cs *security.CertStore) {
	if cs != nil {
		s.certStore = cs
	}
}

// SetMihomoSupervisor sets the managed mihomo supervisor.
func (s *Server) SetMihomoSupervisor(sup *vpn.MihomoSupervisor) {
	if sup != nil {
		s.mihomo = sup
	}
}

// SetDnsmasqSupervisor sets the managed dnsmasq supervisor.
func (s *Server) SetDnsmasqSupervisor(sup *netservices.DnsmasqSupervisor) {
	if sup != nil {
		s.dnsmasq = sup
	}
}

// SetMultiWANManager sets the active Multi-WAN manager.
func (s *Server) SetMultiWANManager(mw *netservices.MultiWANManager) {
	if mw != nil {
		s.multiwan = mw
	}
}

// SetProxies attaches the transparent, reverse, and explicit proxy instances for status reporting.
func (s *Server) SetProxies(tp *proxy.Proxy, rp *proxy.ReverseProxy, ep *proxy.ExplicitProxy) {
	s.transparentProxy = tp
	s.reverseProxy = rp
	s.explicitProxy = ep
}

// SetIPSManager attaches the IPS threat feeds and GeoIP manager.
func (s *Server) SetIPSManager(m *ips.Manager) {
	if m != nil {
		s.ipsMgr = m
	}
}

// SetAccountingManager attaches the traffic accounting and QuotaGB manager.
func (s *Server) SetAccountingManager(m *accounting.Manager) {
	if m != nil {
		s.accountingMgr = m
	}
}

func (s *Server) Warden() *security.BruteforceWarden {
	return s.warden
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/password", s.requireAuth(s.handleChangePassword))
	mux.HandleFunc("POST /api/v1/auth/totp/setup", s.requireAuth(s.handleTOTPSetup))
	mux.HandleFunc("POST /api/v1/auth/totp/enable", s.requireAuth(s.handleTOTPEnable))
	mux.HandleFunc("POST /api/v1/auth/totp/disable", s.requireAuth(s.handleTOTPDisable))

	// Config & Safe-Apply 60s
	mux.HandleFunc("GET /api/v1/config", s.requireAuth(s.handleGetConfig))
	mux.HandleFunc("POST /api/v1/config/apply", s.requireAuth(s.handleApplyConfig))
	mux.HandleFunc("POST /api/v1/config/confirm", s.requireAuth(s.handleConfirmConfig))
	mux.HandleFunc("POST /api/v1/config/rollback", s.requireAuth(s.handleRollbackConfig))
	mux.HandleFunc("GET /api/v1/config/transaction", s.requireAuth(s.handleTransactionState))
	mux.HandleFunc("GET /api/v1/config/export", s.requireAuth(s.handleExportConfig))
	mux.HandleFunc("POST /api/v1/config/import", s.requireAuth(s.handleImportConfig))

	// Firewall preview
	mux.HandleFunc("GET /api/v1/firewall/nftables", s.requireAuth(s.handleGetNFTables))

	// Security & Self-Auditor
	mux.HandleFunc("GET /api/v1/security/audit", s.requireAuth(s.handleSecurityAudit))
	mux.HandleFunc("GET /api/v1/security/bans", s.requireAuth(s.handleListBans))
	mux.HandleFunc("POST /api/v1/security/bans", s.requireAuth(s.handleAddBan))
	mux.HandleFunc("DELETE /api/v1/security/bans/{ip}", s.requireAuth(s.handleRemoveBan))
	mux.HandleFunc("GET /api/v1/security/suggest-port", s.requireAuth(s.handleSuggestPort))

	// Telemetry SSE & Snapshot
	mux.HandleFunc("GET /api/v1/telemetry/snapshot", s.requireAuth(s.handleTelemetrySnapshot))
	mux.HandleFunc("GET /api/v1/telemetry/live", s.requireAuth(s.handleTelemetryLive))

	// Stage 3: Users, Groups, Sessions
	mux.HandleFunc("GET /api/v1/users", s.requireAuth(s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireAuth(s.handleCreateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.requireAuth(s.handleUpdateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAuth(s.handleDeleteUser))

	mux.HandleFunc("GET /api/v1/groups", s.requireAuth(s.handleListGroups))
	mux.HandleFunc("POST /api/v1/groups", s.requireAuth(s.handleCreateGroup))
	mux.HandleFunc("PUT /api/v1/groups/{id}", s.requireAuth(s.handleUpdateGroup))
	mux.HandleFunc("DELETE /api/v1/groups/{id}", s.requireAuth(s.handleDeleteGroup))

	mux.HandleFunc("GET /api/v1/sessions", s.requireAuth(s.handleListSessions))
	mux.HandleFunc("POST /api/v1/sessions", s.requireAuth(s.handleCreateSession))
	mux.HandleFunc("DELETE /api/v1/sessions/{ip}", s.requireAuth(s.handleDeleteSession))

	// Stage 3: L7 AppControl
	mux.HandleFunc("GET /api/v1/appcontrol/catalog", s.requireAuth(s.handleAppControlCatalog))
	mux.HandleFunc("POST /api/v1/appcontrol/test", s.requireAuth(s.handleAppControlTest))

	// Stage 3: Antivirus & SSL Inspection CA
	mux.HandleFunc("GET /api/v1/antivirus/status", s.requireAuth(s.handleAntivirusStatus))
	mux.HandleFunc("POST /api/v1/antivirus/scan-test", s.requireAuth(s.handleAntivirusScanTest))
	mux.HandleFunc("POST /api/v1/antivirus/ca/generate", s.requireAuth(s.handleAntivirusCAGenerate))
	mux.HandleFunc("GET /api/v1/antivirus/ca/download", s.requireAuth(s.handleAntivirusCADownload))

	// Stage 5: Security Events & Encrypted Backup
	mux.HandleFunc("GET /api/v1/events", s.requireAuth(s.handleListEvents))
	mux.HandleFunc("POST /api/v1/backup/export", s.requireAuth(s.handleBackupExport))
	mux.HandleFunc("POST /api/v1/backup/restore", s.requireAuth(s.handleBackupRestore))

	// Stage 7: Routing, Firewall Simulator/Counters & Custom SSL Certificates
	mux.HandleFunc("GET /api/v1/routing/active", s.requireAuth(s.handleListActiveRoutes))
	mux.HandleFunc("POST /api/v1/firewall/test", s.requireAuth(s.handleFirewallTest))
	mux.HandleFunc("POST /api/v1/firewall/reset-defaults", s.requireAuth(s.handleFirewallResetDefaults))
	mux.HandleFunc("GET /api/v1/firewall/counters", s.requireAuth(s.handleFirewallCounters))
	mux.HandleFunc("GET /api/v1/certs", s.requireAuth(s.handleListCerts))
	mux.HandleFunc("POST /api/v1/certs/upload", s.requireAuth(s.handleUploadCert))
	mux.HandleFunc("POST /api/v1/certs/generate", s.requireAuth(s.handleGenerateCert))
	mux.HandleFunc("DELETE /api/v1/certs/{id}", s.requireAuth(s.handleDeleteCert))

	// Stage 8: WireGuard, VLESS-Reality & Mihomo Smart Routing
	mux.HandleFunc("GET /api/v1/vpn/wireguard/status", s.requireAuth(s.handleWGStatus))
	mux.HandleFunc("POST /api/v1/vpn/wireguard/keygen", s.requireAuth(s.handleWGKeygen))
	mux.HandleFunc("POST /api/v1/vpn/wireguard/interfaces", s.requireAuth(s.handleSaveWGInterface))
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard/interfaces/{id}", s.requireAuth(s.handleDeleteWGInterface))
	mux.HandleFunc("POST /api/v1/vpn/wireguard/interfaces/{id}/peers", s.requireAuth(s.handleSaveWGPeer))
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard/interfaces/{id}/peers/{peerId}", s.requireAuth(s.handleDeleteWGPeer))
	mux.HandleFunc("GET /api/v1/vpn/wireguard/interfaces/{id}/peers/{peerId}/config", s.requireAuth(s.handleGetWGPeerConfig))
	mux.HandleFunc("POST /api/v1/vpn/vless/keygen", s.requireAuth(s.handleVLESSKeygen))
	mux.HandleFunc("POST /api/v1/vpn/vless/parse", s.requireAuth(s.handleVLESSParse))
	mux.HandleFunc("POST /api/v1/vpn/vless/import", s.requireAuth(s.handleVLESSImport))
	mux.HandleFunc("POST /api/v1/vpn/vless/outbounds", s.requireAuth(s.handleSaveVLESSOutbound))
	mux.HandleFunc("DELETE /api/v1/vpn/vless/outbounds/{id}", s.requireAuth(s.handleDeleteVLESSOutbound))
	mux.HandleFunc("PUT /api/v1/vpn/vless-inbound", s.requireAuth(s.handleUpdateVLESSInbound))
	mux.HandleFunc("POST /api/v1/vpn/vless-inbound/keygen", s.requireAuth(s.handleVLESSInboundKeygen))
	mux.HandleFunc("POST /api/v1/vpn/vless-inbound/clients", s.requireAuth(s.handleSaveVLESSInboundClient))
	mux.HandleFunc("DELETE /api/v1/vpn/vless-inbound/clients/{id}", s.requireAuth(s.handleDeleteVLESSInboundClient))
	mux.HandleFunc("GET /api/v1/vpn/vless-inbound/clients/{id}/share", s.requireAuth(s.handleVLESSInboundClientShare))
	mux.HandleFunc("GET /api/v1/vpn/mihomo/status", s.requireAuth(s.handleMihomoStatus))
	mux.HandleFunc("GET /api/v1/vpn/mihomo/config", s.requireAuth(s.handleMihomoConfigPreview))
	mux.HandleFunc("POST /api/v1/vpn/mihomo/restart", s.requireAuth(s.handleMihomoRestart))
	mux.HandleFunc("PUT /api/v1/vpn/smart-routing", s.requireAuth(s.handleUpdateSmartRouting))
	mux.HandleFunc("POST /api/v1/routing/wizard/validate", s.requireAuth(s.handleRoutingWizardValidate))
	mux.HandleFunc("POST /api/v1/routing/wizard/simulate", s.requireAuth(s.handleRoutingWizardSimulate))

	// Stage 9: DHCP, DNS (dnsmasq) & Active Multi-WAN
	mux.HandleFunc("GET /api/v1/netservices/dhcp/leases", s.requireAuth(s.handleDHCPLeases))
	mux.HandleFunc("GET /api/v1/netservices/dns/status", s.requireAuth(s.handleDNSStatus))
	mux.HandleFunc("POST /api/v1/netservices/dns/flush", s.requireAuth(s.handleDNSFlush))
	mux.HandleFunc("GET /api/v1/netservices/multiwan/status", s.requireAuth(s.handleMultiWANStatus))
	mux.HandleFunc("POST /api/v1/netservices/multiwan/probe", s.requireAuth(s.handleMultiWANProbe))

	// Stage 10: Content Filter, Reverse Proxy & Explicit Proxy
	mux.HandleFunc("POST /api/v1/proxy/content-filter/test", s.requireAuth(s.handleContentFilterTest))
	mux.HandleFunc("GET /api/v1/proxy/status", s.requireAuth(s.handleProxyStatus))

	// Stage 11: IPS Threat Feeds, GeoIP & IP Check
	mux.HandleFunc("GET /api/v1/ips/status", s.requireAuth(s.handleIPSStatus))
	mux.HandleFunc("POST /api/v1/ips/feeds/update", s.requireAuth(s.handleIPSFeedsUpdate))
	mux.HandleFunc("POST /api/v1/ips/check", s.requireAuth(s.handleIPSCheck))

	// Stage 12: QoS & Traffic Accounting
	mux.HandleFunc("GET /api/v1/qos/status", s.requireAuth(s.handleQoSStatus))
	mux.HandleFunc("GET /api/v1/accounting/usage", s.requireAuth(s.handleAccountingUsage))
	mux.HandleFunc("POST /api/v1/accounting/reset", s.requireAuth(s.handleAccountingReset))

	// Stage 14: Initial Setup Wizard
	mux.HandleFunc("GET /api/v1/setup/status", s.requireAuth(s.handleSetupStatus))
	mux.HandleFunc("POST /api/v1/setup/complete", s.requireAuth(s.handleSetupComplete))
	mux.HandleFunc("POST /api/v1/setup/skip", s.requireAuth(s.handleSetupSkip))

	// Embedded Web UI
	distSub, _ := fs.Sub(webassets.DistFS, "dist")
	indexHTML, _ := fs.ReadFile(distSub, "index.html")
	fileServer := http.FileServer(http.FS(distSub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/admin", http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin") {
			subPath := strings.TrimPrefix(r.URL.Path, "/admin")
			clean := strings.TrimPrefix(subPath, "/")
			if clean == "" || clean == "index.html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(indexHTML)
				return
			}
			if _, err := fs.Stat(distSub, clean); err != nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(indexHTML)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = subPath
			fileServer.ServeHTTP(w, r2)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	return s.securityHeadersMiddleware(mux)
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("Server")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.mu.RLock()
		sess, ok := s.sessions[c.Value]
		s.mu.RUnlock()
		if !ok || time.Now().After(sess.ExpiresAt) {
			writeError(w, http.StatusUnauthorized, "session expired")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.isBanned(ip) {
		writeError(w, http.StatusTooManyRequests, "IP temporarily banned due to failed attempts")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totpCode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	cfg := s.mgr.Get()
	if req.Username != "admin" || bcrypt.CompareHashAndPassword([]byte(cfg.System.AdminPasswordHash), []byte(req.Password)) != nil {
		banned := s.warden.RecordFailure(ip, "admin_web")
		if banned {
			writeError(w, http.StatusTooManyRequests, "too many failed attempts; IP banned")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	if cfg.System.AdminTOTPEnabled {
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeJSON(w, http.StatusOK, map[string]any{
				"status":       "totp_required",
				"totpRequired": true,
			})
			return
		}
		if !security.VerifyTOTP(cfg.System.AdminTOTPSecret, req.TOTPCode, time.Now()) {
			s.warden.RecordFailure(ip, "admin_totp")
			writeError(w, http.StatusUnauthorized, "invalid 2FA TOTP code")
			return
		}
	}

	s.warden.RecordSuccess(ip)
	tok := randomToken()
	now := time.Now()
	s.mu.Lock()
	s.sessions[tok] = session{
		Username:  "admin",
		CreatedAt: now,
		ExpiresAt: now.Add(12 * time.Hour),
	}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   43200,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"username":        "admin",
		"defaultPassword": cfg.System.DefaultPassword,
		"setupCompleted":  cfg.SetupCompleted,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"username":        "admin",
		"driverMode":      s.drv.Mode(),
		"hostname":        cfg.System.Hostname,
		"adminPort":       cfg.System.AdminPort,
		"language":        cfg.System.Language,
		"totpEnabled":     cfg.System.AdminTOTPEnabled,
		"defaultPassword": cfg.System.DefaultPassword,
		"setupCompleted":  cfg.SetupCompleted,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if len(req.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	cfg := s.mgr.Get()
	if bcrypt.CompareHashAndPassword([]byte(cfg.System.AdminPasswordHash), []byte(req.CurrentPassword)) != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.mgr.UpdateSystemAuth(func(sys *config.SystemConfig) {
		sys.AdminPasswordHash = string(hash)
		sys.DefaultPassword = false
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := s.mgr.Get()
	uri := security.TOTPProvisioningURI("GateControl ("+cfg.System.Hostname+")", "admin", secret)
	qrDataURI, _ := vpn.GenerateQRSVGDataURI(uri)
	s.mu.Lock()
	s.pendingTOTP["admin"] = secret
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":    secret,
		"uri":       uri,
		"qrDataUri": qrDataURI,
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s.mu.RLock()
	secret := s.pendingTOTP["admin"]
	s.mu.RUnlock()
	if secret == "" {
		writeError(w, http.StatusBadRequest, "run TOTP setup first")
		return
	}
	if !security.VerifyTOTP(secret, req.Code, time.Now()) {
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return
	}
	if err := s.mgr.UpdateSystemAuth(func(sys *config.SystemConfig) {
		sys.AdminTOTPSecret = secret
		sys.AdminTOTPEnabled = true
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.mu.Lock()
	delete(s.pendingTOTP, "admin")
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.UpdateSystemAuth(func(sys *config.SystemConfig) {
		sys.AdminTOTPSecret = ""
		sys.AdminTOTPEnabled = false
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleApplyConfig(w http.ResponseWriter, r *http.Request) {
	var next config.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&next); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := s.mgr.ApplyPending(&next, 60*time.Second); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.warden.UpdatePolicy(
		next.Security.BruteforceMaxAttempts,
		time.Duration(next.Security.BruteforceWindowSec)*time.Second,
		time.Duration(next.Security.AutoBanDurationMin)*time.Minute,
	)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "pending_confirm",
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleConfirmConfig(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.ConfirmCommit(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "confirmed",
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleRollbackConfig(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.Rollback(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "rolled_back",
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleTransactionState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.TransactionState())
}

func (s *Server) handleExportConfig(w http.ResponseWriter, r *http.Request) {
	data, err := s.mgr.ExportYAML()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml")
	w.Header().Set("Content-Disposition", "attachment; filename=\"gatecontrol-backup.yaml\"")
	_, _ = w.Write(data)
}

func (s *Server) handleImportConfig(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, err := s.mgr.ImportYAML(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.mgr.ApplyPending(cfg, 60*time.Second); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "pending_confirm",
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleGetNFTables(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	script, err := firewall.Compile(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"script": script,
	})
}

func (s *Server) buildAuditReport(cfg *config.Config) security.AuditReport {
	var dangerous []string
	for _, rule := range cfg.Firewall.Rules {
		if !rule.Enabled || rule.NAT != "dnat" {
			continue
		}
		if strings.Contains(rule.NATTarget, ":3389") || strings.Contains(rule.NATTarget, ":445") || strings.Contains(rule.NATTarget, ":22") {
			dangerous = append(dangerous, rule.Name+" ("+rule.NATTarget+")")
		}
	}
	bans := s.drv.ListBannedIPs()
	return security.RunAudit(security.AuditInput{
		AdminPort:          cfg.System.AdminPort,
		PortalPort:         cfg.System.PortalPort,
		AllowAdminOnWAN:    cfg.System.AllowAdminOnWAN,
		AdminWANWhitelist:  cfg.System.AdminWANWhitelist,
		SSHEnabled:         cfg.System.SSHEnabled,
		DefaultPassword:    cfg.System.DefaultPassword,
		AdminTOTPEnabled:   cfg.System.AdminTOTPEnabled,
		StealthWAN:         cfg.Security.StealthWAN,
		BlockWANPing:       cfg.Security.BlockWANPing,
		PortScanTrap:       cfg.Security.PortScanTrap,
		BogonFilter:        cfg.Security.BogonFilter,
		ThreatFeedsEnabled: cfg.Security.ThreatFeedsEnabled,
		DangerousDNATPorts: dangerous,
		ActiveBannedCount:  len(bans),
	})
}

func (s *Server) handleSecurityAudit(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	writeJSON(w, http.StatusOK, s.buildAuditReport(cfg))
}

func (s *Server) handleListBans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"bans": s.drv.ListBannedIPs(),
	})
}

func (s *Server) handleAddBan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP         string `json:"ip"`
		Reason     string `json:"reason"`
		DurationMn int    `json:"durationMin"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if net.ParseIP(req.IP) == nil {
		writeError(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	if req.DurationMn <= 0 {
		req.DurationMn = 60
	}
	if req.Reason == "" {
		req.Reason = "manual_admin"
	}
	if err := s.drv.BanIP(req.IP, time.Duration(req.DurationMn)*time.Minute, req.Reason); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": s.drv.ListBannedIPs()})
}

func (s *Server) handleRemoveBan(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if err := s.drv.UnbanIP(ip); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bans": s.drv.ListBannedIPs()})
}

func (s *Server) handleSuggestPort(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	p := security.SuggestSafePort(cfg.System.AdminPort, cfg.System.PortalPort)
	writeJSON(w, http.StatusOK, map[string]int{"port": p})
}

func (s *Server) buildTelemetryPayload() map[string]any {
	cfg := s.mgr.Get()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return map[string]any{
		"timestamp":           time.Now(),
		"uptimeSec":           int(time.Since(s.startTime).Seconds()),
		"driverMode":          s.drv.Mode(),
		"interfaces":          s.drv.GetInterfaceStats(cfg.Interfaces),
		"bannedCount":         len(s.drv.ListBannedIPs()),
		"activeSessionsCount": len(s.drv.ListActiveSessions()),
		"transaction":         s.mgr.TransactionState(),
		"memoryMB":            mem.Alloc / (1024 * 1024),
		"goroutines":          runtime.NumGoroutine(),
	}
}

func (s *Server) handleTelemetrySnapshot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildTelemetryPayload())
}

func (s *Server) handleTelemetryLive(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	send := func() {
		raw, _ := json.Marshal(s.buildTelemetryPayload())
		_, _ = w.Write([]byte("data: " + string(raw) + "\n\n"))
		flusher.Flush()
	}

	send()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func (s *Server) isBanned(ip string) bool {
	for _, b := range s.drv.ListBannedIPs() {
		if b.IP == ip {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
