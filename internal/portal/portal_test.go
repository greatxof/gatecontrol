package portal

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/security"
)

func TestCaptivePortalFlow(t *testing.T) {
	dir := t.TempDir()
	drv, err := driver.NewMockDriver(dir)
	if err != nil {
		t.Fatalf("NewMockDriver: %v", err)
	}
	mgr, err := config.NewManager(dir, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	err = mgr.UpdateImmediate(func(cfg *config.Config) error {
		cfg.CaptivePortal.Enabled = true
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateImmediate: %v", err)
	}

	warden := security.NewBruteforceWarden(3, time.Minute, time.Minute, func(ip string, ttl time.Duration, reason string) error {
		return drv.BanIP(ip, ttl, reason)
	})
	srv := NewServer(mgr, drv, warden)
	h := srv.Handler()

	// 1. Unauthorized Android captive probe -> 302 redirect to /portal/login
	req := httptest.NewRequest(http.MethodGet, "/generate_204", nil)
	req.Header.Set("X-Mock-Client-IP", "192.168.10.55")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/portal/login") {
		t.Fatalf("expected 302 redirect to /portal/login, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. Wrong password -> 401
	form := url.Values{}
	form.Set("username", "ivan")
	form.Set("password", "wrongpass")
	reqFail := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(form.Encode()))
	reqFail.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqFail.Header.Set("X-Mock-Client-IP", "192.168.10.55")
	recFail := httptest.NewRecorder()
	h.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", recFail.Code)
	}

	// 3. Valid login -> 302 to /portal/status & session created
	var portalActions []string
	srv.SetEventSink(func(action, severity, srcIP, username, message string) {
		portalActions = append(portalActions, action+":"+username)
	})
	form.Set("password", config.DefaultAdminPasswordPlain)
	reqOK := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(form.Encode()))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.Header.Set("X-Mock-Client-IP", "192.168.10.55")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusFound || recOK.Header().Get("Location") != "/portal/status" {
		t.Fatalf("expected 302 to /portal/status, got %d %q", recOK.Code, recOK.Header().Get("Location"))
	}

	sessions := drv.ListActiveSessions()
	if len(sessions) != 1 || sessions[0].IP != "192.168.10.55" || sessions[0].Username != "ivan" {
		t.Fatalf("expected active session for ivan@192.168.10.55, got %+v", sessions)
	}

	// 4. Authorized Android probe -> 204 No Content
	reqProbeOK := httptest.NewRequest(http.MethodGet, "/generate_204", nil)
	reqProbeOK.Header.Set("X-Mock-Client-IP", "192.168.10.55")
	recProbeOK := httptest.NewRecorder()
	h.ServeHTTP(recProbeOK, reqProbeOK)
	if recProbeOK.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content after auth, got %d", recProbeOK.Code)
	}

	// 5. Logout revokes session
	reqLogout := httptest.NewRequest(http.MethodPost, "/portal/logout", nil)
	reqLogout.Header.Set("X-Mock-Client-IP", "192.168.10.55")
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if len(drv.ListActiveSessions()) != 0 {
		t.Fatal("expected session revoked after logout")
	}
	if len(portalActions) != 2 || portalActions[0] != "login_ok:ivan" || portalActions[1] != "logout:ivan" {
		t.Fatalf("expected portal event sink callbacks, got %+v", portalActions)
	}
}
