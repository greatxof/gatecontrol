package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/ips"
)

func TestStage11IPSEndpointsAndClamAVVersion(t *testing.T) {
	tmp := t.TempDir()
	drv, err := driver.NewMockDriver(filepath.Join(tmp, "sandbox"))
	if err != nil {
		t.Fatalf("mock driver: %v", err)
	}
	mgr, err := config.NewManager(filepath.Join(tmp, "data"), nil)
	if err != nil {
		t.Fatalf("config manager: %v", err)
	}
	caMgr := antivirus.NewCAManager(filepath.Join(tmp, "certs"))
	srv := NewServer(mgr, drv, appcontrol.NewEngine(), caMgr)
	ipsMgr := ips.NewManager(drv, mgr.Get, filepath.Join(tmp, "ips"))
	srv.SetIPSManager(ipsMgr)

	// Enable IPS + ClamAV in config
	cfg := mgr.Get()
	cfg.IPS.Enabled = true
	cfg.GeoIP.Enabled = true
	cfg.GeoIP.Countries = []string{"CN"}
	cfg.Antivirus.ClamAVEnabled = true
	cfg.Antivirus.ClamAVAddress = "127.0.0.1:1"
	if err := mgr.UpdateImmediate(func(c *config.Config) error {
		*c = *cfg
		return nil
	}); err != nil {
		t.Fatalf("UpdateImmediate: %v", err)
	}

	handler := srv.Handler()
	loginBody := `{"username":"admin","password":"` + config.DefaultAdminPasswordPlain + `"}`
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	handler.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", recLogin.Code, recLogin.Body.String())
	}
	cookies := recLogin.Result().Cookies()

	// 1. POST /api/v1/ips/feeds/update
	recUpd := doAPI(t, handler, cookies, http.MethodPost, "/api/v1/ips/feeds/update", nil)
	if recUpd.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ips/feeds/update status=%d body=%s", recUpd.Code, recUpd.Body.String())
	}

	// 2. GET /api/v1/ips/status
	recSt := doAPI(t, handler, cookies, http.MethodGet, "/api/v1/ips/status", nil)
	if recSt.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ips/status status=%d", recSt.Code)
	}
	var st ips.StatusSnapshot
	if err := json.Unmarshal(recSt.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode ips status: %v", err)
	}
	if len(st.Feeds) != 5 || st.TotalThreatEntries == 0 || st.GeoIP.TotalCIDRs == 0 {
		t.Fatalf("unexpected ips status: %+v", st)
	}

	// 3. POST /api/v1/ips/check (threat IP)
	recChk := doAPI(t, handler, cookies, http.MethodPost, "/api/v1/ips/check", map[string]string{"ip": "198.51.100.10"})
	if recChk.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ips/check status=%d body=%s", recChk.Code, recChk.Body.String())
	}
	var chk ips.CheckResult
	if err := json.Unmarshal(recChk.Body.Bytes(), &chk); err != nil {
		t.Fatalf("decode ips check: %v", err)
	}
	if !chk.MatchedThreat || chk.Verdict != "drop" {
		t.Fatalf("expected threat drop for 198.51.100.10, got %+v", chk)
	}

	// 4. POST /api/v1/ips/check invalid IP -> 400
	recBad := doAPI(t, handler, cookies, http.MethodPost, "/api/v1/ips/check", map[string]string{"ip": "invalid-ip"})
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IP, got %d", recBad.Code)
	}

	// 5. GET /api/v1/antivirus/status includes mock versionInfo
	recAV := doAPI(t, handler, cookies, http.MethodGet, "/api/v1/antivirus/status", nil)
	if recAV.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/antivirus/status status=%d", recAV.Code)
	}
	var avResp struct {
		ClamAV struct {
			VersionInfo *antivirus.VersionInfo `json:"versionInfo"`
		} `json:"clamav"`
	}
	if err := json.Unmarshal(recAV.Body.Bytes(), &avResp); err != nil {
		t.Fatalf("decode av status: %v", err)
	}
	if avResp.ClamAV.VersionInfo == nil || !avResp.ClamAV.VersionInfo.Mock {
		t.Fatalf("expected mock versionInfo in antivirus status, got %+v", avResp.ClamAV.VersionInfo)
	}
}
