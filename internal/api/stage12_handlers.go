package api

import (
	"encoding/json"
	"io"
	"net/http"

	"gatecontrol/internal/accounting"
	"gatecontrol/internal/qos"
)

func (s *Server) handleQoSStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	plan := qos.CompileTC(cfg)
	wanIfaces := make([]string, 0, len(plan.Interfaces))
	for _, ifp := range plan.Interfaces {
		wanIfaces = append(wanIfaces, ifp.Interface)
	}
	stats := s.drv.GetQoSStats(wanIfaces)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":      cfg.QoS.Enabled,
		"uploadMbps":   cfg.QoS.UploadMbps,
		"downloadMbps": cfg.QoS.DownloadMbps,
		"wanLimits":    cfg.QoS.WANLimits,
		"plan":         plan,
		"stats":        stats,
	})
}

func (s *Server) handleAccountingUsage(w http.ResponseWriter, r *http.Request) {
	if s.accountingMgr == nil {
		cfg := s.mgr.Get()
		writeJSON(w, http.StatusOK, accounting.UsageSnapshot{
			Enabled:         cfg.Accounting.Enabled,
			ResetDayOfMonth: cfg.Accounting.ResetDayOfMonth,
			QuotaAction:     cfg.Accounting.QuotaAction,
			QuotaThrottle:   cfg.Accounting.QuotaThrottleKbps,
			Hosts:           []accounting.HostUsage{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.accountingMgr.GetSnapshot())
}

func (s *Server) handleAccountingReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope string `json:"scope"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req)
	if req.Scope == "" {
		req.Scope = "all"
	}
	if s.accountingMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "accounting manager not initialized")
		return
	}
	if err := s.accountingMgr.Reset(req.Scope); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.accountingMgr.GetSnapshot())
}
