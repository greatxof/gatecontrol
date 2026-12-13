package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"gatecontrol/internal/ips"
)

func (s *Server) ensureIPSManager() *ips.Manager {
	if s.ipsMgr == nil {
		s.ipsMgr = ips.NewManager(s.drv, s.mgr.Get, "")
	}
	return s.ipsMgr
}

func (s *Server) handleIPSStatus(w http.ResponseWriter, r *http.Request) {
	mgr := s.ensureIPSManager()
	writeJSON(w, http.StatusOK, mgr.Status())
}

func (s *Server) handleIPSFeedsUpdate(w http.ResponseWriter, r *http.Request) {
	mgr := s.ensureIPSManager()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	status, err := mgr.UpdateNow(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleIPSCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if req.IP == "" {
		writeError(w, http.StatusBadRequest, "ip is required")
		return
	}
	mgr := s.ensureIPSManager()
	res, err := mgr.CheckIP(req.IP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
