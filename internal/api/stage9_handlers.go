package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"gatecontrol/internal/netservices"
)

func (s *Server) getDnsmasqSupervisor() *netservices.DnsmasqSupervisor {
	if s.dnsmasq != nil {
		return s.dnsmasq
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dnsmasq == nil {
		sup := netservices.NewDnsmasqSupervisor(s.drv.Mode(), filepath.Join(os.TempDir(), "gatecontrol-dnsmasq"))
		_ = sup.Apply(s.mgr.Get())
		s.dnsmasq = sup
	}
	return s.dnsmasq
}

func (s *Server) getMultiWANManager() *netservices.MultiWANManager {
	if s.multiwan != nil {
		return s.multiwan
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.multiwan == nil {
		s.multiwan = netservices.NewMultiWANManager(s.drv, s.mgr.Get)
	}
	return s.multiwan
}

func (s *Server) handleDHCPLeases(w http.ResponseWriter, r *http.Request) {
	sup := s.getDnsmasqSupervisor()
	leases := sup.ListLeases()
	writeJSON(w, http.StatusOK, map[string]any{
		"leases": leases,
		"total":  len(leases),
	})
}

func (s *Server) handleDNSStatus(w http.ResponseWriter, r *http.Request) {
	sup := s.getDnsmasqSupervisor()
	cfg := s.mgr.Get()
	preview, err := sup.ConfigPreview(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": sup.Status(),
		"config": preview,
	})
}

func (s *Server) handleDNSFlush(w http.ResponseWriter, r *http.Request) {
	sup := s.getDnsmasqSupervisor()
	if err := sup.FlushCache(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"flushed": true,
		"status":  sup.Status(),
	})
}

func (s *Server) handleMultiWANStatus(w http.ResponseWriter, r *http.Request) {
	mw := s.getMultiWANManager()
	writeJSON(w, http.StatusOK, mw.Status())
}

func (s *Server) handleMultiWANProbe(w http.ResponseWriter, r *http.Request) {
	mw := s.getMultiWANManager()
	var req struct {
		SimulateDown *struct {
			ChannelID string `json:"channelId"`
			Down      bool   `json:"down"`
		} `json:"simulateDown"`
		ForceChannelID string `json:"forceChannelId"`
	}
	if r.Body != nil {
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil && err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}

	if req.SimulateDown != nil && req.SimulateDown.ChannelID != "" {
		if s.drv.Mode() == "linux" {
			writeError(w, http.StatusBadRequest, "simulateDown is only supported in mock mode")
			return
		}
		if err := mw.SetSimulatedDown(req.SimulateDown.ChannelID, req.SimulateDown.Down); err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
	}

	if req.ForceChannelID != "" {
		st, err := mw.ForceActiveChannel(r.Context(), req.ForceChannelID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)
		return
	}

	st, err := mw.ProbeNow(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
