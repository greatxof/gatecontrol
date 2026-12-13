package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/firewall"
	"gatecontrol/internal/security"
)

func (s *Server) getCertStore() *security.CertStore {
	if s.certStore != nil {
		return s.certStore
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.certStore == nil {
		workDir, _ := os.MkdirTemp("", "gatecontrol-certs-*")
		s.certStore = security.NewCertStore(workDir)
	}
	return s.certStore
}

func (s *Server) handleListActiveRoutes(w http.ResponseWriter, r *http.Request) {
	routes := s.drv.ListActiveRoutes()
	writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
}

func (s *Server) handleFirewallTest(w http.ResponseWriter, r *http.Request) {
	var req firewall.PacketTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	res := firewall.SimulatePacket(s.mgr.Get(), req)
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (s *Server) handleFirewallCounters(w http.ResponseWriter, r *http.Request) {
	counters := s.drv.GetRuleCounters()
	writeJSON(w, http.StatusOK, map[string]any{"counters": counters})
}

func (s *Server) handleFirewallResetDefaults(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	cfg.Firewall.DefaultPolicy = "drop"
	cfg.Firewall.Rules = config.DefaultFirewallRules(cfg.System.AdminPort, cfg.System.PortalPort)
	if err := s.mgr.ApplyPending(cfg, 60*time.Second); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "pending",
		"config":      s.mgr.Get(),
		"transaction": s.mgr.TransactionState(),
	})
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.getCertStore().List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certs": certs})
}

func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		CertPEM string `json:"certPem"`
		KeyPEM  string `json:"keyPem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(body.CertPEM) == "" || strings.TrimSpace(body.KeyPEM) == "" {
		writeError(w, http.StatusBadRequest, "certPem and keyPem are required")
		return
	}
	meta, err := s.getCertStore().UploadPEM(body.ID, body.Name, []byte(body.CertPEM), []byte(body.KeyPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.syncSSLCertificatesToConfig()
	writeJSON(w, http.StatusOK, map[string]any{"cert": meta})
}

func (s *Server) handleGenerateCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	meta, err := s.getCertStore().GenerateSelfSigned(body.ID, body.Name, body.Domains)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.syncSSLCertificatesToConfig()
	writeJSON(w, http.StatusOK, map[string]any{"cert": meta})
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.getCertStore().Delete(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.syncSSLCertificatesToConfig()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) syncSSLCertificatesToConfig() {
	if s.mgr == nil {
		return
	}
	list, err := s.getCertStore().List()
	if err != nil {
		return
	}
	_ = s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		out := make([]config.SSLCertificateMeta, 0, len(list))
		for _, m := range list {
			out = append(out, config.SSLCertificateMeta{
				ID:          m.ID,
				Name:        m.Name,
				Source:      m.Source,
				Domains:     append([]string(nil), m.Domains...),
				Fingerprint: m.Fingerprint,
				NotBefore:   m.NotBefore,
				NotAfter:    m.NotAfter,
			})
		}
		cfg.Definitions.SSLCertificates = out
		return nil
	})
}
