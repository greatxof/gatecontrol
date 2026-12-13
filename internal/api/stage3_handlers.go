package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"golang.org/x/crypto/bcrypt"
)

// --- Users CRUD ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{"users": cfg.Users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string   `json:"id"`
		Username string   `json:"username"`
		FullName string   `json:"fullName"`
		Password string   `json:"password"`
		Groups   []string `json:"groups"`
		Enabled  bool     `json:"enabled"`
		QuotaGB  int      `json:"quotaGb"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	uname := strings.TrimSpace(req.Username)
	if uname == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = "usr_" + strings.ToLower(uname)
	}

	err = s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		for _, u := range cfg.Users {
			if u.ID == id {
				return fmt.Errorf("user id %q already exists", id)
			}
		}
		cfg.Users = append(cfg.Users, config.User{
			ID:           id,
			Username:     uname,
			FullName:     req.FullName,
			PasswordHash: string(hash),
			HasPassword:  true,
			Groups:       req.Groups,
			Enabled:      req.Enabled,
			QuotaGB:      req.QuotaGB,
		})
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.mgr.Get().Users})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Username string   `json:"username"`
		FullName string   `json:"fullName"`
		Password string   `json:"password"`
		Groups   []string `json:"groups"`
		Enabled  bool     `json:"enabled"`
		QuotaGB  int      `json:"quotaGb"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	var newHash string
	if req.Password != "" {
		if len(req.Password) < 6 {
			writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		newHash = string(h)
	}

	err := s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		for i := range cfg.Users {
			if cfg.Users[i].ID == id {
				if strings.TrimSpace(req.Username) != "" {
					cfg.Users[i].Username = strings.TrimSpace(req.Username)
				}
				cfg.Users[i].FullName = req.FullName
				cfg.Users[i].Groups = req.Groups
				cfg.Users[i].Enabled = req.Enabled
				cfg.Users[i].QuotaGB = req.QuotaGB
				if newHash != "" {
					cfg.Users[i].PasswordHash = newHash
					cfg.Users[i].HasPassword = true
				}
				return nil
			}
		}
		return fmt.Errorf("user %q not found", id)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.mgr.Get().Users})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		out := make([]config.User, 0, len(cfg.Users))
		found := false
		for _, u := range cfg.Users {
			if u.ID == id {
				found = true
				continue
			}
			out = append(out, u)
		}
		if !found {
			return fmt.Errorf("user %q not found", id)
		}
		cfg.Users = out
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.mgr.Get().Users})
}

// --- Groups CRUD ---

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.mgr.Get().Groups})
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req config.Group
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "group name is required")
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		req.ID = "grp_" + strings.ToLower(strings.ReplaceAll(req.Name, " ", "_"))
	}
	err := s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		cfg.Groups = append(cfg.Groups, req)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.mgr.Get().Groups})
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req config.Group
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	err := s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		for i := range cfg.Groups {
			if cfg.Groups[i].ID == id {
				if strings.TrimSpace(req.Name) != "" {
					cfg.Groups[i].Name = strings.TrimSpace(req.Name)
				}
				cfg.Groups[i].Comment = req.Comment
				cfg.Groups[i].QuotaGB = req.QuotaGB
				return nil
			}
		}
		return fmt.Errorf("group %q not found", id)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.mgr.Get().Groups})
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.mgr.UpdateImmediate(func(cfg *config.Config) error {
		out := make([]config.Group, 0, len(cfg.Groups))
		found := false
		for _, g := range cfg.Groups {
			if g.ID == id {
				found = true
				continue
			}
			out = append(out, g)
		}
		if !found {
			return fmt.Errorf("group %q not found", id)
		}
		cfg.Groups = out
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.mgr.Get().Groups})
}

// --- Active Sessions ---

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": s.drv.ListActiveSessions(),
	})
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP         string   `json:"ip"`
		Username   string   `json:"username"`
		Groups     []string `json:"groups"`
		TimeoutMin int      `json:"timeoutMin"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if net.ParseIP(req.IP) == nil {
		writeError(w, http.StatusBadRequest, "invalid IP address")
		return
	}
	if req.TimeoutMin <= 0 {
		req.TimeoutMin = 480
	}
	if req.Username == "" {
		req.Username = "manual"
	}
	now := time.Now()
	err := s.drv.AuthorizeSession(driver.ActiveSession{
		IP:        req.IP,
		Username:  req.Username,
		Groups:    req.Groups,
		StartedAt: now,
		ExpiresAt: now.Add(time.Duration(req.TimeoutMin) * time.Minute),
		Source:    "manual_admin",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": s.drv.ListActiveSessions()})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if err := s.drv.RevokeSession(ip); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": s.drv.ListActiveSessions()})
}

// --- L7 AppControl ---

func (s *Server) handleAppControlCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"catalog": appcontrol.Catalog(),
		"stats":   s.engine.Stats(),
	})
}

func (s *Server) handleAppControlTest(w http.ResponseWriter, r *http.Request) {
	var req appcontrol.PacketInspectRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.PacketNumber <= 0 {
		req.PacketNumber = 1
	}
	if req.SrcIP == "" {
		req.SrcIP = "192.168.10.50"
	}
	cfg := s.mgr.Get()
	dec := s.engine.Inspect(cfg, req)
	writeJSON(w, http.StatusOK, map[string]any{
		"decision": dec,
		"stats":    s.engine.Stats(),
	})
}

// --- Antivirus (ClamAV) & SSL Inspection Root CA ---

func (s *Server) handleAntivirusStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	av := cfg.Antivirus
	clamStatus := map[string]any{
		"enabled":   av.ClamAVEnabled,
		"address":   av.ClamAVAddress,
		"reachable": false,
		"error":     "",
	}
	if av.ClamAVEnabled {
		client := antivirus.NewClamAVClient(av.ClamAVAddress, av.ClamAVTimeoutSec, av.ClamAVMaxFileSizeMB, av.ClamAVFailPolicy)
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := client.Ping(ctx); err != nil {
			clamStatus["error"] = err.Error()
			if s.drv != nil && s.drv.Mode() == "mock" {
				clamStatus["versionInfo"] = antivirus.MockVersionInfo()
			}
		} else {
			clamStatus["reachable"] = true
			if ver, verr := client.Version(ctx); verr == nil {
				clamStatus["versionInfo"] = ver
			}
		}
	}

	var caInfo antivirus.CAInfo
	if s.caMgr != nil {
		caInfo = s.caMgr.Status()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"clamav": clamStatus,
		"ca":     caInfo,
	})
}

func (s *Server) handleAntivirusScanTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Payload string `json:"payload"`
		Eicar   bool   `json:"eicar"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	data := req.Payload
	if req.Eicar || data == "" {
		data = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	}
	cfg := s.mgr.Get()
	av := cfg.Antivirus
	client := antivirus.NewClamAVClient(av.ClamAVAddress, av.ClamAVTimeoutSec, av.ClamAVMaxFileSizeMB, av.ClamAVFailPolicy)
	res := client.ScanStream(r.Context(), strings.NewReader(data), int64(len(data)))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAntivirusCAGenerate(w http.ResponseWriter, r *http.Request) {
	if s.caMgr == nil {
		writeError(w, http.StatusInternalServerError, "CA manager not configured")
		return
	}
	var req struct {
		CommonName string `json:"commonName"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req)
	if req.CommonName == "" {
		req.CommonName = s.mgr.Get().Antivirus.SSLRootCACommonName
	}
	info, err := s.caMgr.Generate(req.CommonName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleAntivirusCADownload(w http.ResponseWriter, r *http.Request) {
	if s.caMgr == nil {
		writeError(w, http.StatusInternalServerError, "CA manager not configured")
		return
	}
	pemBytes, err := s.caMgr.ExportCertPEM()
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", "attachment; filename=\"gatecontrol-root-ca.crt\"")
	_, _ = w.Write(pemBytes)
}
