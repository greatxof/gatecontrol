package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gatecontrol/internal/antivirus"
	"gatecontrol/internal/backup"
	"gatecontrol/internal/events"
)

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := events.Filter{
		Type:     q.Get("type"),
		Severity: q.Get("severity"),
		IP:       q.Get("ip"),
		Search:   q.Get("q"),
	}

	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		filter.Limit = n
	}

	if rawFrom := strings.TrimSpace(q.Get("from")); rawFrom != "" {
		t, err := parseEventTimeOrDuration(rawFrom)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid from parameter: "+err.Error())
			return
		}
		filter.From = t
	}
	if rawTo := strings.TrimSpace(q.Get("to")); rawTo != "" {
		t, err := parseEventTimeOrDuration(rawTo)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid to parameter: "+err.Error())
			return
		}
		filter.To = t
	}

	list := s.events.Query(filter)
	writeJSON(w, http.StatusOK, map[string]any{
		"events": list,
		"total":  len(list),
		"counts": s.events.Counts(),
	})
}

func parseEventTimeOrDuration(raw string) (time.Time, error) {
	if strings.HasSuffix(raw, "d") && len(raw) > 1 {
		days, err := strconv.Atoi(strings.TrimSuffix(raw, "d"))
		if err == nil && days > 0 {
			return time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour), nil
		}
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return time.Now().UTC().Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if len(req.Password) < backup.MinPasswordLength {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("backup password must be at least %d characters", backup.MinPasswordLength))
		return
	}

	yamlBytes, err := s.mgr.ExportYAML()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var caCertPEM, caKeyPEM []byte
	if s.caMgr != nil {
		caCertPEM, caKeyPEM, err = s.caMgr.ExportBundlePEM()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	cfg := s.mgr.Get()
	encrypted, err := backup.Encrypt(backup.Bundle{
		Hostname:      cfg.System.Hostname,
		ConfigYAML:    string(yamlBytes),
		RootCACertPEM: string(caCertPEM),
		RootCAKeyPEM:  string(caKeyPEM),
	}, req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.events.Record(events.Event{
		Type:     events.CategoryBackup,
		Severity: events.SeverityInfo,
		Action:   "export",
		SrcIP:    clientIP(r),
		User:     "admin",
		Target:   cfg.System.Hostname,
		Message:  "Encrypted appliance backup exported (.gcbak)",
	})

	filename := fmt.Sprintf("gatecontrol-backup-%s.gcbak", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	_, _ = w.Write(encrypted)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Backup   string `json:"backup"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Password == "" || strings.TrimSpace(req.Backup) == "" {
		writeError(w, http.StatusBadRequest, "password and backup payload are required")
		return
	}

	bundle, err := backup.Decrypt([]byte(req.Backup), req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg, err := s.mgr.ImportYAML([]byte(bundle.ConfigYAML))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hasCA := bundle.RootCACertPEM != "" || bundle.RootCAKeyPEM != ""
	if hasCA {
		if err := antivirus.ValidateCABundlePEM([]byte(bundle.RootCACertPEM), []byte(bundle.RootCAKeyPEM)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid Root CA in backup: "+err.Error())
			return
		}
	}

	if err := s.mgr.ApplyPending(cfg, 60*time.Second); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	restoredCA := false
	if hasCA && s.caMgr != nil {
		if err := s.caMgr.ImportBundlePEM([]byte(bundle.RootCACertPEM), []byte(bundle.RootCAKeyPEM)); err != nil {
			writeError(w, http.StatusInternalServerError, "config applied, but failed to restore Root CA: "+err.Error())
			return
		}
		restoredCA = true
	}

	s.events.Record(events.Event{
		Type:     events.CategoryBackup,
		Severity: events.SeverityWarn,
		Action:   "restore",
		SrcIP:    clientIP(r),
		User:     "admin",
		Target:   bundle.Hostname,
		Message:  fmt.Sprintf("Encrypted backup restored via Safe-Apply (CA restored: %v)", restoredCA),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "pending_confirm",
		"config":          s.mgr.Get(),
		"transaction":     s.mgr.TransactionState(),
		"restoredCa":      restoredCA,
		"backupCreatedAt": bundle.CreatedAt,
		"backupHostname":  bundle.Hostname,
	})
}
