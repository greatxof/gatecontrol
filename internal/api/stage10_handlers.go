package api

import (
	"encoding/json"
	"net/http"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/proxy"
)

func (s *Server) handleContentFilterTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL           string               `json:"url"`
		Host          string               `json:"host"`
		User          string               `json:"user"`
		Groups        []string             `json:"groups"`
		MIME          string               `json:"mime"`
		Day           string               `json:"day"`
		Time          string               `json:"time"`
		ContentFilter *config.ContentFilterConfig `json:"contentFilter,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := s.mgr.Get().Clone()
	if body.ContentFilter != nil {
		cfg.ContentFilter = *body.ContentFilter
	}
	dec := proxy.EvaluateContentFilter(cfg, proxy.ContentFilterInput{
		URL:    body.URL,
		Host:   body.Host,
		User:   body.User,
		Groups: body.Groups,
		MIME:   body.MIME,
		Day:    body.Day,
		Time:   body.Time,
	}, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{
		"decision": dec,
	})
}

func (s *Server) handleProxyStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()

	var tpStats proxy.Stats
	if s.transparentProxy != nil {
		tpStats = s.transparentProxy.Stats()
	}

	var rpStatus proxy.ReverseProxyStatus
	if s.reverseProxy != nil {
		rpStatus = s.reverseProxy.Status()
	} else {
		rpStatus = proxy.ReverseProxyStatus{
			Enabled:   cfg.ReverseProxy.Enabled,
			HTTPPort:  cfg.ReverseProxy.HTTPPort,
			HTTPSPort: cfg.ReverseProxy.HTTPSPort,
		}
		for _, rule := range cfg.ReverseProxy.Rules {
			if rule.Enabled {
				rpStatus.ActiveRules++
			}
		}
	}

	var epStatus proxy.ExplicitProxyStatus
	if s.explicitProxy != nil {
		epStatus = s.explicitProxy.Status()
	} else {
		epStatus = proxy.ExplicitProxyStatus{
			Enabled:       cfg.ExplicitProxy.Enabled,
			ListenPort:    cfg.ExplicitProxy.ListenPort,
			RequireAuth:   cfg.ExplicitProxy.RequireAuth,
			AllowedIfaces: append([]string(nil), cfg.ExplicitProxy.AllowedInterfaces...),
		}
	}

	httpPort := cfg.Antivirus.ProxyHTTPPort
	if httpPort <= 0 {
		httpPort = 18080
	}
	httpsPort := cfg.Antivirus.ProxyHTTPSPort
	if httpsPort <= 0 {
		httpsPort = 18081
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"transparent": map[string]any{
			"enabled":       cfg.Antivirus.ClamAVEnabled || cfg.ContentFilter.Enabled,
			"httpPort":      httpPort,
			"httpsPort":     httpsPort,
			"sslMitm":       cfg.Antivirus.SSLInspectionEnabled,
			"contentFilter": cfg.ContentFilter.Enabled,
			"stats":         tpStats,
		},
		"reverseProxy":  rpStatus,
		"explicitProxy": epStatus,
	})
}
