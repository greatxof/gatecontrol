package vpn

import (
	"net/http"
	"strings"
	"testing"

	"gatecontrol/internal/config"
)

func hasIssueCode(issues []LintIssue, code string) bool {
	for _, it := range issues {
		if it.Code == code {
			return true
		}
	}
	return false
}

func TestValidateSmartRoutingRuleAndLint(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.VPN.VLESSOutbounds = []config.VLESSProfile{
		{
			ID:        "vless_1",
			Name:      "DE-Node",
			Enabled:   true,
			Server:    "203.0.113.10",
			Port:      443,
			UUID:      "550e8400-e29b-41d4-a716-446655440000",
			SNI:       "www.microsoft.com",
			PublicKey: "pbk_1",
		},
		{
			ID:        "vless_off",
			Name:      "DisabledNode",
			Enabled:   false,
			Server:    "vpn.example.org",
			Port:      443,
			UUID:      "550e8400-e29b-41d4-a716-446655440001",
			SNI:       "www.microsoft.com",
			PublicKey: "pbk_2",
		},
	}
	cfg.VPN.WireGuard.Interfaces = []config.WireGuardInterface{
		{
			ID:           "wg_0",
			Name:         "wg0",
			Enabled:      true,
			ListenPort:   51820,
			Address:      "10.8.0.1/24",
			EndpointHost: "wg.company.net",
		},
	}
	cfg.Definitions.URLGroups = append(cfg.Definitions.URLGroups, config.URLGroup{
		ID:      "ug_empty",
		Name:    "EmptyUG",
		Entries: []config.URLGroupEntry{},
	})

	// 1. Valid rule
	okRes := ValidateSmartRoutingRule(cfg, config.SmartRoutingRule{
		ID: "r_ok", Name: "GitHub", Enabled: true, Order: 1,
		MatchType: "domain_suffix", MatchValue: "github.com", Target: "PROXY",
	})
	if !okRes.Valid || len(okRes.Errors) != 0 {
		t.Fatalf("expected valid rule, got %+v", okRes)
	}

	// 2. Syntax errors
	for _, tc := range []struct {
		rule config.SmartRoutingRule
		code string
	}{
		{config.SmartRoutingRule{ID: "s1", MatchType: "domain_suffix", MatchValue: "bad domain/!", Target: "DIRECT"}, "INVALID_DOMAIN"},
		{config.SmartRoutingRule{ID: "s2", MatchType: "domain_keyword", MatchValue: "two words", Target: "DIRECT"}, "INVALID_KEYWORD"},
		{config.SmartRoutingRule{ID: "s3", MatchType: "ip_cidr", MatchValue: "999.999.1.1", Target: "DIRECT"}, "INVALID_CIDR"},
		{config.SmartRoutingRule{ID: "s4", MatchType: "geoip", MatchValue: "RUS", Target: "DIRECT"}, "INVALID_GEOIP"},
		{config.SmartRoutingRule{ID: "s5", MatchType: "url_group", MatchValue: "nonexistent", Target: "DIRECT"}, "MISSING_URL_GROUP"},
		{config.SmartRoutingRule{ID: "s6", MatchType: "ip_group", MatchValue: "nonexistent", Target: "DIRECT"}, "MISSING_IP_GROUP"},
		{config.SmartRoutingRule{ID: "s7", MatchType: "domain_suffix", MatchValue: "ok.com", Target: "UNKNOWN_TARGET"}, "UNKNOWN_TARGET"},
	} {
		res := ValidateSmartRoutingRule(cfg, tc.rule)
		if res.Valid || !hasIssueCode(res.Errors, tc.code) {
			t.Fatalf("expected error %s for %+v, got %+v", tc.code, tc.rule, res)
		}
	}

	// 3. Warnings: empty URLGroup & disabled outbound
	wRes := ValidateSmartRoutingRule(cfg, config.SmartRoutingRule{
		ID: "w1", MatchType: "url_group", MatchValue: "ug_empty", Target: "vless_off",
	})
	if !wRes.Valid || !hasIssueCode(wRes.Warnings, "EMPTY_URL_GROUP") || !hasIssueCode(wRes.Warnings, "DISABLED_OUTBOUND") {
		t.Fatalf("expected EMPTY_URL_GROUP + DISABLED_OUTBOUND warnings, got %+v", wRes)
	}

	// 4. Loop detection: VPN server IP, VPN server domain, loopback, LAN subnet
	for _, tc := range []struct {
		rule config.SmartRoutingRule
		code string
	}{
		{config.SmartRoutingRule{ID: "l1", MatchType: "ip_cidr", MatchValue: "203.0.113.10/32", Target: "PROXY"}, "LOOP_VPN_SERVER"},
		{config.SmartRoutingRule{ID: "l2", MatchType: "domain_suffix", MatchValue: "company.net", Target: "wg:wg0"}, "LOOP_VPN_SERVER"},
		{config.SmartRoutingRule{ID: "l3", MatchType: "ip_cidr", MatchValue: "127.0.0.0/8", Target: "PROXY"}, "LOOP_LOOPBACK"},
		{config.SmartRoutingRule{ID: "l4", MatchType: "ip_cidr", MatchValue: "192.168.10.0/24", Target: "PROXY"}, "LOOP_LOCAL_SUBNET"},
	} {
		res := ValidateSmartRoutingRule(cfg, tc.rule)
		if res.Valid || !hasIssueCode(res.Errors, tc.code) {
			t.Fatalf("expected loop error %s, got %+v", tc.code, res)
		}
	}

	// 5. Shadowing, duplicates, overlaps & static routes
	lint := LintRoutingRules(cfg, []config.SmartRoutingRule{
		{ID: "r1", Name: "All", Enabled: true, Order: 1, MatchType: "ip_cidr", MatchValue: "10.0.0.0/8", Target: "DIRECT"},
		{ID: "r2", Name: "Sub", Enabled: true, Order: 2, MatchType: "ip_cidr", MatchValue: "10.1.0.0/16", Target: "PROXY"},
		{ID: "r3", Name: "DomBroad", Enabled: true, Order: 3, MatchType: "domain_suffix", MatchValue: "example.com", Target: "PROXY"},
		{ID: "r4", Name: "DomNarrow", Enabled: true, Order: 4, MatchType: "domain_suffix", MatchValue: "sub.example.com", Target: "DIRECT"},
		{ID: "r5", Name: "Dup", Enabled: true, Order: 5, MatchType: "domain_suffix", MatchValue: "example.com", Target: "PROXY"},
	}, []config.StaticRoute{
		{ID: "st1", Name: "Branch1", Enabled: true, Network: "172.20.0.0/16", Gateway: "192.168.10.250", Interface: "eth1", Metric: 10},
		{ID: "st2", Name: "Branch2", Enabled: true, Network: "172.20.0.0/16", Gateway: "192.168.10.251", Interface: "eth1", Metric: 20},
		{ID: "st3", Name: "WGLoop", Enabled: true, Network: "203.0.113.0/24", Interface: "wg0", Metric: 10},
		{ID: "st4", Name: "BadIf", Enabled: true, Network: "172.25.0.0/16", Interface: "eth99", Metric: 5},
	})
	if lint.Valid || !hasIssueCode(lint.Errors, "LOOP_VPN_SERVER") {
		t.Fatalf("expected static route WG loop error, got %+v", lint)
	}
	for _, wCode := range []string{"SHADOWED_RULE", "SHADOWED_DOMAIN", "DUPLICATE_RULE", "CONFLICTING_STATIC_ROUTE", "UNKNOWN_INTERFACE"} {
		if !hasIssueCode(lint.Warnings, wCode) {
			t.Fatalf("expected warning %s in %+v", wCode, lint.Warnings)
		}
	}
	_ = http.StatusOK
}

func TestSimulateRoute(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.VPN.VLESSOutbounds = []config.VLESSProfile{
		{ID: "vless_1", Name: "DE-Node", Enabled: true, Server: "203.0.113.10", Port: 443, UUID: "u", SNI: "s", PublicKey: "p"},
	}
	cfg.Definitions.URLGroups = append(cfg.Definitions.URLGroups, config.URLGroup{
		ID:      "ug_ai",
		Name:    "AI",
		Entries: []config.URLGroupEntry{{Pattern: "*.openai.com", Enabled: true}},
	})
	cfg.Definitions.IPGroups = append(cfg.Definitions.IPGroups, config.IPGroup{
		ID:    "ig_range",
		Name:  "Range",
		CIDRs: []string{"192.168.50.10-192.168.50.20"},
	})

	smartRules := []config.SmartRoutingRule{
		{ID: "r1", Name: "AI", Enabled: true, Order: 1, MatchType: "url_group", MatchValue: "ug_ai", Target: "vless_1"},
		{ID: "r2", Name: "LocalRange", Enabled: true, Order: 2, MatchType: "ip_group", MatchValue: "ig_range", Target: "DIRECT"},
		{ID: "r3", Name: "GitHub", Enabled: true, Order: 3, MatchType: "domain_suffix", MatchValue: "github.com", Target: "PROXY"},
	}
	staticRoutes := []config.StaticRoute{
		{ID: "sr_wide", Name: "Wide", Enabled: true, Network: "10.0.0.0/8", Gateway: "192.168.10.200", Interface: "eth1", Metric: 5},
		{ID: "sr_narrow", Name: "Narrow", Enabled: true, Network: "10.10.0.0/24", Interface: "wg0", Metric: 20},
	}

	r1 := SimulateRoute(cfg, "api.openai.com", smartRules, staticRoutes)
	if !r1.Matched || r1.MatchedSource != "smart_routing" || r1.Action != "DE-Node" {
		t.Fatalf("expected DE-Node for api.openai.com, got %+v", r1)
	}

	r2 := SimulateRoute(cfg, "192.168.50.15", smartRules, staticRoutes)
	if !r2.Matched || r2.Action != "DIRECT" {
		t.Fatalf("expected DIRECT for 192.168.50.15, got %+v", r2)
	}

	r3 := SimulateRoute(cfg, "10.10.0.5", smartRules, staticRoutes)
	if !r3.Matched || r3.MatchedSource != "static_route" || !strings.Contains(r3.Action, "wg0") {
		t.Fatalf("expected longest-prefix match wg0 for 10.10.0.5, got %+v", r3)
	}

	r4 := SimulateRoute(cfg, "unknown.example.org", smartRules, staticRoutes)
	if r4.Matched || r4.MatchedSource != "default" || r4.Action != "DIRECT" {
		t.Fatalf("expected default DIRECT fallback, got %+v", r4)
	}

	// Additional coverage: domain_keyword, ip_cidr, geoip, url_group exact/keyword, static route errors
	extraRules := []config.SmartRoutingRule{
		{ID: "ek1", Name: "KW", Enabled: true, Order: 1, MatchType: "domain_keyword", MatchValue: "tracker", Target: "REJECT"},
		{ID: "eg1", Name: "Geo", Enabled: true, Order: 2, MatchType: "geoip", MatchValue: "RU", Target: "DIRECT"},
		{ID: "ec1", Name: "CIDR", Enabled: true, Order: 3, MatchType: "ip_cidr", MatchValue: "8.8.8.0/24", Target: "PROXY"},
	}
	if r5 := SimulateRoute(cfg, "ads.tracker.net", extraRules, nil); !r5.Matched || r5.Action != "REJECT" {
		t.Fatalf("expected REJECT for tracker keyword, got %+v", r5)
	}
	if r6 := SimulateRoute(cfg, "8.8.8.8", extraRules, nil); !r6.Matched || r6.Action != "PROXY" {
		t.Fatalf("expected PROXY for 8.8.8.8, got %+v", r6)
	}
	if !matchURLPattern("app.example.com", "https://app.example.com/v1") || !matchURLPattern("my-chat-app.com", "*chat*") {
		t.Fatal("expected matchURLPattern exact and wildcard keyword matches")
	}

	// Loop via domain_keyword and url_group
	cfg.VPN.WireGuard.Interfaces = []config.WireGuardInterface{
		{ID: "wg0", Name: "wg0", Enabled: true, ListenPort: 51820, Address: "10.8.0.1/24", EndpointHost: "wg.company.net"},
	}
	cfg.Definitions.URLGroups = append(cfg.Definitions.URLGroups, config.URLGroup{
		ID: "ug_loop", Name: "Loop", Entries: []config.URLGroupEntry{{Pattern: "*.company.net", Enabled: true}},
	})
	if res := ValidateSmartRoutingRule(cfg, config.SmartRoutingRule{ID: "lk", MatchType: "domain_keyword", MatchValue: "company", Target: "PROXY"}); res.Valid {
		t.Fatal("expected domain_keyword loop error")
	}
	if res := ValidateSmartRoutingRule(cfg, config.SmartRoutingRule{ID: "lu", MatchType: "url_group", MatchValue: "ug_loop", Target: "PROXY"}); res.Valid {
		t.Fatal("expected url_group loop error")
	}
	if res := LintRoutingRules(cfg, []config.SmartRoutingRule{}, []config.StaticRoute{
		{ID: "bad1", Name: "Bad", Enabled: true, Network: "bad-cidr", Gateway: "bad-gw", Metric: -1},
		{ID: "bad2", Name: "NoNH", Enabled: true, Network: "10.99.0.0/24", Metric: 1},
	}); res.Valid || !hasIssueCode(res.Errors, "INVALID_NETWORK") || !hasIssueCode(res.Errors, "INVALID_GATEWAY") || !hasIssueCode(res.Errors, "INVALID_METRIC") || !hasIssueCode(res.Warnings, "MISSING_NEXTHOP") {
		t.Fatalf("expected static route syntax errors & warning, got %+v", res)
	}
}
