package vpn

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"gatecontrol/internal/config"
)

// LintIssue describes a blocking error or non-blocking warning in routing configuration.
type LintIssue struct {
	Severity string `json:"severity"` // error | warning
	Code     string `json:"code"`
	RuleID   string `json:"ruleId,omitempty"`
	RuleName string `json:"ruleName,omitempty"`
	Field    string `json:"field,omitempty"`
	Message  string `json:"message"`
}

// LintResult aggregates validation errors and warnings.
type LintResult struct {
	Valid    bool        `json:"valid"`
	Errors   []LintIssue `json:"errors"`
	Warnings []LintIssue `json:"warnings"`
}

// RouteSimStep records one step of the route evaluation chain.
type RouteSimStep struct {
	Stage    string `json:"stage"` // smart_routing | static_route | default
	RuleID   string `json:"ruleId,omitempty"`
	RuleName string `json:"ruleName,omitempty"`
	Matched  bool   `json:"matched"`
	Detail   string `json:"detail"`
}

// RouteSimResult is the dry-run result of SimulateRoute.
type RouteSimResult struct {
	Target          string         `json:"target"`
	TargetType      string         `json:"targetType"` // ip | domain
	Matched         bool           `json:"matched"`
	MatchedSource   string         `json:"matchedSource"` // smart_routing | static_route | default
	MatchedRuleID   string         `json:"matchedRuleId,omitempty"`
	MatchedRuleName string         `json:"matchedRuleName,omitempty"`
	Action          string         `json:"action"`
	Chain           []RouteSimStep `json:"chain"`
}

type protectedEnv struct {
	loopbackNet *net.IPNet
	lanNets     []*net.IPNet
	vpnIPs      []net.IP
	vpnDomains  []string
	urlGroups   map[string]config.URLGroup
	ipGroups    map[string]config.IPGroup
	vlessByID   map[string]config.VLESSProfile
	vlessByName map[string]config.VLESSProfile
	wgByName    map[string]config.WireGuardInterface
	sysIfaces   map[string]config.InterfaceConfig
}

func buildProtectedEnv(cfg *config.Config) protectedEnv {
	_, loNet, _ := net.ParseCIDR("127.0.0.0/8")
	env := protectedEnv{
		loopbackNet: loNet,
		urlGroups:   make(map[string]config.URLGroup, len(cfg.Definitions.URLGroups)),
		ipGroups:    make(map[string]config.IPGroup, len(cfg.Definitions.IPGroups)),
		vlessByID:   make(map[string]config.VLESSProfile, len(cfg.VPN.VLESSOutbounds)),
		vlessByName: make(map[string]config.VLESSProfile, len(cfg.VPN.VLESSOutbounds)),
		wgByName:    make(map[string]config.WireGuardInterface, len(cfg.VPN.WireGuard.Interfaces)),
		sysIfaces:   make(map[string]config.InterfaceConfig, len(cfg.Interfaces)),
	}
	for _, ug := range cfg.Definitions.URLGroups {
		env.urlGroups[ug.ID] = ug
	}
	for _, ig := range cfg.Definitions.IPGroups {
		env.ipGroups[ig.ID] = ig
	}
	for _, iface := range cfg.Interfaces {
		env.sysIfaces[iface.Name] = iface
		if !iface.Enabled {
			continue
		}
		if (iface.Role == "lan" || iface.Role == "dmz") && iface.Address != "" {
			if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(iface.Address)); err == nil {
				env.lanNets = append(env.lanNets, ipNet)
			}
		}
	}
	for _, v := range cfg.VPN.VLESSOutbounds {
		env.vlessByID[v.ID] = v
		env.vlessByName[strings.ToLower(v.Name)] = v
		addVPNEndpoint(&env, v.Server)
	}
	for _, w := range cfg.VPN.WireGuard.Interfaces {
		env.wgByName[strings.ToLower(w.Name)] = w
		addVPNEndpoint(&env, w.EndpointHost)
		for _, p := range w.Peers {
			if host, _, err := net.SplitHostPort(strings.TrimSpace(p.Endpoint)); err == nil {
				addVPNEndpoint(&env, host)
			} else if p.Endpoint != "" {
				addVPNEndpoint(&env, p.Endpoint)
			}
		}
	}
	return env
}

func addVPNEndpoint(env *protectedEnv, host string) {
	h := strings.TrimSpace(host)
	if h == "" {
		return
	}
	if ip := net.ParseIP(h); ip != nil {
		env.vpnIPs = append(env.vpnIPs, ip)
	} else {
		env.vpnDomains = append(env.vpnDomains, strings.ToLower(h))
	}
}

func (r *LintResult) addError(code, ruleID, ruleName, field, msg string) {
	r.Valid = false
	r.Errors = append(r.Errors, LintIssue{
		Severity: "error",
		Code:     code,
		RuleID:   ruleID,
		RuleName: ruleName,
		Field:    field,
		Message:  msg,
	})
}

func (r *LintResult) addWarning(code, ruleID, ruleName, field, msg string) {
	r.Warnings = append(r.Warnings, LintIssue{
		Severity: "warning",
		Code:     code,
		RuleID:   ruleID,
		RuleName: ruleName,
		Field:    field,
		Message:  msg,
	})
}

// ValidateSmartRoutingRule validates a single Smart Routing rule against cfg.
func ValidateSmartRoutingRule(cfg *config.Config, rule config.SmartRoutingRule) LintResult {
	res := LintResult{Valid: true, Errors: []LintIssue{}, Warnings: []LintIssue{}}
	if cfg == nil {
		res.addError("NIL_CONFIG", rule.ID, rule.Name, "", "configuration is nil")
		return res
	}
	env := buildProtectedEnv(cfg)
	validateSingleSmartRule(cfg, env, rule, &res)
	return res
}

// LintRoutingRules validates all Smart Routing rules and Static Routes, checking syntax, references, loops, and shadowing.
func LintRoutingRules(cfg *config.Config, draftSmartRules []config.SmartRoutingRule, draftStaticRoutes []config.StaticRoute) LintResult {
	res := LintResult{Valid: true, Errors: []LintIssue{}, Warnings: []LintIssue{}}
	if cfg == nil {
		res.addError("NIL_CONFIG", "", "", "", "configuration is nil")
		return res
	}
	smartRules := draftSmartRules
	if smartRules == nil {
		smartRules = cfg.VPN.SmartRouting.Rules
	}
	staticRoutes := draftStaticRoutes
	if staticRoutes == nil {
		staticRoutes = cfg.Routing.StaticRoutes
	}

	env := buildProtectedEnv(cfg)

	for _, r := range smartRules {
		validateSingleSmartRule(cfg, env, r, &res)
	}
	lintSmartRuleConflictsAndShadowing(smartRules, env, &res)

	for _, sr := range staticRoutes {
		validateSingleStaticRoute(env, sr, &res)
	}
	lintStaticRouteConflictsAndShadowing(staticRoutes, &res)

	return res
}

func validateSingleSmartRule(cfg *config.Config, env protectedEnv, r config.SmartRoutingRule, res *LintResult) {
	val := strings.TrimSpace(r.MatchValue)
	switch r.MatchType {
	case "domain_suffix":
		if !isValidDomainPattern(val) {
			res.addError("INVALID_DOMAIN", r.ID, r.Name, "matchValue", fmt.Sprintf("invalid domain suffix %q", r.MatchValue))
		}
	case "domain_keyword":
		if val == "" || strings.ContainsAny(val, " \t\r\n") {
			res.addError("INVALID_KEYWORD", r.ID, r.Name, "matchValue", fmt.Sprintf("invalid domain keyword %q", r.MatchValue))
		}
	case "ip_cidr":
		if normalizeCIDR(val) == "" {
			res.addError("INVALID_CIDR", r.ID, r.Name, "matchValue", fmt.Sprintf("invalid IP or CIDR %q", r.MatchValue))
		}
	case "geoip":
		if !isValidGeoIPCode(val) {
			res.addError("INVALID_GEOIP", r.ID, r.Name, "matchValue", fmt.Sprintf("invalid GeoIP country code %q (expected 2 letters)", r.MatchValue))
		}
	case "url_group":
		if _, ok := env.urlGroups[val]; !ok {
			res.addError("MISSING_URL_GROUP", r.ID, r.Name, "matchValue", fmt.Sprintf("referenced URLGroup %q does not exist", r.MatchValue))
		} else {
			patterns := collectURLGroupPatterns(val, env.urlGroups, map[string]bool{})
			if len(patterns) == 0 {
				res.addWarning("EMPTY_URL_GROUP", r.ID, r.Name, "matchValue", fmt.Sprintf("URLGroup %q has no enabled patterns", r.MatchValue))
			}
		}
	case "ip_group":
		if ig, ok := env.ipGroups[val]; !ok {
			res.addError("MISSING_IP_GROUP", r.ID, r.Name, "matchValue", fmt.Sprintf("referenced IPGroup %q does not exist", r.MatchValue))
		} else if len(ig.CIDRs) == 0 {
			res.addWarning("EMPTY_IP_GROUP", r.ID, r.Name, "matchValue", fmt.Sprintf("IPGroup %q has no CIDRs", r.MatchValue))
		}
	default:
		res.addError("INVALID_MATCH_TYPE", r.ID, r.Name, "matchType", fmt.Sprintf("unsupported matchType %q", r.MatchType))
	}

	// Target reference validation
	target := strings.TrimSpace(r.Target)
	isVPNTarget := false
	switch strings.ToUpper(target) {
	case "":
		res.addError("EMPTY_TARGET", r.ID, r.Name, "target", "routing target cannot be empty")
	case "DIRECT", "REJECT":
	case "PROXY":
		isVPNTarget = true
		hasEnabled := false
		for _, v := range cfg.VPN.VLESSOutbounds {
			if v.Enabled {
				hasEnabled = true
				break
			}
		}
		if !hasEnabled {
			res.addWarning("NO_ENABLED_PROXY", r.ID, r.Name, "target", "target is PROXY but no VLESS-Reality outbound is enabled")
		}
	default:
		if prof, ok := env.vlessByID[target]; ok {
			isVPNTarget = true
			if !prof.Enabled {
				res.addWarning("DISABLED_OUTBOUND", r.ID, r.Name, "target", fmt.Sprintf("referenced VLESS outbound %q is disabled", prof.Name))
			}
		} else if prof, ok := env.vlessByName[strings.ToLower(target)]; ok {
			isVPNTarget = true
			if !prof.Enabled {
				res.addWarning("DISABLED_OUTBOUND", r.ID, r.Name, "target", fmt.Sprintf("referenced VLESS outbound %q is disabled", prof.Name))
			}
		} else {
			wgKey := strings.ToLower(strings.TrimPrefix(target, "wg:"))
			if wg, ok := env.wgByName[wgKey]; ok {
				isVPNTarget = true
				if !wg.Enabled {
					res.addWarning("DISABLED_WG", r.ID, r.Name, "target", fmt.Sprintf("referenced WireGuard interface %q is disabled", wg.Name))
				}
			} else {
				res.addError("UNKNOWN_TARGET", r.ID, r.Name, "target", fmt.Sprintf("unknown routing target %q", r.Target))
			}
		}
	}

	// Loop prevention for VPN targets
	if isVPNTarget {
		checkSmartRuleLoop(env, r, res)
	}
}

func checkSmartRuleLoop(env protectedEnv, r config.SmartRoutingRule, res *LintResult) {
	val := strings.TrimSpace(r.MatchValue)
	checkCIDR := func(cidrStr string) {
		cidr := normalizeCIDR(cidrStr)
		if cidr == "" {
			return
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return
		}
		if cidrsOverlap(ipNet, env.loopbackNet) {
			res.addError("LOOP_LOOPBACK", r.ID, r.Name, "matchValue", fmt.Sprintf("rule routes loopback %s into VPN", cidr))
		}
		for _, lan := range env.lanNets {
			if cidrsOverlap(ipNet, lan) {
				res.addError("LOOP_LOCAL_SUBNET", r.ID, r.Name, "matchValue", fmt.Sprintf("rule overlaps local management subnet %s into VPN", lan.String()))
			}
		}
		for _, vpnIP := range env.vpnIPs {
			if ipNet.Contains(vpnIP) {
				res.addError("LOOP_VPN_SERVER", r.ID, r.Name, "matchValue", fmt.Sprintf("rule routes VPN server IP %s into VPN (routing loop)", vpnIP.String()))
			}
		}
	}

	checkDomain := func(dom string) {
		d := strings.ToLower(strings.TrimSpace(dom))
		d = strings.TrimPrefix(d, "*.")
		if d == "" {
			return
		}
		for _, vpnDom := range env.vpnDomains {
			if vpnDom == d || strings.HasSuffix(vpnDom, "."+d) {
				res.addError("LOOP_VPN_SERVER", r.ID, r.Name, "matchValue", fmt.Sprintf("rule routes VPN server domain %q into VPN (routing loop)", vpnDom))
			}
		}
	}

	switch r.MatchType {
	case "ip_cidr":
		checkCIDR(val)
	case "ip_group":
		if ig, ok := env.ipGroups[val]; ok {
			for _, item := range ig.CIDRs {
				checkCIDR(item)
			}
		}
	case "domain_suffix":
		checkDomain(val)
	case "domain_keyword":
		kw := strings.ToLower(val)
		for _, vpnDom := range env.vpnDomains {
			if kw != "" && strings.Contains(vpnDom, kw) {
				res.addError("LOOP_VPN_SERVER", r.ID, r.Name, "matchValue", fmt.Sprintf("keyword %q matches VPN server domain %q (routing loop)", kw, vpnDom))
			}
		}
	case "url_group":
		for _, pat := range collectURLGroupPatterns(val, env.urlGroups, map[string]bool{}) {
			checkDomain(pat)
		}
	}
}

func lintSmartRuleConflictsAndShadowing(rules []config.SmartRoutingRule, env protectedEnv, res *LintResult) {
	sorted := append([]config.SmartRoutingRule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Order < sorted[j].Order
	})

	type seenEntry struct {
		rule config.SmartRoutingRule
	}
	seen := make(map[string]seenEntry)

	for i, r := range sorted {
		if !r.Enabled {
			continue
		}
		key := strings.ToLower(r.MatchType) + ":" + strings.ToLower(strings.TrimSpace(r.MatchValue))
		if prev, ok := seen[key]; ok {
			res.addWarning("DUPLICATE_RULE", r.ID, r.Name, "matchValue",
				fmt.Sprintf("duplicates earlier rule %q (%s)", prev.rule.Name, key))
		} else {
			seen[key] = seenEntry{rule: r}
		}

		for j := 0; j < i; j++ {
			upper := sorted[j]
			if !upper.Enabled {
				continue
			}
			// Check CIDR overlap / shadowing
			upperCIDRs := expandRuleCIDRs(upper, env)
			lowerCIDRs := expandRuleCIDRs(r, env)
			for _, uc := range upperCIDRs {
				for _, lc := range lowerCIDRs {
					if !cidrsOverlap(uc, lc) {
						continue
					}
					if cidrContainsNet(uc, lc) {
						res.addWarning("SHADOWED_RULE", r.ID, r.Name, "matchValue",
							fmt.Sprintf("CIDR %s is shadowed by upper rule %q (%s)", lc.String(), upper.Name, uc.String()))
					} else if !strings.EqualFold(upper.Target, r.Target) {
						res.addWarning("OVERLAPPING_CIDR", r.ID, r.Name, "matchValue",
							fmt.Sprintf("CIDR %s overlaps with upper rule %q (%s) with different target", lc.String(), upper.Name, uc.String()))
					}
				}
			}

			// Check domain suffix shadowing
			if upper.MatchType == "domain_suffix" && r.MatchType == "domain_suffix" {
				ud := strings.ToLower(strings.TrimSpace(upper.MatchValue))
				ld := strings.ToLower(strings.TrimSpace(r.MatchValue))
				if ud != "" && ld != ud && strings.HasSuffix(ld, "."+ud) {
					res.addWarning("SHADOWED_DOMAIN", r.ID, r.Name, "matchValue",
						fmt.Sprintf("domain %q is shadowed by broader upper rule %q (%s)", ld, upper.Name, ud))
				}
			}
		}
	}
}

func validateSingleStaticRoute(env protectedEnv, sr config.StaticRoute, res *LintResult) {
	_, netCIDR, err := net.ParseCIDR(strings.TrimSpace(sr.Network))
	if err != nil {
		res.addError("INVALID_NETWORK", sr.ID, sr.Name, "network", fmt.Sprintf("invalid network CIDR %q", sr.Network))
	}
	gw := strings.TrimSpace(sr.Gateway)
	if gw != "" && net.ParseIP(gw) == nil {
		res.addError("INVALID_GATEWAY", sr.ID, sr.Name, "gateway", fmt.Sprintf("invalid gateway IP %q", sr.Gateway))
	}
	if sr.Metric < 0 {
		res.addError("INVALID_METRIC", sr.ID, sr.Name, "metric", "metric cannot be negative")
	}
	iface := strings.TrimSpace(sr.Interface)
	if gw == "" && iface == "" {
		res.addWarning("MISSING_NEXTHOP", sr.ID, sr.Name, "gateway", "neither gateway nor interface is specified")
	}
	isWG := false
	if iface != "" {
		_, inSys := env.sysIfaces[iface]
		_, inWG := env.wgByName[strings.ToLower(iface)]
		isWG = inWG
		if !inSys && !inWG {
			res.addWarning("UNKNOWN_INTERFACE", sr.ID, sr.Name, "interface", fmt.Sprintf("interface %q not found in configured interfaces", iface))
		}
	}
	if isWG && netCIDR != nil {
		if cidrsOverlap(netCIDR, env.loopbackNet) {
			res.addError("LOOP_LOOPBACK", sr.ID, sr.Name, "network", fmt.Sprintf("static route via WireGuard overlaps loopback %s", netCIDR.String()))
		}
		for _, vpnIP := range env.vpnIPs {
			if netCIDR.Contains(vpnIP) {
				res.addError("LOOP_VPN_SERVER", sr.ID, sr.Name, "network", fmt.Sprintf("static route via WireGuard includes VPN server IP %s (routing loop)", vpnIP.String()))
			}
		}
	}
}

func lintStaticRouteConflictsAndShadowing(routes []config.StaticRoute, res *LintResult) {
	for i := 0; i < len(routes); i++ {
		if !routes[i].Enabled {
			continue
		}
		_, netA, errA := net.ParseCIDR(strings.TrimSpace(routes[i].Network))
		if errA != nil {
			continue
		}
		for j := i + 1; j < len(routes); j++ {
			if !routes[j].Enabled {
				continue
			}
			_, netB, errB := net.ParseCIDR(strings.TrimSpace(routes[j].Network))
			if errB != nil {
				continue
			}
			if netA.String() == netB.String() {
				if routes[i].Gateway != routes[j].Gateway || routes[i].Interface != routes[j].Interface {
					res.addWarning("CONFLICTING_STATIC_ROUTE", routes[j].ID, routes[j].Name, "network",
						fmt.Sprintf("same network %s as %q with different gateway/interface", netB.String(), routes[i].Name))
				} else {
					res.addWarning("DUPLICATE_STATIC_ROUTE", routes[j].ID, routes[j].Name, "network",
						fmt.Sprintf("duplicate network %s of %q", netB.String(), routes[i].Name))
				}
			} else if cidrsOverlap(netA, netB) && routes[i].Gateway != routes[j].Gateway {
				res.addWarning("OVERLAPPING_STATIC_ROUTE", routes[j].ID, routes[j].Name, "network",
					fmt.Sprintf("network %s overlaps %q (%s)", netB.String(), routes[i].Name, netA.String()))
			}
		}
	}
}

// SimulateRoute performs a dry-run evaluation for an IP or domain against Smart Routing and Static Routes.
func SimulateRoute(cfg *config.Config, target string, draftSmartRules []config.SmartRoutingRule, draftStaticRoutes []config.StaticRoute) RouteSimResult {
	t := strings.TrimSpace(target)
	res := RouteSimResult{
		Target: t,
		Chain:  []RouteSimStep{},
	}
	if cfg == nil || t == "" {
		res.TargetType = "domain"
		res.MatchedSource = "default"
		res.Action = "DIRECT"
		return res
	}

	ip := net.ParseIP(t)
	if ip != nil {
		res.TargetType = "ip"
	} else {
		res.TargetType = "domain"
	}

	smartRules := draftSmartRules
	if smartRules == nil {
		smartRules = cfg.VPN.SmartRouting.Rules
	}
	staticRoutes := draftStaticRoutes
	if staticRoutes == nil {
		staticRoutes = cfg.Routing.StaticRoutes
	}

	env := buildProtectedEnv(cfg)
	vlessNames := make(map[string]string, len(cfg.VPN.VLESSOutbounds))
	for _, v := range cfg.VPN.VLESSOutbounds {
		vlessNames[v.ID] = v.Name
	}

	sorted := append([]config.SmartRoutingRule(nil), smartRules...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Order < sorted[j].Order
	})

	for _, r := range sorted {
		if !r.Enabled {
			continue
		}
		matched, detail := evalSmartRuleMatch(r, t, ip, env)
		res.Chain = append(res.Chain, RouteSimStep{
			Stage:    "smart_routing",
			RuleID:   r.ID,
			RuleName: r.Name,
			Matched:  matched,
			Detail:   detail,
		})
		if matched {
			res.Matched = true
			res.MatchedSource = "smart_routing"
			res.MatchedRuleID = r.ID
			res.MatchedRuleName = r.Name
			res.Action = resolveMihomoTarget(r.Target, vlessNames)
			return res
		}
	}

	// Evaluate static routes for IP targets using longest-prefix match
	if ip != nil {
		var bestRoute *config.StaticRoute
		bestPrefix := -1
		for idx := range staticRoutes {
			sr := staticRoutes[idx]
			if !sr.Enabled {
				continue
			}
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(sr.Network))
			if err != nil {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			matched := ipNet.Contains(ip)
			res.Chain = append(res.Chain, RouteSimStep{
				Stage:    "static_route",
				RuleID:   sr.ID,
				RuleName: sr.Name,
				Matched:  matched,
				Detail:   fmt.Sprintf("%s via %s dev %s (metric %d)", sr.Network, sr.Gateway, sr.Interface, sr.Metric),
			})
			if matched && (ones > bestPrefix || (ones == bestPrefix && bestRoute != nil && sr.Metric < bestRoute.Metric)) {
				bestPrefix = ones
				cp := sr
				bestRoute = &cp
			}
		}
		if bestRoute != nil {
			res.Matched = true
			res.MatchedSource = "static_route"
			res.MatchedRuleID = bestRoute.ID
			res.MatchedRuleName = bestRoute.Name
			gw := bestRoute.Gateway
			if gw == "" {
				gw = "direct"
			}
			res.Action = fmt.Sprintf("static:%s@%s", gw, bestRoute.Interface)
			return res
		}
	}

	defOut := cfg.VPN.SmartRouting.DefaultOutbound
	if defOut == "" {
		defOut = "DIRECT"
	}
	res.MatchedSource = "default"
	res.Action = resolveMihomoTarget(defOut, vlessNames)
	res.Chain = append(res.Chain, RouteSimStep{
		Stage:   "default",
		Matched: true,
		Detail:  "fallback to default outbound " + res.Action,
	})
	return res
}

func evalSmartRuleMatch(r config.SmartRoutingRule, target string, ip net.IP, env protectedEnv) (bool, string) {
	val := strings.TrimSpace(r.MatchValue)
	switch r.MatchType {
	case "domain_suffix":
		if ip != nil {
			return false, "target is IP; domain_suffix skipped"
		}
		dom := strings.ToLower(target)
		suf := strings.ToLower(strings.TrimPrefix(val, "*."))
		ok := dom == suf || strings.HasSuffix(dom, "."+suf)
		return ok, fmt.Sprintf("domain_suffix %q", val)
	case "domain_keyword":
		if ip != nil {
			return false, "target is IP; domain_keyword skipped"
		}
		ok := val != "" && strings.Contains(strings.ToLower(target), strings.ToLower(val))
		return ok, fmt.Sprintf("domain_keyword %q", val)
	case "url_group":
		if ip != nil {
			return false, "target is IP; url_group skipped"
		}
		dom := strings.ToLower(target)
		for _, pat := range collectURLGroupPatterns(val, env.urlGroups, map[string]bool{}) {
			if matchURLPattern(dom, pat) {
				return true, fmt.Sprintf("url_group %q matched %q", val, pat)
			}
		}
		return false, fmt.Sprintf("url_group %q no match", val)
	case "ip_cidr":
		if ip == nil {
			return false, "target is domain; ip_cidr skipped"
		}
		cidr := normalizeCIDR(val)
		if _, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet.Contains(ip) {
			return true, fmt.Sprintf("ip_cidr %s", cidr)
		}
		return false, fmt.Sprintf("ip_cidr %q no match", val)
	case "ip_group":
		if ip == nil {
			return false, "target is domain; ip_group skipped"
		}
		if ig, ok := env.ipGroups[val]; ok {
			for _, item := range ig.CIDRs {
				if matchIPOrRange(ip, item) {
					return true, fmt.Sprintf("ip_group %q matched %q", val, item)
				}
			}
		}
		return false, fmt.Sprintf("ip_group %q no match", val)
	case "geoip":
		return false, fmt.Sprintf("geoip:%s evaluated at runtime by mihomo", strings.ToUpper(val))
	default:
		return false, "unknown matchType"
	}
}

func matchURLPattern(dom, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimPrefix(p, "https://")
	p = strings.TrimPrefix(p, "http://")
	if idx := strings.Index(p, "/"); idx > 0 {
		p = p[:idx]
	}
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suf := strings.TrimPrefix(p, "*.")
		return dom == suf || strings.HasSuffix(dom, "."+suf)
	}
	if strings.Contains(p, "*") {
		clean := strings.Trim(strings.ReplaceAll(p, "*", ""), "./")
		return clean != "" && strings.Contains(dom, clean)
	}
	return dom == p
}

func matchIPOrRange(ip net.IP, item string) bool {
	v := strings.TrimSpace(item)
	if strings.Contains(v, "-") {
		parts := strings.SplitN(v, "-", 2)
		start := net.ParseIP(strings.TrimSpace(parts[0])).To4()
		end := net.ParseIP(strings.TrimSpace(parts[1])).To4()
		ip4 := ip.To4()
		if start == nil || end == nil || ip4 == nil {
			return false
		}
		return bytesCompare(ip4, start) >= 0 && bytesCompare(ip4, end) <= 0
	}
	cidr := normalizeCIDR(v)
	if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
		return ipNet.Contains(ip)
	}
	return false
}

func bytesCompare(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func expandRuleCIDRs(r config.SmartRoutingRule, env protectedEnv) []*net.IPNet {
	var out []*net.IPNet
	switch r.MatchType {
	case "ip_cidr":
		if c := normalizeCIDR(r.MatchValue); c != "" {
			if _, ipNet, err := net.ParseCIDR(c); err == nil {
				out = append(out, ipNet)
			}
		}
	case "ip_group":
		if ig, ok := env.ipGroups[strings.TrimSpace(r.MatchValue)]; ok {
			for _, item := range ig.CIDRs {
				if c := normalizeCIDR(item); c != "" {
					if _, ipNet, err := net.ParseCIDR(c); err == nil {
						out = append(out, ipNet)
					}
				}
			}
		}
	}
	return out
}

func cidrsOverlap(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func cidrContainsNet(parent, child *net.IPNet) bool {
	if parent == nil || child == nil {
		return false
	}
	pOnes, pBits := parent.Mask.Size()
	cOnes, cBits := child.Mask.Size()
	return pBits == cBits && pOnes <= cOnes && parent.Contains(child.IP)
}

func isValidDomainPattern(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t\r\n/\\") {
		return false
	}
	clean := strings.TrimPrefix(s, "*.")
	if clean == "" || strings.HasPrefix(clean, ".") || strings.HasSuffix(clean, ".") {
		return false
	}
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func isValidGeoIPCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}
