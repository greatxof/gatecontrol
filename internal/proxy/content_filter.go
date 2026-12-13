package proxy

import (
	"fmt"
	"html"
	"io"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"gatecontrol/internal/appcontrol"
	"gatecontrol/internal/config"
)

// ContentFilterSink receives content filter events (deny / log_only) outside proxy locks.
type ContentFilterSink func(srcIP, user, target, action, ruleName, reason string)

// ContentFilterInput describes a request/response tuple evaluated against ContentFilter rules.
type ContentFilterInput struct {
	URL    string   `json:"url"`
	Host   string   `json:"host,omitempty"`
	User   string   `json:"user,omitempty"`
	Groups []string `json:"groups,omitempty"`
	MIME   string   `json:"mime,omitempty"`
	SrcIP  string   `json:"srcIp,omitempty"`
	Day    string   `json:"day,omitempty"`  // mon..sun
	Time   string   `json:"time,omitempty"` // HH:MM
}

// ContentFilterDecision reports the evaluation outcome for a ContentFilter check.
type ContentFilterDecision struct {
	Allowed      bool   `json:"allowed"`
	Matched      bool   `json:"matched"`
	RuleID       string `json:"ruleId,omitempty"`
	RuleName     string `json:"ruleName,omitempty"`
	Action       string `json:"action"` // allow | deny | log_only
	Reason       string `json:"reason"`
	RedirectURL  string `json:"redirectUrl,omitempty"`
	BlockMessage string `json:"blockMessage,omitempty"`
}

// EvaluateContentFilter evaluates cfg.ContentFilter.Rules top-down (sorted by Order).
func EvaluateContentFilter(cfg *config.Config, in ContentFilterInput, now time.Time) ContentFilterDecision {
	if cfg == nil || !cfg.ContentFilter.Enabled {
		return ContentFilterDecision{
			Allowed: true,
			Action:  "allow",
			Reason:  "Content filter disabled",
		}
	}

	host, reqPath, fullURL, ext := normalizeCFTarget(in.URL, in.Host)
	mimeType := normalizeMIME(in.MIME)
	userGroups := resolveCFUserGroups(cfg, in.User, in.Groups)

	urlGroupMap := make(map[string]config.URLGroup, len(cfg.Definitions.URLGroups)*2)
	for _, ug := range cfg.Definitions.URLGroups {
		urlGroupMap[strings.ToLower(strings.TrimSpace(ug.ID))] = ug
		urlGroupMap[strings.ToLower(strings.TrimSpace(ug.Name))] = ug
	}
	timeMap := make(map[string]config.TimeInterval, len(cfg.Definitions.TimeIntervals))
	for _, ti := range cfg.Definitions.TimeIntervals {
		timeMap[strings.TrimSpace(ti.ID)] = ti
	}
	appDomains := buildAppDomainMap()

	rules := append([]config.ContentFilterRule(nil), cfg.ContentFilter.Rules...)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Order < rules[j].Order
	})

	if now.IsZero() {
		now = time.Now()
	}
	day := strings.TrimSpace(in.Day)
	hhmm := strings.TrimSpace(in.Time)
	if day == "" {
		day = weekdayShort(now.Weekday())
	}
	if hhmm == "" {
		hhmm = now.Format("15:04")
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.TimeIntervalID != "" {
			if ti, ok := timeMap[strings.TrimSpace(r.TimeIntervalID)]; ok {
				if !matchesCFTimeInterval(ti, day, hhmm) {
					continue
				}
			}
		}
		if !matchesCFSources(r, in.User, userGroups) {
			continue
		}
		matched, reason := matchesCFRuleTarget(r, host, reqPath, fullURL, ext, mimeType, urlGroupMap, appDomains)
		if !matched {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "" {
			action = "deny"
		}
		return ContentFilterDecision{
			Allowed:      action != "deny",
			Matched:      true,
			RuleID:       r.ID,
			RuleName:     r.Name,
			Action:       action,
			Reason:       reason,
			RedirectURL:  strings.TrimSpace(r.RedirectURL),
			BlockMessage: strings.TrimSpace(r.BlockMessage),
		}
	}

	return ContentFilterDecision{
		Allowed: true,
		Matched: false,
		Action:  "allow",
		Reason:  "No content filter rule matched",
	}
}

func normalizeCFTarget(rawURL, rawHost string) (host, reqPath, fullURL, ext string) {
	uStr := strings.TrimSpace(rawURL)
	h := strings.ToLower(stripPort(strings.TrimSpace(rawHost)))

	if uStr == "" && h != "" {
		uStr = "https://" + h + "/"
	} else if uStr != "" && !strings.Contains(uStr, "://") {
		if strings.HasPrefix(uStr, "/") {
			if h != "" {
				uStr = "https://" + h + uStr
			} else {
				uStr = "https://localhost" + uStr
			}
		} else {
			uStr = "https://" + uStr
		}
	}

	if uStr != "" {
		if parsed, err := url.Parse(uStr); err == nil {
			if parsed.Hostname() != "" {
				h = strings.ToLower(parsed.Hostname())
			}
			reqPath = parsed.Path
			if reqPath == "" {
				reqPath = "/"
			}
			if parsed.RawQuery != "" {
				fullURL = h + reqPath + "?" + parsed.RawQuery
			} else {
				fullURL = h + reqPath
			}
		}
	}
	if fullURL == "" {
		fullURL = h + "/"
	}
	if reqPath == "" {
		reqPath = "/"
	}
	ext = strings.ToLower(path.Ext(reqPath))
	return h, reqPath, fullURL, ext
}

func normalizeMIME(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(v, ";"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return v
}

func resolveCFUserGroups(cfg *config.Config, user string, explicitGroups []string) map[string]bool {
	out := make(map[string]bool)
	addGroup := func(ref string) {
		key := strings.ToLower(strings.TrimSpace(ref))
		if key == "" {
			return
		}
		out[key] = true
		for _, g := range cfg.Groups {
			if strings.ToLower(strings.TrimSpace(g.ID)) == key || strings.ToLower(strings.TrimSpace(g.Name)) == key {
				out[strings.ToLower(strings.TrimSpace(g.ID))] = true
				out[strings.ToLower(strings.TrimSpace(g.Name))] = true
			}
		}
	}
	for _, g := range explicitGroups {
		addGroup(g)
	}
	uTrim := strings.ToLower(strings.TrimSpace(user))
	if uTrim != "" {
		for _, u := range cfg.Users {
			if strings.ToLower(strings.TrimSpace(u.Username)) == uTrim || strings.ToLower(strings.TrimSpace(u.ID)) == uTrim {
				for _, gid := range u.Groups {
					addGroup(gid)
				}
			}
		}
	}
	return out
}

func matchesCFSources(r config.ContentFilterRule, user string, userGroups map[string]bool) bool {
	if len(r.SourceGroups) == 0 && len(r.Users) == 0 {
		return true
	}
	uNorm := strings.ToLower(strings.TrimSpace(user))
	for _, u := range r.Users {
		if uNorm != "" && strings.ToLower(strings.TrimSpace(u)) == uNorm {
			return true
		}
	}
	for _, g := range r.SourceGroups {
		if userGroups[strings.ToLower(strings.TrimSpace(g))] {
			return true
		}
	}
	return false
}

func matchesCFRuleTarget(
	r config.ContentFilterRule,
	host, reqPath, fullURL, ext, mimeType string,
	urlGroupMap map[string]config.URLGroup,
	appDomains map[string][]string,
) (bool, string) {
	hasCriteria := len(r.URLGroupIDs) > 0 || len(r.URLPatterns) > 0 || len(r.AppIDs) > 0 ||
		len(r.BlockedMIMEs) > 0 || len(r.BlockedExtensions) > 0
	if !hasCriteria {
		return true, "Matched rule (all URLs): " + r.Name
	}

	for _, ugID := range r.URLGroupIDs {
		patterns := expandURLGroupPatterns(ugID, urlGroupMap, make(map[string]bool))
		for _, pat := range patterns {
			if matchWildcardURL(pat, host, reqPath, fullURL) {
				return true, fmt.Sprintf("URL matched group %s (%s)", ugID, pat)
			}
		}
	}

	for _, pat := range r.URLPatterns {
		if matchWildcardURL(pat, host, reqPath, fullURL) {
			return true, fmt.Sprintf("URL matched pattern %s", pat)
		}
	}

	for _, appID := range r.AppIDs {
		domains := appDomains[strings.ToLower(strings.TrimSpace(appID))]
		for _, d := range domains {
			if matchDomainSuffix(host, d) {
				return true, fmt.Sprintf("Matched application %s (%s)", appID, d)
			}
		}
	}

	if mimeType != "" {
		for _, bm := range r.BlockedMIMEs {
			needle := normalizeMIME(bm)
			if needle == "" {
				continue
			}
			if strings.HasSuffix(needle, "/*") {
				prefix := strings.TrimSuffix(needle, "*")
				if strings.HasPrefix(mimeType, prefix) {
					return true, fmt.Sprintf("Blocked MIME type %s", mimeType)
				}
			} else if mimeType == needle {
				return true, fmt.Sprintf("Blocked MIME type %s", mimeType)
			}
		}
	}

	if ext != "" {
		for _, be := range r.BlockedExtensions {
			normExt := strings.ToLower(strings.TrimSpace(be))
			if normExt == "" {
				continue
			}
			if !strings.HasPrefix(normExt, ".") {
				normExt = "." + normExt
			}
			if ext == normExt {
				return true, fmt.Sprintf("Blocked file extension %s", ext)
			}
		}
	}

	return false, ""
}

func expandURLGroupPatterns(groupRef string, urlGroupMap map[string]config.URLGroup, visited map[string]bool) []string {
	key := strings.ToLower(strings.TrimSpace(groupRef))
	if key == "" || visited[key] {
		return nil
	}
	visited[key] = true
	ug, ok := urlGroupMap[key]
	if !ok {
		return nil
	}
	var out []string
	for _, entry := range ug.Entries {
		if entry.Enabled && strings.TrimSpace(entry.Pattern) != "" {
			out = append(out, strings.TrimSpace(entry.Pattern))
		}
	}
	for _, childID := range ug.ChildGroupIDs {
		out = append(out, expandURLGroupPatterns(childID, urlGroupMap, visited)...)
	}
	return out
}

func buildAppDomainMap() map[string][]string {
	cat := appcontrol.Catalog()
	out := make(map[string][]string, len(cat))
	for _, sig := range cat {
		out[strings.ToLower(sig.Name)] = sig.Domains
	}
	return out
}

func matchDomainSuffix(host, domain string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	d := strings.ToLower(strings.TrimSpace(domain))
	if h == "" || d == "" {
		return false
	}
	return h == d || strings.HasSuffix(h, "."+d)
}

func matchWildcardURL(pattern, host, reqPath, fullURL string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if strings.Contains(p, "://") {
		if idx := strings.Index(p, "://"); idx >= 0 {
			p = p[idx+3:]
		}
	}
	if !strings.ContainsAny(p, "*/?") {
		return matchDomainSuffix(host, p) || strings.Contains(fullURL, p)
	}
	if !strings.Contains(p, "/") {
		if wildcardMatch(p, host) {
			return true
		}
		if strings.HasPrefix(p, "*.") && strings.EqualFold(host, strings.TrimPrefix(p, "*.")) {
			return true
		}
		return false
	}
	if strings.HasPrefix(p, "*/") {
		pathPat := p[1:] // "/ad*" or "/ad"
		if wildcardMatch(pathPat, reqPath) || strings.HasPrefix(reqPath, pathPat+"/") || reqPath == pathPat {
			return true
		}
	}
	return wildcardMatch(p, fullURL) || wildcardMatch(p, host+reqPath)
}

func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func weekdayShort(w time.Weekday) string {
	switch w {
	case time.Monday:
		return "mon"
	case time.Tuesday:
		return "tue"
	case time.Wednesday:
		return "wed"
	case time.Thursday:
		return "thu"
	case time.Friday:
		return "fri"
	case time.Saturday:
		return "sat"
	case time.Sunday:
		return "sun"
	default:
		return "mon"
	}
}

func matchesCFTimeInterval(ti config.TimeInterval, day, hhmm string) bool {
	if day != "" && len(ti.Days) > 0 {
		matchedDay := false
		for _, d := range ti.Days {
			if strings.EqualFold(strings.TrimSpace(d), strings.TrimSpace(day)) {
				matchedDay = true
				break
			}
		}
		if !matchedDay {
			return false
		}
	}
	if hhmm != "" && ti.StartTime != "" && ti.EndTime != "" {
		if ti.StartTime <= ti.EndTime {
			return hhmm >= ti.StartTime && hhmm <= ti.EndTime
		}
		return hhmm >= ti.StartTime || hhmm <= ti.EndTime
	}
	return true
}

// RenderContentFilterBlockPage returns a self-contained HTML block page for Web/Content Filter hits.
func RenderContentFilterBlockPage(host, urlStr, ruleName, reason, customMsg string) string {
	safeHost := html.EscapeString(host)
	if safeHost == "" {
		safeHost = "unknown"
	}
	safeURL := html.EscapeString(urlStr)
	safeRule := html.EscapeString(ruleName)
	safeReason := html.EscapeString(reason)
	msg := html.EscapeString(customMsg)
	if msg == "" {
		msg = "Access to this resource is restricted by GateControl Content Filter policy."
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GateControl — Content Blocked</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:40px 16px}
.card{max-width:580px;margin:40px auto;background:#1e293b;border:1px solid #f59e0b;border-radius:12px;padding:28px}
h1{margin:0 0 12px;font-size:22px;color:#fbbf24}
p{line-height:1.5;color:#cbd5e1}
.meta{background:#0f172a;border-radius:8px;padding:12px 16px;margin-top:16px;font-family:monospace;font-size:13px;word-break:break-all}
</style>
</head>
<body>
<div class="card">
<h1>Blocked by GateControl Content Filter</h1>
<p>%s</p>
<div class="meta">
<div><strong>Rule:</strong> %s</div>
<div><strong>Host:</strong> %s</div>
<div><strong>URL:</strong> %s</div>
<div><strong>Reason:</strong> %s</div>
</div>
</div>
</body>
</html>`, msg, safeRule, safeHost, safeURL, safeReason)
}

// WriteContentFilterBlockResponse writes either a 302 redirect or a 403 HTML block page.
func WriteContentFilterBlockResponse(w io.Writer, decision ContentFilterDecision, host, urlStr string) {
	if decision.RedirectURL != "" {
		hdr := fmt.Sprintf(
			"HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\nX-GateControl-Filter: blocked\r\n\r\n",
			decision.RedirectURL,
		)
		_, _ = io.WriteString(w, hdr)
		return
	}
	body := RenderContentFilterBlockPage(host, urlStr, decision.RuleName, decision.Reason, decision.BlockMessage)
	hdr := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nX-GateControl-Filter: blocked\r\n\r\n",
		len(body),
	)
	_, _ = io.WriteString(w, hdr)
	_, _ = io.WriteString(w, body)
}
