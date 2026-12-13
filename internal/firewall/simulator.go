package firewall

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"gatecontrol/internal/config"
)

// PacketTestRequest describes a synthetic packet to test against Firewall rules.
type PacketTestRequest struct {
	SrcIP      string `json:"srcIp"`
	DstIP      string `json:"dstIp"`
	SrcZone    string `json:"srcZone"` // LAN | WAN | DMZ
	DstZone    string `json:"dstZone"` // WAN | LAN | FIREWALL
	Protocol   string `json:"protocol"` // tcp | udp | icmp
	DstPort    int    `json:"dstPort"`
	Day        string `json:"day,omitempty"`  // mon..sun
	Time       string `json:"time,omitempty"` // HH:MM
}

// PacketTestResult reports which firewall rule matched and the final verdict.
type PacketTestResult struct {
	Matched     bool   `json:"matched"`
	RuleID      string `json:"ruleId,omitempty"`
	RuleName    string `json:"ruleName,omitempty"`
	RuleOrder   int    `json:"ruleOrder,omitempty"`
	Action      string `json:"action"` // allow | drop | reject
	NAT         string `json:"nat,omitempty"`
	Explanation string `json:"explanation"`
}

// SimulatePacket evaluates cfg.Firewall.Rules top-down for the given packet.
func SimulatePacket(cfg *config.Config, req PacketTestRequest) PacketTestResult {
	if cfg == nil {
		return PacketTestResult{Action: "drop", Explanation: "nil config"}
	}

	svcMap := make(map[string]config.ServiceDef)
	for _, s := range cfg.Definitions.Services {
		svcMap[strings.ToLower(s.Name)] = s
	}
	ipGroups := make(map[string]config.IPGroup)
	for _, g := range cfg.Definitions.IPGroups {
		ipGroups[strings.ToLower(g.ID)] = g
		ipGroups[strings.ToLower(g.Name)] = g
	}
	timeMap := make(map[string]config.TimeInterval)
	for _, ti := range cfg.Definitions.TimeIntervals {
		timeMap[ti.ID] = ti
	}

	rules := append([]config.FirewallRule(nil), cfg.Firewall.Rules...)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Order < rules[j].Order
	})

	isFirewallTarget := strings.EqualFold(strings.TrimSpace(req.DstZone), "FIREWALL")
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if isFirewallTarget != isFirewallTargetRule(r) {
			continue
		}
		srcs, dsts, svcs := resolveRuleLists(r)
		if !matchesAnyEndpoint(srcs, req.SrcZone, req.SrcIP, ipGroups) {
			continue
		}
		if !isFirewallTarget && !matchesAnyEndpoint(dsts, req.DstZone, req.DstIP, ipGroups) {
			continue
		}
		if !matchesAnyService(svcs, req.Protocol, req.DstPort, svcMap) {
			continue
		}
		if r.TimeIntervalID != "" {
			if ti, ok := timeMap[r.TimeIntervalID]; ok && !matchesTimeInterval(ti, req.Day, req.Time) {
				continue
			}
		}
		return PacketTestResult{
			Matched:     true,
			RuleID:      r.ID,
			RuleName:    r.Name,
			RuleOrder:   r.Order,
			Action:      r.Action,
			NAT:         r.NAT,
			Explanation: "Matched rule #" + strconv.Itoa(r.Order) + ": " + r.Name,
		}
	}

	return PacketTestResult{
		Matched:     false,
		Action:      "drop",
		Explanation: "No explicit rule matched; default chain policy DROP applies",
	}
}

func matchesAnyEndpoint(items []string, zone, ipStr string, ipGroups map[string]config.IPGroup) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	for _, item := range items {
		v := strings.TrimSpace(item)
		if v == "" || strings.EqualFold(v, "any") || strings.EqualFold(v, "FIREWALL") {
			return true
		}
		if zone != "" && strings.EqualFold(v, zone) {
			return true
		}
		if strings.HasPrefix(v, "@ipgroup:") {
			ref := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(v, "@ipgroup:")))
			if g, ok := ipGroups[ref]; ok && ip != nil {
				for _, cidr := range g.CIDRs {
					if ipMatchesExpr(ip, cidr) {
						return true
					}
				}
			}
			continue
		}
		if ip != nil && ipMatchesExpr(ip, v) {
			return true
		}
	}
	return false
}

func ipMatchesExpr(ip net.IP, expr string) bool {
	expr = strings.TrimSpace(expr)
	if strings.Contains(expr, "-") {
		parts := strings.SplitN(expr, "-", 2)
		start := net.ParseIP(strings.TrimSpace(parts[0])).To4()
		end := net.ParseIP(strings.TrimSpace(parts[1])).To4()
		target := ip.To4()
		if start == nil || end == nil || target == nil {
			return false
		}
		return bytesCompare(target, start) >= 0 && bytesCompare(target, end) <= 0
	}
	if _, ipNet, err := net.ParseCIDR(expr); err == nil {
		return ipNet.Contains(ip)
	}
	if exact := net.ParseIP(expr); exact != nil {
		return exact.Equal(ip)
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

func matchesAnyService(svcs []string, proto string, port int, svcMap map[string]config.ServiceDef) bool {
	proto = strings.ToLower(strings.TrimSpace(proto))
	for _, s := range svcs {
		v := strings.TrimSpace(s)
		if v == "" || strings.EqualFold(v, "any") {
			return true
		}
		if def, ok := svcMap[strings.ToLower(v)]; ok {
			if matchProtoPorts(def.Protocol, def.Ports, proto, port) {
				return true
			}
			continue
		}
		if strings.Contains(v, ":") {
			parts := strings.SplitN(v, ":", 2)
			if matchProtoPorts(parts[0], parts[1], proto, port) {
				return true
			}
		}
	}
	return false
}

func matchProtoPorts(defProto, defPorts, reqProto string, reqPort int) bool {
	defProto = strings.ToLower(strings.TrimSpace(defProto))
	switch defProto {
	case "icmp":
		return reqProto == "icmp"
	case "tcp_udp":
		if reqProto != "tcp" && reqProto != "udp" {
			return false
		}
	default:
		if defProto != reqProto {
			return false
		}
	}
	if strings.TrimSpace(defPorts) == "" {
		return true
	}
	for _, tok := range strings.Split(defPorts, ",") {
		tok = strings.TrimSpace(tok)
		if strings.Contains(tok, "-") {
			bounds := strings.SplitN(tok, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && reqPort >= lo && reqPort <= hi {
				return true
			}
		} else if p, err := strconv.Atoi(tok); err == nil && p == reqPort {
			return true
		}
	}
	return false
}

func matchesTimeInterval(ti config.TimeInterval, day, hhmm string) bool {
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
		return hhmm >= ti.StartTime && hhmm <= ti.EndTime
	}
	return true
}
