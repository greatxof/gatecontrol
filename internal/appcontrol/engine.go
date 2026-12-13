package appcontrol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

type Decision struct {
	Allowed    bool   `json:"allowed"`
	MatchedApp string `json:"matchedApp,omitempty"`
	ProfileID  string `json:"profileId,omitempty"`
	Reason     string `json:"reason"`
	Action     string `json:"action"` // allow | drop | reject | log_only
	Stage      string `json:"stage"`  // dns | sni | relay_set | first_packet | exempt | fast_path
}

type PacketInspectRequest struct {
	SrcIP        string   `json:"srcIp"`
	DstIP        string   `json:"dstIp"`
	DstPort      int      `json:"dstPort"`
	Protocol     string   `json:"protocol"` // tcp | udp
	Domain       string   `json:"domain"`
	SNI          string   `json:"sni"`
	Payload      []byte   `json:"payload"`
	PacketNumber int      `json:"packetNumber"`
	UserGroups   []string `json:"userGroups"`
}

type BlockEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	SrcIP      string    `json:"srcIp"`
	App        string    `json:"app"`
	Stage      string    `json:"stage"`
	Target     string    `json:"target"`
	Action     string    `json:"action"`
}

type Stats struct {
	InspectedTotal uint64       `json:"inspectedTotal"`
	BlockedTotal   uint64       `json:"blockedTotal"`
	FastPathTotal  uint64       `json:"fastPathTotal"`
	RecentBlocks   []BlockEvent `json:"recentBlocks"`
}

type RelaySets struct {
	TorrentCIDRs      []string
	RemoteDesktopCIDRs []string
	TorrentTCPPorts   []string
	TorrentUDPPorts   []string
	RemoteTCPPorts    []string
	RemoteUDPPorts    []string
}

type Engine struct {
	mu             sync.Mutex
	inspectedTotal uint64
	blockedTotal   uint64
	fastPathTotal  uint64
	recent         []BlockEvent
	onBlock        func(ev BlockEvent, reason string)
}

func NewEngine() *Engine {
	return &Engine{
		recent: make([]BlockEvent, 0, 64),
	}
}

// SetEventSink registers a callback invoked (outside internal locks) when a packet/host is matched.
func (e *Engine) SetEventSink(fn func(ev BlockEvent, reason string)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onBlock = fn
}

func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := make([]BlockEvent, len(e.recent))
	copy(cp, e.recent)
	return Stats{
		InspectedTotal: e.inspectedTotal,
		BlockedTotal:   e.blockedTotal,
		FastPathTotal:  e.fastPathTotal,
		RecentBlocks:   cp,
	}
}

func (e *Engine) recordBlock(srcIP, app, stage, target, action, reason string) {
	e.mu.Lock()
	e.blockedTotal++
	ev := BlockEvent{
		Timestamp: time.Now(),
		SrcIP:     srcIP,
		App:       app,
		Stage:     stage,
		Target:    target,
		Action:    action,
	}
	e.recent = append([]BlockEvent{ev}, e.recent...)
	if len(e.recent) > 50 {
		e.recent = e.recent[:50]
	}
	cb := e.onBlock
	e.mu.Unlock()

	if cb != nil {
		cb(ev, reason)
	}
}

// isExempt checks whether any of userGroups matches cfg.AppControl.ExemptGroups (by ID or Name).
func isExempt(cfg *config.Config, userGroups []string) bool {
	if cfg == nil || len(userGroups) == 0 || len(cfg.AppControl.ExemptGroups) == 0 {
		return false
	}
	idToName := make(map[string]string, len(cfg.Groups))
	nameToID := make(map[string]string, len(cfg.Groups))
	for _, g := range cfg.Groups {
		idToName[strings.ToLower(g.ID)] = strings.ToLower(g.Name)
		nameToID[strings.ToLower(g.Name)] = strings.ToLower(g.ID)
	}
	exemptSet := make(map[string]bool, len(cfg.AppControl.ExemptGroups)*2)
	for _, eg := range cfg.AppControl.ExemptGroups {
		low := strings.ToLower(strings.TrimSpace(eg))
		if low == "" {
			continue
		}
		exemptSet[low] = true
		if id, ok := nameToID[low]; ok {
			exemptSet[id] = true
		}
		if name, ok := idToName[low]; ok {
			exemptSet[name] = true
		}
	}
	for _, ug := range userGroups {
		if exemptSet[strings.ToLower(strings.TrimSpace(ug))] {
			return true
		}
	}
	return false
}

type effectivePolicy struct {
	profileID          string
	blockTorrents      bool
	blockRemoteDesktop bool
	blockedApps        map[string]bool
	inspectFirstPacket bool
	action             string
}

func resolvePolicy(cfg *config.Config, userGroups []string) effectivePolicy {
	ac := cfg.AppControl
	if len(ac.Profiles) > 0 && len(userGroups) > 0 {
		ugSet := make(map[string]bool, len(userGroups))
		for _, ug := range userGroups {
			ugSet[strings.ToLower(strings.TrimSpace(ug))] = true
		}
		for _, p := range ac.Profiles {
			if !p.Enabled {
				continue
			}
			matched := false
			for _, gid := range p.GroupIDs {
				if ugSet[strings.ToLower(strings.TrimSpace(gid))] {
					matched = true
					break
				}
			}
			if matched {
				apps := make(map[string]bool, len(p.BlockedApps))
				for _, a := range p.BlockedApps {
					apps[strings.ToLower(strings.TrimSpace(a))] = true
				}
				act := p.Action
				if act == "" {
					act = "drop"
				}
				return effectivePolicy{
					profileID:          p.ID,
					blockTorrents:      p.BlockTorrents,
					blockRemoteDesktop: p.BlockRemoteDesktop,
					blockedApps:        apps,
					inspectFirstPacket: p.InspectFirstPacket,
					action:             act,
				}
			}
		}
	}

	apps := make(map[string]bool, len(ac.BlockedApps))
	for _, a := range ac.BlockedApps {
		apps[strings.ToLower(strings.TrimSpace(a))] = true
	}
	return effectivePolicy{
		profileID:          "global",
		blockTorrents:      ac.BlockTorrents,
		blockRemoteDesktop: ac.BlockRemoteDesktop,
		blockedApps:        apps,
		inspectFirstPacket: ac.InspectFirstPackets,
		action:             "drop",
	}
}

func appBlockedByPolicy(sig AppSignature, pol effectivePolicy) bool {
	if sig.Category == "torrent" && pol.blockTorrents {
		return true
	}
	if sig.Category == "remote_desktop" && pol.blockRemoteDesktop {
		return true
	}
	return pol.blockedApps[strings.ToLower(sig.Name)]
}

func matchDomain(host, pattern string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if h == "" || p == "" {
		return false
	}
	return h == p || strings.HasSuffix(h, "."+p)
}

func (e *Engine) EvaluateDNS(cfg *config.Config, srcIP, domain string, userGroups []string) Decision {
	return e.evaluateHost(cfg, srcIP, domain, userGroups, "dns")
}

func (e *Engine) EvaluateSNI(cfg *config.Config, srcIP, sni string, userGroups []string) Decision {
	return e.evaluateHost(cfg, srcIP, sni, userGroups, "sni")
}

func (e *Engine) evaluateHost(cfg *config.Config, srcIP, host string, userGroups []string, stage string) Decision {
	if cfg == nil {
		return Decision{Allowed: true, Reason: "no config", Action: "allow", Stage: stage}
	}
	if isExempt(cfg, userGroups) {
		return Decision{Allowed: true, Reason: "group exempt", Action: "allow", Stage: "exempt"}
	}
	pol := resolvePolicy(cfg, userGroups)
	for _, sig := range builtinSignatures {
		if !appBlockedByPolicy(sig, pol) {
			continue
		}
		for _, dom := range sig.Domains {
			if matchDomain(host, dom) {
				reason := fmt.Sprintf("%s matched %s signature (%s)", strings.ToUpper(stage), sig.Name, dom)
				e.recordBlock(srcIP, sig.Name, stage, host, pol.action, reason)
				return Decision{
					Allowed:    pol.action == "log_only",
					MatchedApp: sig.Name,
					ProfileID:  pol.profileID,
					Reason:     reason,
					Action:     pol.action,
					Stage:      stage,
				}
			}
		}
	}
	return Decision{Allowed: true, ProfileID: pol.profileID, Reason: "clean", Action: "allow", Stage: stage}
}

func (e *Engine) Inspect(cfg *config.Config, req PacketInspectRequest) Decision {
	e.mu.Lock()
	e.inspectedTotal++
	e.mu.Unlock()

	if cfg == nil {
		return Decision{Allowed: true, Reason: "no config", Action: "allow", Stage: "fast_path"}
	}
	if isExempt(cfg, req.UserGroups) {
		return Decision{Allowed: true, Reason: "group exempt", Action: "allow", Stage: "exempt"}
	}

	maxPkts := cfg.AppControl.MaxInspectPackets
	if maxPkts <= 0 {
		maxPkts = 8
	}
	if req.PacketNumber > maxPkts {
		e.mu.Lock()
		e.fastPathTotal++
		e.mu.Unlock()
		return Decision{Allowed: true, Reason: "packet exceeds first-packet inspection window", Action: "allow", Stage: "fast_path"}
	}

	if req.Domain != "" {
		if d := e.EvaluateDNS(cfg, req.SrcIP, req.Domain, req.UserGroups); !d.Allowed || d.MatchedApp != "" {
			return d
		}
	}

	sni := req.SNI
	if sni == "" && len(req.Payload) > 0 {
		if parsed, ok := ExtractTLSSNI(req.Payload); ok {
			sni = parsed
		}
	}
	if sni != "" {
		if d := e.EvaluateSNI(cfg, req.SrcIP, sni, req.UserGroups); !d.Allowed || d.MatchedApp != "" {
			return d
		}
	}

	pol := resolvePolicy(cfg, req.UserGroups)

	// First-packet binary signatures
	if pol.inspectFirstPacket && len(req.Payload) > 0 {
		if sig, ok := GetSignature("BitTorrent"); ok && appBlockedByPolicy(sig, pol) {
			if bytes.HasPrefix(req.Payload, []byte("\x13BitTorrent protocol")) ||
				bytes.Contains(req.Payload, []byte("d1:ad2:id20:")) ||
				bytes.HasPrefix(req.Payload, []byte("BT-SEARCH * HTTP")) {
				reason := "BitTorrent P2P/DHT handshake detected in first packet"
				e.recordBlock(req.SrcIP, "BitTorrent", "first_packet", req.DstIP, pol.action, reason)
				return Decision{
					Allowed:    pol.action == "log_only",
					MatchedApp: "BitTorrent",
					ProfileID:  pol.profileID,
					Reason:     reason,
					Action:     pol.action,
					Stage:      "first_packet",
				}
			}
		}
		if sig, ok := GetSignature("TeamViewer"); ok && appBlockedByPolicy(sig, pol) {
			if len(req.Payload) >= 2 && ((req.Payload[0] == 0x17 && req.Payload[1] == 0x24) || (req.Payload[0] == 0x11 && req.Payload[1] == 0x30)) {
				reason := "TeamViewer binary framing detected in first packet"
				e.recordBlock(req.SrcIP, "TeamViewer", "first_packet", req.DstIP, pol.action, reason)
				return Decision{
					Allowed:    pol.action == "log_only",
					MatchedApp: "TeamViewer",
					ProfileID:  pol.profileID,
					Reason:     reason,
					Action:     pol.action,
					Stage:      "first_packet",
				}
			}
		}
	}

	// Relay CIDR / Port check
	dstIP := net.ParseIP(req.DstIP)
	proto := strings.ToLower(req.Protocol)
	for _, sig := range builtinSignatures {
		if !appBlockedByPolicy(sig, pol) {
			continue
		}
		if dstIP != nil {
			for _, cidr := range sig.RelayCIDRs {
				if _, ipnet, err := net.ParseCIDR(cidr); err == nil && ipnet.Contains(dstIP) {
					reason := fmt.Sprintf("Destination IP %s belongs to %s relay CIDR %s", req.DstIP, sig.Name, cidr)
					e.recordBlock(req.SrcIP, sig.Name, "relay_set", req.DstIP, pol.action, reason)
					return Decision{
						Allowed:    pol.action == "log_only",
						MatchedApp: sig.Name,
						ProfileID:  pol.profileID,
						Reason:     reason,
						Action:     pol.action,
						Stage:      "relay_set",
					}
				}
			}
		}
		if req.DstPort > 0 {
			ports := sig.TCPPorts
			if proto == "udp" {
				ports = sig.UDPPorts
			}
			for _, pr := range ports {
				if portInRange(req.DstPort, pr) {
					reason := fmt.Sprintf("Destination %s port %d matches %s signature (%s)", strings.ToUpper(proto), req.DstPort, sig.Name, pr)
					e.recordBlock(req.SrcIP, sig.Name, "relay_set", fmt.Sprintf("%s:%d", req.DstIP, req.DstPort), pol.action, reason)
					return Decision{
						Allowed:    pol.action == "log_only",
						MatchedApp: sig.Name,
						ProfileID:  pol.profileID,
						Reason:     reason,
						Action:     pol.action,
						Stage:      "relay_set",
					}
				}
			}
		}
	}

	return Decision{Allowed: true, ProfileID: pol.profileID, Reason: "allowed", Action: "allow", Stage: "first_packet"}
}

func portInRange(port int, expr string) bool {
	expr = strings.TrimSpace(expr)
	if strings.Contains(expr, "-") {
		parts := strings.SplitN(expr, "-", 2)
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && port >= lo && port <= hi
	}
	p, err := strconv.Atoi(expr)
	return err == nil && port == p
}

// ExtractTLSSNI parses a TLS ClientHello record and extracts the SNI hostname if present.
func ExtractTLSSNI(data []byte) (string, bool) {
	if len(data) < 43 || data[0] != 0x16 { // Handshake record
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recLen || recLen < 38 {
		return "", false
	}
	hs := data[5 : 5+recLen]
	if hs[0] != 0x01 { // ClientHello
		return "", false
	}
	pos := 4 + 2 + 32 // hs header (4) + version (2) + random (32)
	if pos >= len(hs) {
		return "", false
	}
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(hs) {
		return "", false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", false
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(hs) {
		return "", false
	}
	end := pos + extTotalLen
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := hs[p]
				nameLen := int(binary.BigEndian.Uint16(hs[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return string(hs[p : p+nameLen]), true
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return "", false
}

// BuildRelaySets aggregates deduplicated CIDRs and ports for nftables compilation & dynamic set sync.
func BuildRelaySets(ac config.AppControlConfig) RelaySets {
	tCIDR := make(map[string]bool)
	rCIDR := make(map[string]bool)
	tTCP := make(map[string]bool)
	tUDP := make(map[string]bool)
	rTCP := make(map[string]bool)
	rUDP := make(map[string]bool)

	blockedSet := make(map[string]bool, len(ac.BlockedApps))
	for _, a := range ac.BlockedApps {
		blockedSet[strings.ToLower(strings.TrimSpace(a))] = true
	}

	for _, sig := range builtinSignatures {
		active := (sig.Category == "torrent" && ac.BlockTorrents) ||
			(sig.Category == "remote_desktop" && ac.BlockRemoteDesktop) ||
			blockedSet[strings.ToLower(sig.Name)]
		if !active {
			continue
		}
		if sig.Category == "torrent" {
			for _, c := range sig.RelayCIDRs {
				tCIDR[c] = true
			}
			for _, p := range sig.TCPPorts {
				tTCP[p] = true
			}
			for _, p := range sig.UDPPorts {
				tUDP[p] = true
			}
		} else {
			for _, c := range sig.RelayCIDRs {
				rCIDR[c] = true
			}
			for _, p := range sig.TCPPorts {
				rTCP[p] = true
			}
			for _, p := range sig.UDPPorts {
				rUDP[p] = true
			}
		}
	}

	return RelaySets{
		TorrentCIDRs:       sortedKeys(tCIDR),
		RemoteDesktopCIDRs: sortedKeys(rCIDR),
		TorrentTCPPorts:    sortedKeys(tTCP),
		TorrentUDPPorts:    sortedKeys(tUDP),
		RemoteTCPPorts:     sortedKeys(rTCP),
		RemoteUDPPorts:     sortedKeys(rUDP),
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
