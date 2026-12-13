package vpn

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"gatecontrol/internal/config"
	"gopkg.in/yaml.v3"
)

type mihomoDoc struct {
	MixedPort          int                 `yaml:"mixed-port"`
	TProxyPort         int                 `yaml:"tproxy-port,omitempty"`
	AllowLAN           bool                `yaml:"allow-lan"`
	Mode               string              `yaml:"mode"`
	LogLevel           string              `yaml:"log-level"`
	RoutingMark        int                 `yaml:"routing-mark"`
	ExternalController string              `yaml:"external-controller,omitempty"`
	Secret             string              `yaml:"secret,omitempty"`
	Sniffer            *mihomoSniffer      `yaml:"sniffer,omitempty"`
	DNS                mihomoDNS           `yaml:"dns"`
	Tun                *mihomoTun          `yaml:"tun,omitempty"`
	Proxies            []mihomoProxy       `yaml:"proxies,omitempty"`
	ProxyGroups        []mihomoProxyGroup  `yaml:"proxy-groups"`
	Listeners          []mihomoListener    `yaml:"listeners,omitempty"`
	Rules              []string            `yaml:"rules"`
}

type mihomoSniffer struct {
	Enable              bool                       `yaml:"enable"`
	ParsePureIP         bool                       `yaml:"parse-pure-ip"`
	OverrideDestination bool                       `yaml:"override-destination"`
	Sniff               map[string]mihomoSniffSpec `yaml:"sniff"`
}

type mihomoSniffSpec struct {
	Ports []int `yaml:"ports"`
}

type mihomoDNS struct {
	Enable       bool     `yaml:"enable"`
	Listen       string   `yaml:"listen"`
	EnhancedMode string   `yaml:"enhanced-mode"`
	FakeIPRange  string   `yaml:"fake-ip-range,omitempty"`
	Nameserver   []string `yaml:"nameserver"`
}

type mihomoTun struct {
	Enable              bool     `yaml:"enable"`
	Stack               string   `yaml:"stack"`
	Device              string   `yaml:"device"`
	AutoRoute           bool     `yaml:"auto-route"`
	AutoDetectInterface bool     `yaml:"auto-detect-interface"`
	DNSHijack           []string `yaml:"dns-hijack"`
}

type mihomoRealityOpts struct {
	PublicKey string `yaml:"public-key"`
	ShortID   string `yaml:"short-id,omitempty"`
}

type mihomoProxy struct {
	Name              string             `yaml:"name"`
	Type              string             `yaml:"type"`
	Server            string             `yaml:"server"`
	Port              int                `yaml:"port"`
	UUID              string             `yaml:"uuid"`
	Network           string             `yaml:"network,omitempty"`
	TLS               bool               `yaml:"tls"`
	UDP               bool               `yaml:"udp"`
	Flow              string             `yaml:"flow,omitempty"`
	Servername        string             `yaml:"servername,omitempty"`
	ClientFingerprint string             `yaml:"client-fingerprint,omitempty"`
	RealityOpts       *mihomoRealityOpts `yaml:"reality-opts,omitempty"`
}

type mihomoProxyGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

type mihomoListenerUser struct {
	Username string `yaml:"username"`
	UUID     string `yaml:"uuid"`
	Flow     string `yaml:"flow,omitempty"`
}

type mihomoRealityServerConfig struct {
	Dest        string   `yaml:"dest"`
	PrivateKey  string   `yaml:"private-key"`
	ShortID     []string `yaml:"short-id,omitempty"`
	ServerNames []string `yaml:"server-names"`
}

type mihomoListener struct {
	Name          string                     `yaml:"name"`
	Type          string                     `yaml:"type"`
	Port          int                        `yaml:"port"`
	Listen        string                     `yaml:"listen"`
	Users         []mihomoListenerUser       `yaml:"users"`
	RealityConfig *mihomoRealityServerConfig `yaml:"reality-config,omitempty"`
}

// CompileMihomoConfig translates GateControl Config into a valid Mihomo YAML configuration.
func CompileMihomoConfig(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("nil config")
	}
	sr := applySmartRoutingDefaults(cfg.VPN.SmartRouting)

	doc := mihomoDoc{
		MixedPort:          sr.MixedPort,
		AllowLAN:           true,
		Mode:               "rule",
		LogLevel:           "info",
		RoutingMark:        sr.RoutingMark,
		ExternalController: sr.ControllerAddr,
		Secret:             sr.ControllerSecret,
		DNS: mihomoDNS{
			Enable:       true,
			Listen:       fmt.Sprintf("0.0.0.0:%d", sr.DNSListenPort),
			EnhancedMode: sr.DNSMode,
			Nameserver:   sr.DNSUpstreams,
		},
	}
	if sr.DNSMode == "fake-ip" {
		doc.DNS.FakeIPRange = sr.FakeIPRange
	}
	if sr.Mode == "tun" {
		doc.Tun = &mihomoTun{
			Enable:              true,
			Stack:               "system",
			Device:              "mihomo0",
			AutoRoute:           true,
			AutoDetectInterface: true,
			DNSHijack:           []string{"any:53"},
		}
	} else {
		doc.TProxyPort = sr.TProxyPort
	}
	if sr.SnifferEnabled {
		doc.Sniffer = &mihomoSniffer{
			Enable:              true,
			ParsePureIP:         true,
			OverrideDestination: true,
			Sniff: map[string]mihomoSniffSpec{
				"HTTP": {Ports: []int{80, 8080}},
				"TLS":  {Ports: []int{443, 8443}},
				"QUIC": {Ports: []int{443}},
			},
		}
	}

	vlessByID := make(map[string]string)
	var proxyNames []string
	for _, v := range cfg.VPN.VLESSOutbounds {
		vlessByID[v.ID] = v.Name
		if !v.Enabled {
			continue
		}
		netType := v.Network
		if netType == "" {
			netType = "tcp"
		}
		fp := v.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		doc.Proxies = append(doc.Proxies, mihomoProxy{
			Name:              v.Name,
			Type:              "vless",
			Server:            v.Server,
			Port:              v.Port,
			UUID:              v.UUID,
			Network:           netType,
			TLS:               true,
			UDP:               true,
			Flow:              v.Flow,
			Servername:        v.SNI,
			ClientFingerprint: fp,
			RealityOpts: &mihomoRealityOpts{
				PublicKey: v.PublicKey,
				ShortID:   v.ShortID,
			},
		})
		proxyNames = append(proxyNames, v.Name)
	}
	if len(proxyNames) == 0 {
		proxyNames = []string{"DIRECT"}
	}
	doc.ProxyGroups = []mihomoProxyGroup{
		{
			Name:    "PROXY",
			Type:    "select",
			Proxies: proxyNames,
		},
	}

	if cfg.VPN.VLESSInbound.Enabled {
		inb := cfg.VPN.VLESSInbound
		port := inb.ListenPort
		if port <= 0 {
			port = 443
		}
		users := make([]mihomoListenerUser, 0, len(inb.Clients))
		for _, cl := range inb.Clients {
			if !cl.Enabled {
				continue
			}
			flow := strings.TrimSpace(cl.Flow)
			if flow == "" {
				flow = "xtls-rprx-vision"
			}
			users = append(users, mihomoListenerUser{
				Username: cl.Name,
				UUID:     cl.UUID,
				Flow:     flow,
			})
		}
		doc.Listeners = []mihomoListener{
			{
				Name:   "vless-reality-in",
				Type:   "vless",
				Port:   port,
				Listen: "0.0.0.0",
				Users:  users,
				RealityConfig: &mihomoRealityServerConfig{
					Dest:        inb.Dest,
					PrivateKey:  inb.PrivateKey,
					ShortID:     inb.ShortIDs,
					ServerNames: inb.ServerNames,
				},
			},
		}
	}

	urlGroupMap := make(map[string]config.URLGroup, len(cfg.Definitions.URLGroups))
	for _, ug := range cfg.Definitions.URLGroups {
		urlGroupMap[ug.ID] = ug
	}
	ipGroupMap := make(map[string]config.IPGroup, len(cfg.Definitions.IPGroups))
	for _, ig := range cfg.Definitions.IPGroups {
		ipGroupMap[ig.ID] = ig
	}

	sortedRules := append([]config.SmartRoutingRule(nil), sr.Rules...)
	sort.SliceStable(sortedRules, func(i, j int) bool {
		return sortedRules[i].Order < sortedRules[j].Order
	})

	var compiledRules []string
	for _, r := range sortedRules {
		if !r.Enabled {
			continue
		}
		target := resolveMihomoTarget(r.Target, vlessByID)
		compiledRules = append(compiledRules, compileSmartRule(r, target, urlGroupMap, ipGroupMap)...)
	}
	compiledRules = append(compiledRules, "MATCH,"+resolveMihomoTarget(sr.DefaultOutbound, vlessByID))
	doc.Rules = compiledRules

	raw, err := yaml.Marshal(&doc)
	if err != nil {
		return "", fmt.Errorf("marshal mihomo yaml: %w", err)
	}
	return string(raw), nil
}

func applySmartRoutingDefaults(sr config.SmartRoutingConfig) config.SmartRoutingConfig {
	if sr.Mode == "" {
		sr.Mode = "tproxy"
	}
	if sr.TProxyPort <= 0 {
		sr.TProxyPort = 17893
	}
	if sr.MixedPort <= 0 {
		sr.MixedPort = 17890
	}
	if sr.RoutingMark <= 0 {
		sr.RoutingMark = 666
	}
	if sr.DefaultOutbound == "" {
		sr.DefaultOutbound = "DIRECT"
	}
	if sr.DNSMode == "" {
		sr.DNSMode = "fake-ip"
	}
	if sr.FakeIPRange == "" {
		sr.FakeIPRange = "198.18.0.1/16"
	}
	if sr.DNSListenPort <= 0 {
		sr.DNSListenPort = 1053
	}
	if len(sr.DNSUpstreams) == 0 {
		sr.DNSUpstreams = []string{"1.1.1.1", "8.8.8.8"}
	}
	if sr.ControllerAddr == "" {
		sr.ControllerAddr = "127.0.0.1:19090"
	}
	return sr
}

func resolveMihomoTarget(target string, vlessByID map[string]string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return "DIRECT"
	}
	if name, ok := vlessByID[t]; ok && name != "" {
		return name
	}
	return t
}

func compileSmartRule(
	r config.SmartRoutingRule,
	target string,
	urlGroups map[string]config.URLGroup,
	ipGroups map[string]config.IPGroup,
) []string {
	val := strings.TrimSpace(r.MatchValue)
	switch r.MatchType {
	case "url_group":
		visited := make(map[string]bool)
		patterns := collectURLGroupPatterns(val, urlGroups, visited)
		var out []string
		for _, p := range patterns {
			if rule := urlPatternToMihomoRule(p, target); rule != "" {
				out = append(out, rule)
			}
		}
		return out
	case "ip_group":
		ig, ok := ipGroups[val]
		if !ok {
			return nil
		}
		var out []string
		for _, item := range ig.CIDRs {
			if cidr := normalizeCIDR(item); cidr != "" {
				out = append(out, fmt.Sprintf("IP-CIDR,%s,%s,no-resolve", cidr, target))
			}
		}
		return out
	case "domain_suffix":
		if val == "" {
			return nil
		}
		return []string{fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", val, target)}
	case "domain_keyword":
		if val == "" {
			return nil
		}
		return []string{fmt.Sprintf("DOMAIN-KEYWORD,%s,%s", val, target)}
	case "ip_cidr":
		if cidr := normalizeCIDR(val); cidr != "" {
			return []string{fmt.Sprintf("IP-CIDR,%s,%s,no-resolve", cidr, target)}
		}
		return nil
	case "geoip":
		if val == "" {
			return nil
		}
		return []string{fmt.Sprintf("GEOIP,%s,%s,no-resolve", strings.ToUpper(val), target)}
	default:
		return nil
	}
}

func collectURLGroupPatterns(id string, groups map[string]config.URLGroup, visited map[string]bool) []string {
	if visited[id] {
		return nil
	}
	visited[id] = true
	ug, ok := groups[id]
	if !ok {
		return nil
	}
	var out []string
	for _, e := range ug.Entries {
		if e.Enabled && strings.TrimSpace(e.Pattern) != "" {
			out = append(out, strings.TrimSpace(e.Pattern))
		}
	}
	for _, childID := range ug.ChildGroupIDs {
		out = append(out, collectURLGroupPatterns(childID, groups, visited)...)
	}
	return out
}

func urlPatternToMihomoRule(pattern, target string) string {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return ""
	}
	p = strings.TrimPrefix(p, "https://")
	p = strings.TrimPrefix(p, "http://")
	if idx := strings.Index(p, "/"); idx > 0 {
		p = p[:idx]
	}
	if strings.HasPrefix(p, "*.") {
		clean := strings.TrimPrefix(p, "*.")
		if clean != "" {
			return fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", clean, target)
		}
		return ""
	}
	if strings.Contains(p, "*") {
		clean := strings.ReplaceAll(p, "*", "")
		clean = strings.Trim(clean, "./")
		if clean != "" {
			return fmt.Sprintf("DOMAIN-KEYWORD,%s,%s", clean, target)
		}
		return ""
	}
	return fmt.Sprintf("DOMAIN,%s,%s", p, target)
}

func normalizeCIDR(s string) string {
	v := strings.TrimSpace(s)
	if v == "" || strings.Contains(v, "-") {
		return ""
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return v
	}
	if ip := net.ParseIP(v); ip != nil {
		if ip.To4() != nil {
			return v + "/32"
		}
		return v + "/128"
	}
	return ""
}
