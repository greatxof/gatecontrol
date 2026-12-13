package vpn

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gatecontrol/internal/config"
)

// ParseVLESSURI parses a vless://share-link into a VLESSProfile.
func ParseVLESSURI(rawURI string) (config.VLESSProfile, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return config.VLESSProfile{}, fmt.Errorf("invalid vless URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return config.VLESSProfile{}, fmt.Errorf("unsupported URI scheme %q (expected vless)", u.Scheme)
	}
	uuid := strings.TrimSpace(u.User.Username())
	if uuid == "" {
		return config.VLESSProfile{}, fmt.Errorf("vless URI missing uuid")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return config.VLESSProfile{}, fmt.Errorf("vless URI missing server host")
	}
	portStr := u.Port()
	if portStr == "" {
		return config.VLESSProfile{}, fmt.Errorf("vless URI missing port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return config.VLESSProfile{}, fmt.Errorf("vless URI invalid port %q", portStr)
	}

	q := u.Query()
	pbk := strings.TrimSpace(q.Get("pbk"))
	if pbk == "" {
		return config.VLESSProfile{}, fmt.Errorf("vless Reality URI missing pbk (publicKey)")
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	fp := strings.TrimSpace(q.Get("fp"))
	if fp == "" {
		fp = "chrome"
	}
	network := strings.TrimSpace(q.Get("type"))
	if network == "" {
		network = "tcp"
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s:%d", host, port)
	}
	idSuffix, _ := GenerateShortID(4)

	return config.VLESSProfile{
		ID:          "vless_" + idSuffix,
		Name:        name,
		Enabled:     true,
		Server:      host,
		Port:        port,
		UUID:        uuid,
		Flow:        strings.TrimSpace(q.Get("flow")),
		SNI:         sni,
		PublicKey:   pbk,
		ShortID:     strings.TrimSpace(q.Get("sid")),
		Fingerprint: fp,
		Network:     network,
	}, nil
}

// BuildVLESSURI builds a canonical vless:// Reality URI from a VLESSProfile.
func BuildVLESSURI(p config.VLESSProfile) string {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", "reality")
	if p.Network != "" {
		q.Set("type", p.Network)
	} else {
		q.Set("type", "tcp")
	}
	if p.Flow != "" {
		q.Set("flow", p.Flow)
	}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.PublicKey != "" {
		q.Set("pbk", p.PublicKey)
	}
	if p.ShortID != "" {
		q.Set("sid", p.ShortID)
	}
	if p.Fingerprint != "" {
		q.Set("fp", p.Fingerprint)
	}

	u := &url.URL{
		Scheme:   "vless",
		User:     url.User(p.UUID),
		Host:     fmt.Sprintf("%s:%d", p.Server, p.Port),
		RawQuery: q.Encode(),
		Fragment: p.Name,
	}
	return u.String()
}

// BuildInboundClientURI builds a canonical vless:// Reality share URI for a VLESSInboundClient.
func BuildInboundClientURI(inb config.VLESSInboundConfig, client config.VLESSInboundClient) (string, error) {
	if strings.TrimSpace(client.UUID) == "" {
		return "", fmt.Errorf("client uuid cannot be empty")
	}
	if strings.TrimSpace(inb.PublicKey) == "" {
		return "", fmt.Errorf("vless inbound publicKey cannot be empty")
	}
	if inb.ListenPort < 1 || inb.ListenPort > 65535 {
		return "", fmt.Errorf("invalid vless inbound listenPort %d", inb.ListenPort)
	}

	host := strings.TrimSpace(inb.ServerHost)
	if host == "" {
		host = "YOUR_GATEWAY_PUBLIC_IP"
	}

	sni := ""
	for _, s := range inb.ServerNames {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			sni = trimmed
			break
		}
	}
	if sni == "" && strings.TrimSpace(inb.Dest) != "" {
		if idx := strings.LastIndex(inb.Dest, ":"); idx > 0 {
			sni = strings.TrimSpace(inb.Dest[:idx])
		}
	}
	if sni == "" {
		sni = "www.microsoft.com"
	}

	sid := ""
	for _, s := range inb.ShortIDs {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			sid = trimmed
			break
		}
	}

	flow := strings.TrimSpace(client.Flow)
	if flow == "" {
		flow = "xtls-rprx-vision"
	}
	name := strings.TrimSpace(client.Name)
	if name == "" {
		name = client.ID
	}

	return BuildVLESSURI(config.VLESSProfile{
		Name:        name,
		Server:      host,
		Port:        inb.ListenPort,
		UUID:        strings.TrimSpace(client.UUID),
		Flow:        flow,
		SNI:         sni,
		PublicKey:   strings.TrimSpace(inb.PublicKey),
		ShortID:     sid,
		Fingerprint: "chrome",
		Network:     "tcp",
	}), nil
}
