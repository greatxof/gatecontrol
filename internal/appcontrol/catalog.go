package appcontrol

import "strings"

type AppSignature struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"` // torrent | remote_desktop
	Domains     []string `json:"domains"`
	TCPPorts    []string `json:"tcpPorts"`
	UDPPorts    []string `json:"udpPorts"`
	RelayCIDRs  []string `json:"relayCidrs"`
	Description string   `json:"description"`
}

var builtinSignatures = []AppSignature{
	{
		Name:        "BitTorrent",
		Category:    "torrent",
		Domains:     []string{"rutracker.org", "thepiratebay.org", "1337x.to", "nyaa.si", "tracker.opentrackr.org", "tracker.openbittorrent.com", "utorrent.com", "bittorrent.com", "qbittorrent.org"},
		TCPPorts:    []string{"6881-6889", "6969", "51413"},
		UDPPorts:    []string{"6881-6889", "6969", "51413"},
		RelayCIDRs:  []string{},
		Description: "P2P BitTorrent protocol, DHT, trackers, and handshake signatures",
	},
	{
		Name:        "AnyDesk",
		Category:    "remote_desktop",
		Domains:     []string{"anydesk.com", "net.anydesk.com", "boot.net.anydesk.com", "relay.anydesk.com"},
		TCPPorts:    []string{"7070", "6568"},
		UDPPorts:    []string{"50001-50003"},
		RelayCIDRs:  []string{"185.100.84.0/24", "195.201.0.0/16"},
		Description: "AnyDesk remote desktop discovery, boot relays, and direct control",
	},
	{
		Name:        "TeamViewer",
		Category:    "remote_desktop",
		Domains:     []string{"teamviewer.com", "router.teamviewer.com", "master.teamviewer.com", "client.teamviewer.com"},
		TCPPorts:    []string{"5938"},
		UDPPorts:    []string{"5938"},
		RelayCIDRs:  []string{"185.188.32.0/22", "188.172.192.0/19"},
		Description: "TeamViewer master servers, routers, and port 5938 binary framing",
	},
	{
		Name:        "RustDesk",
		Category:    "remote_desktop",
		Domains:     []string{"rustdesk.com", "rs-ny.rustdesk.com", "rs-sg.rustdesk.com", "hbbs.rustdesk.com"},
		TCPPorts:    []string{"21115-21119"},
		UDPPorts:    []string{"21116"},
		RelayCIDRs:  []string{"148.251.0.0/16"},
		Description: "RustDesk ID/Rendezvous (hbbs) and Relay (hbbr) servers",
	},
	{
		Name:        "RuDesktop",
		Category:    "remote_desktop",
		Domains:     []string{"rudesktop.ru", "relay.rudesktop.ru", "api.rudesktop.ru"},
		TCPPorts:    []string{"21115-21119"},
		UDPPorts:    []string{"21116"},
		RelayCIDRs:  []string{"185.209.28.0/22"},
		Description: "RuDesktop corporate remote access relays and control API",
	},
	{
		Name:        "Ammyy",
		Category:    "remote_desktop",
		Domains:     []string{"ammyy.com", "rl.ammyy.com"},
		TCPPorts:    []string{"5931"},
		UDPPorts:    []string{},
		RelayCIDRs:  []string{},
		Description: "Ammyy Admin remote desktop relay",
	},
	{
		Name:        "Radmin",
		Category:    "remote_desktop",
		Domains:     []string{"radmin.com", "radmin-vpn.com"},
		TCPPorts:    []string{"4899"},
		UDPPorts:    []string{"4899"},
		RelayCIDRs:  []string{},
		Description: "Radmin remote control and Radmin VPN",
	},
}

func Catalog() []AppSignature {
	out := make([]AppSignature, len(builtinSignatures))
	copy(out, builtinSignatures)
	return out
}

func GetSignature(name string) (AppSignature, bool) {
	needle := strings.ToLower(strings.TrimSpace(name))
	for _, s := range builtinSignatures {
		if strings.ToLower(s.Name) == needle {
			return s, true
		}
	}
	return AppSignature{}, false
}
