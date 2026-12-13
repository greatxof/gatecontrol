package netservices

import (
	"strconv"
	"strings"
	"time"

	"gatecontrol/internal/config"
)

// DHCPLeaseEntry represents an active or static DHCP lease.
type DHCPLeaseEntry struct {
	ExpiresAt int64  `json:"expiresAt"`
	Expires   string `json:"expires"`
	MAC       string `json:"mac"`
	IP        string `json:"ip"`
	Hostname  string `json:"hostname"`
	ClientID  string `json:"clientId,omitempty"`
	Static    bool   `json:"static"`
}

// ParseDnsmasqLeases parses the contents of a standard dnsmasq.leases file.
// Format per line: <expiry_epoch> <mac> <ip> <hostname> [<client_id>]
func ParseDnsmasqLeases(content string) []DHCPLeaseEntry {
	lines := strings.Split(content, "\n")
	out := make([]DHCPLeaseEntry, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		expEpoch, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		expiresStr := "infinite"
		if expEpoch > 0 {
			expiresStr = time.Unix(expEpoch, 0).UTC().Format(time.RFC3339)
		}
		host := fields[3]
		if host == "*" {
			host = ""
		}
		clientID := ""
		if len(fields) >= 5 && fields[4] != "*" {
			clientID = fields[4]
		}
		out = append(out, DHCPLeaseEntry{
			ExpiresAt: expEpoch,
			Expires:   expiresStr,
			MAC:       strings.ToLower(fields[1]),
			IP:        fields[2],
			Hostname:  host,
			ClientID:  clientID,
		})
	}
	return out
}

// MarkStaticLeases marks leases that match configured static reservations.
func MarkStaticLeases(leases []DHCPLeaseEntry, reservations []config.DHCPReservation) []DHCPLeaseEntry {
	if len(reservations) == 0 || len(leases) == 0 {
		return leases
	}
	resByMAC := make(map[string]config.DHCPReservation, len(reservations))
	for _, r := range reservations {
		resByMAC[strings.ToLower(strings.TrimSpace(r.MAC))] = r
	}
	out := make([]DHCPLeaseEntry, len(leases))
	for i, l := range leases {
		if r, ok := resByMAC[strings.ToLower(strings.TrimSpace(l.MAC))]; ok {
			l.Static = true
			if l.Hostname == "" && r.Hostname != "" {
				l.Hostname = r.Hostname
			}
		}
		out[i] = l
	}
	return out
}
