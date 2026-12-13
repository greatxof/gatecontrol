package driver

import (
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

// MockDriver simulates Linux network subsystem on Windows/macOS development hosts.
// It writes generated nftables scripts and interface configs into sandboxDir.
type MockDriver struct {
	mu         sync.RWMutex
	sandboxDir string
	lastNFT    string
	routes      []config.StaticRoute
	wgIfaces    []config.WireGuardInterface
	qosCommands []string
	banned      map[string]BannedIP
	sessions   map[string]ActiveSession
	sets       map[string][]string
	startTime  time.Time
	rxTotals   map[string]uint64
	txTotals   map[string]uint64
}

func NewMockDriver(sandboxDir string) (*MockDriver, error) {
	if err := os.MkdirAll(sandboxDir, 0o750); err != nil {
		return nil, err
	}
	return &MockDriver{
		sandboxDir: sandboxDir,
		banned:     make(map[string]BannedIP),
		sessions:   make(map[string]ActiveSession),
		sets:       make(map[string][]string),
		startTime:  time.Now(),
		rxTotals:   make(map[string]uint64),
		txTotals:   make(map[string]uint64),
	}, nil
}

func (d *MockDriver) Mode() string { return "mock" }

func (d *MockDriver) ApplyNFTables(script string) error {
	d.mu.Lock()
	d.lastNFT = script
	d.mu.Unlock()
	return os.WriteFile(filepath.Join(d.sandboxDir, "nftables.nft"), []byte(script), 0o640)
}

func (d *MockDriver) ApplyInterfaces(ifaces []config.InterfaceConfig) error {
	raw, err := json.MarshalIndent(ifaces, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "interfaces.json"), raw, 0o640)
}

func (d *MockDriver) ApplyRoutes(routes []config.StaticRoute) error {
	cp := append([]config.StaticRoute(nil), routes...)
	d.mu.Lock()
	d.routes = cp
	d.mu.Unlock()
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "routes.json"), raw, 0o640)
}

func (d *MockDriver) ApplyWireGuard(ifaces []config.WireGuardInterface) error {
	cp := make([]config.WireGuardInterface, len(ifaces))
	for i, w := range ifaces {
		w.DNS = append([]string(nil), w.DNS...)
		w.PrivateKey = "" // never persist raw private key in sandbox JSON
		peers := make([]config.WireGuardPeer, len(w.Peers))
		for j, p := range w.Peers {
			p.AllowedIPs = append([]string(nil), p.AllowedIPs...)
			p.PrivateKey = ""
			p.PresharedKey = ""
			peers[j] = p
		}
		w.Peers = peers
		cp[i] = w
	}
	d.mu.Lock()
	d.wgIfaces = cp
	d.mu.Unlock()
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "wireguard.json"), raw, 0o640)
}

func (d *MockDriver) ListWireGuardStatus() []WireGuardStatus {
	d.mu.RLock()
	ifaces := append([]config.WireGuardInterface(nil), d.wgIfaces...)
	d.mu.RUnlock()

	out := make([]WireGuardStatus, 0, len(ifaces))
	for _, w := range ifaces {
		peers := make([]WireGuardPeerStatus, 0, len(w.Peers))
		for idx, p := range w.Peers {
			connected := w.Enabled && p.Enabled
			hs := ""
			var rx, tx uint64
			if connected {
				hs = "18s ago"
				rx = uint64((idx + 1) * 1048576)
				tx = uint64((idx + 1) * 2621440)
			}
			peers = append(peers, WireGuardPeerStatus{
				ID:              p.ID,
				Name:            p.Name,
				PublicKey:       p.PublicKey,
				Endpoint:        p.Endpoint,
				AllowedIPs:      append([]string(nil), p.AllowedIPs...),
				LatestHandshake: hs,
				RxBytes:         rx,
				TxBytes:         tx,
				Connected:       connected,
			})
		}
		out = append(out, WireGuardStatus{
			ID:         w.ID,
			Interface:  w.Name,
			Enabled:    w.Enabled,
			LinkUp:     w.Enabled,
			ListenPort: w.ListenPort,
			Address:    w.Address,
			PublicKey:  w.PublicKey,
			Peers:      peers,
		})
	}
	return out
}

func (d *MockDriver) ListActiveRoutes() []ActiveRoute {
	out := []ActiveRoute{
		{Name: "Системный маршрут", Destination: "0.0.0.0", Mask: "0.0.0.0", Gateway: "185.12.44.1", Interface: "eth0 (WAN)", Metric: 0, Source: "system"},
		{Name: "Системный маршрут", Destination: "192.168.10.0", Mask: "255.255.255.0", Gateway: "", Interface: "eth1 (LAN)", Metric: 0, Source: "system"},
	}
	d.mu.RLock()
	for _, r := range d.routes {
		if !r.Enabled {
			continue
		}
		dest, mask := splitCIDRMask(r.Network)
		iface := r.Interface
		if iface == "" {
			iface = "eth1"
		}
		name := r.Name
		if name == "" {
			name = "Статический маршрут"
		}
		out = append(out, ActiveRoute{
			Name:        name,
			Destination: dest,
			Mask:        mask,
			Gateway:     r.Gateway,
			Interface:   iface,
			Metric:      r.Metric,
			Source:      "static",
		})
	}
	d.mu.RUnlock()
	return out
}

func (d *MockDriver) GetRuleCounters() map[string]RuleCounter {
	return map[string]RuleCounter{
		"rule_lan_web":       {RuleID: "rule_lan_web", Packets: 14280, Bytes: 18432000, LastUsed: "сейчас"},
		"rule_lan_dns":       {RuleID: "rule_lan_dns", Packets: 3120, Bytes: 249600, LastUsed: "1 мин назад"},
		"rule_block_rdp_out": {RuleID: "rule_block_rdp_out", Packets: 4, Bytes: 256, LastUsed: "2 ч назад"},
	}
}

func splitCIDRMask(cidr string) (string, string) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ipNet == nil {
		return cidr, "255.255.255.0"
	}
	m := net.IP(ipNet.Mask).To4()
	if m == nil {
		return ip.String(), ipNet.Mask.String()
	}
	return ipNet.IP.String(), m.String()
}

func (d *MockDriver) BanIP(ip string, ttl time.Duration, reason string) error {
	if net.ParseIP(ip) == nil {
		return os.ErrInvalid
	}
	now := time.Now()
	d.mu.Lock()
	d.banned[ip] = BannedIP{
		IP:        ip,
		Reason:    reason,
		BannedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	d.mu.Unlock()
	return nil
}

func (d *MockDriver) UnbanIP(ip string) error {
	d.mu.Lock()
	delete(d.banned, ip)
	d.mu.Unlock()
	return nil
}

func (d *MockDriver) ListBannedIPs() []BannedIP {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	res := make([]BannedIP, 0, len(d.banned))
	for ip, b := range d.banned {
		if now.After(b.ExpiresAt) {
			delete(d.banned, ip)
			continue
		}
		res = append(res, b)
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].BannedAt.After(res[j].BannedAt)
	})
	return res
}

func (d *MockDriver) GetInterfaceStats(ifaces []config.InterfaceConfig) []InterfaceStat {
	d.mu.Lock()
	defer d.mu.Unlock()

	t := time.Since(d.startTime).Seconds()
	out := make([]InterfaceStat, 0, len(ifaces))
	for idx, iface := range ifaces {
		if !iface.Enabled {
			out = append(out, InterfaceStat{
				Name:   iface.Name,
				Role:   iface.Role,
				LinkUp: false,
				IPv4:   iface.Address,
			})
			continue
		}
		wave := math.Sin(t*0.7+float64(idx)) + 1.2
		rxMbps := math.Round((18.5*wave+4.2)*100) / 100
		txMbps := math.Round((5.4*wave+1.1)*100) / 100
		if iface.Role == "lan" {
			rxMbps, txMbps = txMbps, rxMbps
		}
		d.rxTotals[iface.Name] += uint64(rxMbps * 125000)
		d.txTotals[iface.Name] += uint64(txMbps * 125000)

		ipv4 := iface.Address
		if ipv4 == "" && iface.Mode == "dhcp" {
			ipv4 = "185.12.44.10/24 (DHCP mock)"
		}
		lat := 0
		if iface.Role == "wan" {
			lat = 12 + idx*7
		}
		out = append(out, InterfaceStat{
			Name:      iface.Name,
			Role:      iface.Role,
			LinkUp:    true,
			IPv4:      ipv4,
			RxBytes:   d.rxTotals[iface.Name],
			TxBytes:   d.txTotals[iface.Name],
			RxMbps:    rxMbps,
			TxMbps:    txMbps,
			LatencyMs: lat,
		})
	}
	return out
}

func (d *MockDriver) AuthorizeSession(sess ActiveSession) error {
	if net.ParseIP(sess.IP) == nil {
		return os.ErrInvalid
	}
	now := time.Now()
	if sess.StartedAt.IsZero() {
		sess.StartedAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(8 * time.Hour)
	}
	sess.Groups = append([]string(nil), sess.Groups...)

	d.mu.Lock()
	d.sessions[sess.IP] = sess
	err := d.writeSessionsLocked()
	d.mu.Unlock()
	return err
}

func (d *MockDriver) RevokeSession(ip string) error {
	if net.ParseIP(ip) == nil {
		return os.ErrInvalid
	}
	d.mu.Lock()
	delete(d.sessions, ip)
	err := d.writeSessionsLocked()
	d.mu.Unlock()
	return err
}

func (d *MockDriver) ListActiveSessions() []ActiveSession {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	changed := false
	res := make([]ActiveSession, 0, len(d.sessions))
	for ip, s := range d.sessions {
		if now.After(s.ExpiresAt) {
			delete(d.sessions, ip)
			changed = true
			continue
		}
		res = append(res, s)
	}
	if changed {
		_ = d.writeSessionsLocked()
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].StartedAt.After(res[j].StartedAt)
	})
	return res
}

func (d *MockDriver) SyncSetElements(setName string, elements []string) error {
	cp := append([]string(nil), elements...)
	d.mu.Lock()
	d.sets[setName] = cp
	raw, err := json.MarshalIndent(d.sets, "", "  ")
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "sets.json"), raw, 0o640)
}

func (d *MockDriver) writeSessionsLocked() error {
	list := make([]ActiveSession, 0, len(d.sessions))
	for _, s := range d.sessions {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].IP < list[j].IP
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "sessions.json"), raw, 0o640)
}

func (d *MockDriver) ApplyQoS(commands []string) error {
	cp := append([]string(nil), commands...)
	d.mu.Lock()
	d.qosCommands = cp
	d.mu.Unlock()
	raw, err := json.MarshalIndent(map[string]any{
		"commands":  cp,
		"updatedAt": time.Now().UTC().Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(d.sandboxDir, "qos.json"), raw, 0o640)
}

func (d *MockDriver) GetQoSStats(ifaces []string) []QoSClassStat {
	d.mu.RLock()
	cmds := append([]string(nil), d.qosCommands...)
	elapsed := uint64(time.Since(d.startTime).Seconds()) + 1
	d.mu.RUnlock()

	if len(ifaces) == 0 {
		ifaces = []string{"eth0"}
	}
	var out []QoSClassStat
	seen := make(map[string]bool)
	for _, cmd := range cmds {
		fields := strings.Fields(cmd)
		// Match: tc class add dev <iface> parent <parent> classid <id> htb rate <rate> ceil <ceil>
		if len(fields) < 12 || fields[0] != "tc" || fields[1] != "class" || fields[2] != "add" {
			continue
		}
		var ifName, parent, classID, rate, ceil string
		for i := 3; i < len(fields)-1; i++ {
			switch fields[i] {
			case "dev":
				ifName = fields[i+1]
			case "parent":
				parent = fields[i+1]
			case "classid":
				classID = fields[i+1]
			case "rate":
				rate = fields[i+1]
			case "ceil":
				ceil = fields[i+1]
			}
		}
		if ifName == "" || classID == "" || classID == "1:1" {
			continue
		}
		key := ifName + "|" + classID
		if seen[key] {
			continue
		}
		seen[key] = true
		mult := uint64(len(out) + 1)
		pkts := elapsed * (120 / mult)
		bytes := pkts * 980
		drops := uint64(0)
		over := uint64(0)
		if classID == "1:999" {
			drops = elapsed / 4
			over = elapsed / 2
		}
		out = append(out, QoSClassStat{
			Interface:  ifName,
			ClassID:    classID,
			Parent:     parent,
			Rate:       rate,
			Ceil:       ceil,
			Bytes:      bytes,
			Packets:    pkts,
			Drops:      drops,
			Overlimits: over,
			Backlog:    0,
		})
	}
	return out
}

func (d *MockDriver) GetLastNFTables() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastNFT
}
