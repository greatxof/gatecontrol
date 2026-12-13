package driver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

// LinuxDriver applies rules directly to Linux nftables / iproute2 / /proc/net/dev.
type LinuxDriver struct {
	mu       sync.RWMutex
	lastNFT  string
	wgIfaces []config.WireGuardInterface
	banned   map[string]BannedIP
	sessions map[string]ActiveSession
	prevRx   map[string]uint64
	prevTx   map[string]uint64
	prevAt   time.Time
}

func NewLinuxDriver() *LinuxDriver {
	return &LinuxDriver{
		banned:   make(map[string]BannedIP),
		sessions: make(map[string]ActiveSession),
		prevRx:   make(map[string]uint64),
		prevTx:   make(map[string]uint64),
	}
}

func (d *LinuxDriver) Mode() string { return "linux" }

func (d *LinuxDriver) ApplyNFTables(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	d.mu.Lock()
	d.lastNFT = script
	d.mu.Unlock()
	return nil
}

func (d *LinuxDriver) ApplyInterfaces(ifaces []config.InterfaceConfig) error {
	for _, iface := range ifaces {
		if iface.Name == "" {
			continue
		}
		if !iface.Enabled {
			_ = exec.Command("ip", "link", "set", "dev", iface.Name, "down").Run()
			continue
		}
		_ = exec.Command("ip", "link", "set", "dev", iface.Name, "up").Run()
		if iface.Mode == "static" && iface.Address != "" {
			_ = exec.Command("ip", "addr", "flush", "dev", iface.Name, "scope", "global").Run()
			if err := exec.Command("ip", "addr", "add", iface.Address, "dev", iface.Name).Run(); err != nil {
				return fmt.Errorf("ip addr add %s on %s: %w", iface.Address, iface.Name, err)
			}
			if iface.Gateway != "" {
				_ = exec.Command("ip", "route", "replace", "default", "via", iface.Gateway, "dev", iface.Name).Run()
			}
		}
	}
	return nil
}

func (d *LinuxDriver) ApplyRoutes(routes []config.StaticRoute) error {
	for _, r := range routes {
		if !r.Enabled || strings.TrimSpace(r.Network) == "" {
			continue
		}
		args := []string{"route", "replace", strings.TrimSpace(r.Network)}
		if gw := strings.TrimSpace(r.Gateway); gw != "" {
			args = append(args, "via", gw)
		}
		if iface := strings.TrimSpace(r.Interface); iface != "" {
			args = append(args, "dev", iface)
		}
		if r.Metric > 0 {
			args = append(args, "metric", strconv.Itoa(r.Metric))
		}
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (d *LinuxDriver) ApplyWireGuard(ifaces []config.WireGuardInterface) error {
	cp := append([]config.WireGuardInterface(nil), ifaces...)
	d.mu.Lock()
	d.wgIfaces = cp
	d.mu.Unlock()

	for _, w := range ifaces {
		name := strings.TrimSpace(w.Name)
		if name == "" {
			continue
		}
		if !w.Enabled {
			_ = exec.Command("ip", "link", "set", "dev", name, "down").Run()
			continue
		}
		if err := exec.Command("ip", "link", "show", "dev", name).Run(); err != nil {
			if out, err := exec.Command("ip", "link", "add", "dev", name, "type", "wireguard").CombinedOutput(); err != nil {
				return fmt.Errorf("ip link add %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
			}
		}
		if w.Address != "" {
			_ = exec.Command("ip", "addr", "replace", w.Address, "dev", name).Run()
		}
		if w.MTU > 0 {
			_ = exec.Command("ip", "link", "set", "dev", name, "mtu", strconv.Itoa(w.MTU)).Run()
		}
		if w.PrivateKey != "" {
			confText := buildWGSetConf(w)
			tmpFile, err := os.CreateTemp("", "gc-wg-*.conf")
			if err != nil {
				return fmt.Errorf("wg temp conf: %w", err)
			}
			tmpPath := tmpFile.Name()
			_ = tmpFile.Chmod(0o600)
			_, writeErr := tmpFile.WriteString(confText)
			_ = tmpFile.Close()
			if writeErr != nil {
				_ = os.Remove(tmpPath)
				return writeErr
			}
			out, setErr := exec.Command("wg", "setconf", name, tmpPath).CombinedOutput()
			_ = os.Remove(tmpPath)
			if setErr != nil {
				return fmt.Errorf("wg setconf %s: %w (%s)", name, setErr, strings.TrimSpace(string(out)))
			}
		}
		if out, err := exec.Command("ip", "link", "set", "dev", name, "up").CombinedOutput(); err != nil {
			return fmt.Errorf("ip link up %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (d *LinuxDriver) ListWireGuardStatus() []WireGuardStatus {
	d.mu.RLock()
	configured := append([]config.WireGuardInterface(nil), d.wgIfaces...)
	d.mu.RUnlock()

	out, err := exec.Command("wg", "show", "all", "dump").Output()
	if err != nil {
		return parseWGShowDump("", configured)
	}
	return parseWGShowDump(string(out), configured)
}

func buildWGSetConf(w config.WireGuardInterface) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", strings.TrimSpace(w.PrivateKey)))
	if w.ListenPort > 0 {
		b.WriteString(fmt.Sprintf("ListenPort = %d\n", w.ListenPort))
	}
	for _, p := range w.Peers {
		if !p.Enabled || strings.TrimSpace(p.PublicKey) == "" {
			continue
		}
		b.WriteString("\n[Peer]\n")
		b.WriteString(fmt.Sprintf("PublicKey = %s\n", strings.TrimSpace(p.PublicKey)))
		if strings.TrimSpace(p.PresharedKey) != "" {
			b.WriteString(fmt.Sprintf("PresharedKey = %s\n", strings.TrimSpace(p.PresharedKey)))
		}
		if len(p.AllowedIPs) > 0 {
			b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", ")))
		}
		if strings.TrimSpace(p.Endpoint) != "" {
			b.WriteString(fmt.Sprintf("Endpoint = %s\n", strings.TrimSpace(p.Endpoint)))
		}
		if p.PersistentKeepalive > 0 {
			b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", p.PersistentKeepalive))
		}
	}
	return b.String()
}

func parseWGShowDump(output string, configured []config.WireGuardInterface) []WireGuardStatus {
	cfgByName := make(map[string]config.WireGuardInterface, len(configured))
	peerMeta := make(map[string]config.WireGuardPeer)
	for _, w := range configured {
		cfgByName[w.Name] = w
		for _, p := range w.Peers {
			peerMeta[p.PublicKey] = p
		}
	}

	byIface := make(map[string]*WireGuardStatus)
	var order []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) == 5 {
			// Interface line: iface, privkey, pubkey, listen-port, fwmark
			ifaceName := fields[0]
			port, _ := strconv.Atoi(fields[3])
			w := cfgByName[ifaceName]
			st := &WireGuardStatus{
				ID:         w.ID,
				Interface:  ifaceName,
				Enabled:    w.Enabled,
				LinkUp:     true,
				ListenPort: port,
				Address:    w.Address,
				PublicKey:  fields[2],
				Peers:      []WireGuardPeerStatus{},
			}
			byIface[ifaceName] = st
			order = append(order, ifaceName)
		} else if len(fields) >= 9 {
			// Peer line: iface, pubkey, psk, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive
			ifaceName := fields[0]
			st, ok := byIface[ifaceName]
			if !ok {
				continue
			}
			pub := fields[1]
			ep := fields[3]
			if ep == "(none)" {
				ep = ""
			}
			var allowed []string
			if fields[4] != "(none)" && fields[4] != "" {
				allowed = strings.Split(fields[4], ",")
			}
			hsSec, _ := strconv.ParseInt(fields[5], 10, 64)
			rx, _ := strconv.ParseUint(fields[6], 10, 64)
			tx, _ := strconv.ParseUint(fields[7], 10, 64)
			hsText := ""
			connected := false
			if hsSec > 0 {
				ago := time.Since(time.Unix(hsSec, 0)).Round(time.Second)
				if ago < 0 {
					ago = 0
				}
				hsText = ago.String() + " ago"
				connected = ago < 3*time.Minute
			}
			meta := peerMeta[pub]
			st.Peers = append(st.Peers, WireGuardPeerStatus{
				ID:              meta.ID,
				Name:            meta.Name,
				PublicKey:       pub,
				Endpoint:        ep,
				AllowedIPs:      allowed,
				LatestHandshake: hsText,
				RxBytes:         rx,
				TxBytes:         tx,
				Connected:       connected,
			})
		}
	}

	out := make([]WireGuardStatus, 0, len(configured))
	seen := make(map[string]bool)
	for _, name := range order {
		seen[name] = true
		out = append(out, *byIface[name])
	}
	for _, w := range configured {
		if seen[w.Name] {
			continue
		}
		peers := make([]WireGuardPeerStatus, 0, len(w.Peers))
		for _, p := range w.Peers {
			peers = append(peers, WireGuardPeerStatus{
				ID:         p.ID,
				Name:       p.Name,
				PublicKey:  p.PublicKey,
				Endpoint:   p.Endpoint,
				AllowedIPs: append([]string(nil), p.AllowedIPs...),
			})
		}
		out = append(out, WireGuardStatus{
			ID:         w.ID,
			Interface:  w.Name,
			Enabled:    w.Enabled,
			LinkUp:     false,
			ListenPort: w.ListenPort,
			Address:    w.Address,
			PublicKey:  w.PublicKey,
			Peers:      peers,
		})
	}
	return out
}

func (d *LinuxDriver) ListActiveRoutes() []ActiveRoute {
	out, err := exec.Command("ip", "-j", "route", "show").Output()
	if err != nil {
		return nil
	}
	var raw []struct {
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
		Metric  int    `json:"metric"`
		Proto   string `json:"protocol"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil
	}
	routes := make([]ActiveRoute, 0, len(raw))
	for _, r := range raw {
		dst := r.Dst
		mask := "255.255.255.0"
		if dst == "default" {
			dst = "0.0.0.0"
			mask = "0.0.0.0"
		} else if strings.Contains(dst, "/") {
			if _, ipNet, err := net.ParseCIDR(dst); err == nil {
				dst = ipNet.IP.String()
				if m := net.IP(ipNet.Mask).To4(); m != nil {
					mask = m.String()
				}
			}
		} else {
			mask = "255.255.255.255"
		}
		src := "system"
		name := "Системный маршрут"
		if r.Proto == "static" {
			src = "static"
			name = "Статический маршрут"
		}
		routes = append(routes, ActiveRoute{
			Name:        name,
			Destination: dst,
			Mask:        mask,
			Gateway:     r.Gateway,
			Interface:   r.Dev,
			Metric:      r.Metric,
			Source:      src,
		})
	}
	return routes
}

func (d *LinuxDriver) GetRuleCounters() map[string]RuleCounter {
	out, err := exec.Command("nft", "-j", "list", "table", "inet", "gatecontrol").Output()
	if err != nil {
		return map[string]RuleCounter{}
	}
	var doc struct {
		NFTables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return map[string]RuleCounter{}
	}
	res := make(map[string]RuleCounter)
	for _, item := range doc.NFTables {
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		for _, rawExpr := range item.Rule.Expr {
			var box struct {
				Counter *struct {
					Packets uint64 `json:"packets"`
					Bytes   uint64 `json:"bytes"`
				} `json:"counter"`
			}
			if json.Unmarshal(rawExpr, &box) == nil && box.Counter != nil {
				res[item.Rule.Comment] = RuleCounter{
					RuleID:   item.Rule.Comment,
					Packets:  box.Counter.Packets,
					Bytes:    box.Counter.Bytes,
					LastUsed: "active",
				}
			}
		}
	}
	return res
}

func (d *LinuxDriver) BanIP(ip string, ttl time.Duration, reason string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP %q", ip)
	}
	secs := int(ttl.Seconds())
	if secs <= 0 {
		secs = 3600
	}
	elem := fmt.Sprintf("{ %s timeout %ds }", ip, secs)
	cmd := exec.Command("nft", "add", "element", "inet", "gatecontrol", "wan_autobanned_v4", elem)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft ban %s: %w (%s)", ip, err, strings.TrimSpace(stderr.String()))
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

func (d *LinuxDriver) UnbanIP(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP %q", ip)
	}
	elem := fmt.Sprintf("{ %s }", ip)
	_ = exec.Command("nft", "delete", "element", "inet", "gatecontrol", "wan_autobanned_v4", elem).Run()
	d.mu.Lock()
	delete(d.banned, ip)
	d.mu.Unlock()
	return nil
}

func (d *LinuxDriver) ListBannedIPs() []BannedIP {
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

func (d *LinuxDriver) GetInterfaceStats(ifaces []config.InterfaceConfig) []InterfaceStat {
	raw, err := os.ReadFile("/proc/net/dev")
	rxMap := make(map[string]uint64)
	txMap := make(map[string]uint64)
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, ":") {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			name := strings.TrimSpace(parts[0])
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				rx, _ := strconv.ParseUint(fields[0], 10, 64)
				tx, _ := strconv.ParseUint(fields[8], 10, 64)
				rxMap[name] = rx
				txMap[name] = tx
			}
		}
	}

	now := time.Now()
	d.mu.Lock()
	dt := now.Sub(d.prevAt).Seconds()
	if d.prevAt.IsZero() || dt <= 0 {
		dt = 1
	}

	out := make([]InterfaceStat, 0, len(ifaces))
	for _, iface := range ifaces {
		rx := rxMap[iface.Name]
		tx := txMap[iface.Name]
		var rxMbps, txMbps float64
		if prevR, ok := d.prevRx[iface.Name]; ok && rx >= prevR {
			rxMbps = float64(rx-prevR) * 8 / (dt * 1_000_000)
		}
		if prevT, ok := d.prevTx[iface.Name]; ok && tx >= prevT {
			txMbps = float64(tx-prevT) * 8 / (dt * 1_000_000)
		}
		d.prevRx[iface.Name] = rx
		d.prevTx[iface.Name] = tx
		out = append(out, InterfaceStat{
			Name:    iface.Name,
			Role:    iface.Role,
			LinkUp:  iface.Enabled,
			IPv4:    iface.Address,
			RxBytes: rx,
			TxBytes: tx,
			RxMbps:  rxMbps,
			TxMbps:  txMbps,
		})
	}
	d.prevAt = now
	d.mu.Unlock()
	return out
}

func (d *LinuxDriver) AuthorizeSession(sess ActiveSession) error {
	if net.ParseIP(sess.IP) == nil {
		return fmt.Errorf("invalid IP %q", sess.IP)
	}
	now := time.Now()
	if sess.StartedAt.IsZero() {
		sess.StartedAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(8 * time.Hour)
	}
	secs := int(time.Until(sess.ExpiresAt).Seconds())
	if secs <= 0 {
		secs = 60
	}
	elem := fmt.Sprintf("{ %s timeout %ds }", sess.IP, secs)
	if out, err := exec.Command("nft", "add", "element", "inet", "gatecontrol", "authorized_hosts_v4", elem).CombinedOutput(); err != nil {
		return fmt.Errorf("nft authorize %s: %w (%s)", sess.IP, err, strings.TrimSpace(string(out)))
	}
	for _, g := range sess.Groups {
		setName := "group_" + sanitizeSetIdent(g) + "_v4"
		_ = exec.Command("nft", "add", "element", "inet", "gatecontrol", setName, elem).Run()
	}

	sess.Groups = append([]string(nil), sess.Groups...)
	d.mu.Lock()
	d.sessions[sess.IP] = sess
	d.mu.Unlock()
	return nil
}

func (d *LinuxDriver) RevokeSession(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP %q", ip)
	}
	elem := fmt.Sprintf("{ %s }", ip)
	_ = exec.Command("nft", "delete", "element", "inet", "gatecontrol", "authorized_hosts_v4", elem).Run()

	d.mu.Lock()
	if sess, ok := d.sessions[ip]; ok {
		for _, g := range sess.Groups {
			setName := "group_" + sanitizeSetIdent(g) + "_v4"
			_ = exec.Command("nft", "delete", "element", "inet", "gatecontrol", setName, elem).Run()
		}
		delete(d.sessions, ip)
	}
	d.mu.Unlock()
	return nil
}

func (d *LinuxDriver) ListActiveSessions() []ActiveSession {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	res := make([]ActiveSession, 0, len(d.sessions))
	for ip, s := range d.sessions {
		if now.After(s.ExpiresAt) {
			delete(d.sessions, ip)
			continue
		}
		res = append(res, s)
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].StartedAt.After(res[j].StartedAt)
	})
	return res
}

func (d *LinuxDriver) SyncSetElements(setName string, elements []string) error {
	cleanSet := sanitizeSetIdent(setName)
	if out, err := exec.Command("nft", "flush", "set", "inet", "gatecontrol", cleanSet).CombinedOutput(); err != nil {
		return fmt.Errorf("nft flush set %s: %w (%s)", cleanSet, err, strings.TrimSpace(string(out)))
	}
	if len(elements) == 0 {
		return nil
	}
	elemExpr := "{ " + strings.Join(elements, ", ") + " }"
	if out, err := exec.Command("nft", "add", "element", "inet", "gatecontrol", cleanSet, elemExpr).CombinedOutput(); err != nil {
		return fmt.Errorf("nft add elements to %s: %w (%s)", cleanSet, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sanitizeSetIdent(s string) string {
	var out strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			out.WriteRune(r)
		} else {
			out.WriteRune('_')
		}
	}
	return out.String()
}

func (d *LinuxDriver) ApplyQoS(commands []string) error {
	for _, cmdLine := range commands {
		fields := strings.Fields(strings.TrimSpace(cmdLine))
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "tc" {
			return fmt.Errorf("unsupported qos command %q", cmdLine)
		}
		isDelete := len(fields) >= 3 && fields[1] == "qdisc" && fields[2] == "del"
		out, err := exec.Command(fields[0], fields[1:]...).CombinedOutput()
		if err != nil {
			if isDelete {
				continue
			}
			return fmt.Errorf("tc command %q failed: %w (%s)", cmdLine, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (d *LinuxDriver) GetQoSStats(ifaces []string) []QoSClassStat {
	var out []QoSClassStat
	for _, ifName := range ifaces {
		name := strings.TrimSpace(ifName)
		if name == "" {
			continue
		}
		raw, err := exec.Command("tc", "-s", "-j", "class", "show", "dev", name).Output()
		if err != nil {
			continue
		}
		out = append(out, parseTCClassStatsJSON(name, raw)...)
	}
	return out
}

func parseTCClassStatsJSON(iface string, raw []byte) []QoSClassStat {
	var entries []struct {
		Kind       string `json:"kind"`
		Handle     string `json:"handle"`
		Parent     string `json:"parent"`
		Bytes      uint64 `json:"bytes"`
		Packets    uint64 `json:"packets"`
		Drops      uint64 `json:"drops"`
		Overlimits uint64 `json:"overlimits"`
		Backlog    uint64 `json:"backlog"`
		Options    *struct {
			Rate string `json:"rate"`
			Ceil string `json:"ceil"`
		} `json:"options"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	out := make([]QoSClassStat, 0, len(entries))
	for _, e := range entries {
		if e.Handle == "" || e.Handle == "1:1" {
			continue
		}
		st := QoSClassStat{
			Interface:  iface,
			ClassID:    e.Handle,
			Parent:     e.Parent,
			Bytes:      e.Bytes,
			Packets:    e.Packets,
			Drops:      e.Drops,
			Overlimits: e.Overlimits,
			Backlog:    e.Backlog,
		}
		if e.Options != nil {
			st.Rate = e.Options.Rate
			st.Ceil = e.Options.Ceil
		}
		out = append(out, st)
	}
	return out
}

func (d *LinuxDriver) GetLastNFTables() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastNFT
}
