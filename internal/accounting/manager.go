package accounting

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

// HostUsage stores daily and monthly traffic counters and quota state for a host/user.
type HostUsage struct {
	IP           string   `json:"ip"`
	Username     string   `json:"username,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	DailyRx      uint64   `json:"dailyRx"`
	DailyTx      uint64   `json:"dailyTx"`
	MonthlyRx    uint64   `json:"monthlyRx"`
	MonthlyTx    uint64   `json:"monthlyTx"`
	MonthlyTotal uint64   `json:"monthlyTotal"`
	QuotaGB      int      `json:"quotaGb"`
	PercentUsed  float64  `json:"percentUsed"`
	Exceeded     bool     `json:"exceeded"`
	Action       string   `json:"action,omitempty"` // none | throttle | block | log_only
	LastSeen     string   `json:"lastSeen,omitempty"`
}

// UsageStore is the persistent JSON state saved under <dataDir>/usage.json.
type UsageStore struct {
	CurrentDay   string               `json:"currentDay"`
	LastResetKey string               `json:"lastResetKey"`
	Hosts        map[string]HostUsage `json:"hosts"`
	UpdatedAt    string               `json:"updatedAt"`
}

// UsageSnapshot is returned by GET /api/v1/accounting/usage.
type UsageSnapshot struct {
	Enabled         bool        `json:"enabled"`
	ResetDayOfMonth int         `json:"resetDayOfMonth"`
	QuotaAction     string      `json:"quotaAction"`
	QuotaThrottle   int         `json:"quotaThrottleKbps"`
	CurrentDay      string      `json:"currentDay"`
	LastResetKey    string      `json:"lastResetKey"`
	TotalMonthly    uint64      `json:"totalMonthlyBytes"`
	ExceededCount   int         `json:"exceededCount"`
	Hosts           []HostUsage `json:"hosts"`
	UpdatedAt       string      `json:"updatedAt"`
}

// EventSink records accounting events without holding internal locks.
type EventSink func(action, severity, srcIP, user, message string)

type Manager struct {
	drv       driver.SystemDriver
	getCfg    func() *config.Config
	dataDir   string
	usagePath string
	nowFn     func() time.Time

	mu        sync.RWMutex
	store     UsageStore
	prevCT    map[string][2]uint64
	eventSink EventSink
	alerted   map[string]bool
	lastBlock []string
	lastThrot []string
}

func NewManager(drv driver.SystemDriver, getCfg func() *config.Config, dataDir string) *Manager {
	now := time.Now().UTC()
	m := &Manager{
		drv:       drv,
		getCfg:    getCfg,
		dataDir:   dataDir,
		usagePath: filepath.Join(dataDir, "usage.json"),
		nowFn:     func() time.Time { return time.Now().UTC() },
		store: UsageStore{
			CurrentDay:   now.Format("2006-01-02"),
			LastResetKey: billingCycleKey(now, 1),
			Hosts:        make(map[string]HostUsage),
			UpdatedAt:    now.Format(time.RFC3339),
		},
		prevCT:  make(map[string][2]uint64),
		alerted: make(map[string]bool),
	}
	_ = m.loadFromDisk()
	return m
}

func (m *Manager) SetEventSink(fn EventSink) {
	m.mu.Lock()
	m.eventSink = fn
	m.mu.Unlock()
}

func (m *Manager) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.nowFn = fn
	m.mu.Unlock()
}

func (m *Manager) Start(ctx context.Context) {
	for {
		interval := 30 * time.Second
		if m.getCfg != nil {
			if cfg := m.getCfg(); cfg != nil && cfg.Accounting.PollIntervalSec >= 5 {
				interval = time.Duration(cfg.Accounting.PollIntervalSec) * time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			m.PollOnce()
		}
	}
}

func (m *Manager) SyncConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	m.reconcileAndEnforce(cfg)
}

func (m *Manager) PollOnce() {
	if m.getCfg == nil {
		return
	}
	cfg := m.getCfg()
	if cfg == nil || !cfg.Accounting.Enabled {
		return
	}

	if m.drv != nil && m.drv.Mode() == "linux" {
		cur := collectLinuxConntrackBytes()
		if len(cur) > 0 {
			deltas := m.computeConntrackDeltas(cur)
			for ip, d := range deltas {
				if d[0] > 0 || d[1] > 0 {
					m.RecordTraffic(ip, d[0], d[1])
				}
			}
			return
		}
	}

	// Mock / fallback mode: generate realistic incremental traffic for active sessions or sample LAN hosts.
	targets := m.mockTrafficTargets(cfg)
	for idx, ip := range targets {
		rxDelta := uint64((idx + 1) * 180 * 1024)
		txDelta := uint64((idx + 1) * 45 * 1024)
		m.RecordTraffic(ip, rxDelta, txDelta)
	}
}

func (m *Manager) computeConntrackDeltas(cur map[string][2]uint64) map[string][2]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	deltas := make(map[string][2]uint64, len(cur))
	for ip, totals := range cur {
		prev, ok := m.prevCT[ip]
		var rxD, txD uint64
		if !ok {
			rxD, txD = totals[0], totals[1]
		} else {
			if totals[0] >= prev[0] {
				rxD = totals[0] - prev[0]
			} else {
				rxD = totals[0]
			}
			if totals[1] >= prev[1] {
				txD = totals[1] - prev[1]
			} else {
				txD = totals[1]
			}
		}
		deltas[ip] = [2]uint64{rxD, txD}
	}
	m.prevCT = cur
	return deltas
}

func (m *Manager) mockTrafficTargets(cfg *config.Config) []string {
	seen := make(map[string]bool)
	var ips []string
	if m.drv != nil {
		for _, s := range m.drv.ListActiveSessions() {
			if !seen[s.IP] && net.ParseIP(s.IP) != nil {
				seen[s.IP] = true
				ips = append(ips, s.IP)
			}
		}
	}
	for _, r := range cfg.DHCP.Reservations {
		if !seen[r.IP] && net.ParseIP(r.IP) != nil {
			seen[r.IP] = true
			ips = append(ips, r.IP)
		}
	}
	if len(ips) == 0 {
		ips = []string{"192.168.10.101", "192.168.10.102"}
	}
	return ips
}

func (m *Manager) RecordTraffic(ip string, rxDelta, txDelta uint64) {
	if net.ParseIP(ip) == nil {
		return
	}
	var cfg *config.Config
	if m.getCfg != nil {
		cfg = m.getCfg()
	}

	m.mu.Lock()
	now := m.nowFn()
	m.applyRolloverLocked(now, cfg)
	h := m.store.Hosts[ip]
	h.IP = ip
	h.DailyRx += rxDelta
	h.DailyTx += txDelta
	h.MonthlyRx += rxDelta
	h.MonthlyTx += txDelta
	h.MonthlyTotal = h.MonthlyRx + h.MonthlyTx
	h.LastSeen = now.Format(time.RFC3339)
	m.store.Hosts[ip] = h
	m.store.UpdatedAt = now.Format(time.RFC3339)
	m.mu.Unlock()

	if cfg != nil {
		m.reconcileAndEnforce(cfg)
	} else {
		_ = m.saveToDisk()
	}
}

func (m *Manager) GetSnapshot() UsageSnapshot {
	var cfg *config.Config
	if m.getCfg != nil {
		cfg = m.getCfg()
	}
	if cfg != nil {
		m.reconcileMetadataOnly(cfg)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	snap := UsageSnapshot{
		CurrentDay:   m.store.CurrentDay,
		LastResetKey: m.store.LastResetKey,
		UpdatedAt:    m.store.UpdatedAt,
		Hosts:        make([]HostUsage, 0, len(m.store.Hosts)),
	}
	if cfg != nil {
		snap.Enabled = cfg.Accounting.Enabled
		snap.ResetDayOfMonth = cfg.Accounting.ResetDayOfMonth
		if snap.ResetDayOfMonth <= 0 {
			snap.ResetDayOfMonth = 1
		}
		snap.QuotaAction = cfg.Accounting.QuotaAction
		if snap.QuotaAction == "" {
			snap.QuotaAction = "throttle"
		}
		snap.QuotaThrottle = cfg.Accounting.QuotaThrottleKbps
		if snap.QuotaThrottle <= 0 {
			snap.QuotaThrottle = 512
		}
	}
	for _, h := range m.store.Hosts {
		snap.TotalMonthly += h.MonthlyTotal
		if h.Exceeded {
			snap.ExceededCount++
		}
		snap.Hosts = append(snap.Hosts, h)
	}
	sort.Slice(snap.Hosts, func(i, j int) bool {
		if snap.Hosts[i].MonthlyTotal != snap.Hosts[j].MonthlyTotal {
			return snap.Hosts[i].MonthlyTotal > snap.Hosts[j].MonthlyTotal
		}
		return snap.Hosts[i].IP < snap.Hosts[j].IP
	})
	return snap
}

func (m *Manager) Reset(scope string) error {
	var cfg *config.Config
	if m.getCfg != nil {
		cfg = m.getCfg()
	}
	m.mu.Lock()
	now := m.nowFn()
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "daily":
		for ip, h := range m.store.Hosts {
			h.DailyRx = 0
			h.DailyTx = 0
			m.store.Hosts[ip] = h
		}
		m.store.CurrentDay = now.Format("2006-01-02")
	default:
		for ip, h := range m.store.Hosts {
			h.DailyRx = 0
			h.DailyTx = 0
			h.MonthlyRx = 0
			h.MonthlyTx = 0
			h.MonthlyTotal = 0
			h.PercentUsed = 0
			h.Exceeded = false
			h.Action = "none"
			m.store.Hosts[ip] = h
		}
		m.alerted = make(map[string]bool)
		m.store.CurrentDay = now.Format("2006-01-02")
		resetDay := 1
		if cfg != nil && cfg.Accounting.ResetDayOfMonth >= 1 && cfg.Accounting.ResetDayOfMonth <= 28 {
			resetDay = cfg.Accounting.ResetDayOfMonth
		}
		m.store.LastResetKey = billingCycleKey(now, resetDay)
	}
	m.store.UpdatedAt = now.Format(time.RFC3339)
	sink := m.eventSink
	m.mu.Unlock()

	if cfg != nil {
		m.reconcileAndEnforce(cfg)
	} else {
		_ = m.saveToDisk()
	}
	if sink != nil {
		sink("reset", "info", "", "admin", fmt.Sprintf("Traffic accounting counters reset (scope=%s)", scope))
	}
	return nil
}

func (m *Manager) reconcileMetadataOnly(cfg *config.Config) {
	sessions := m.sessionMap()
	m.mu.Lock()
	now := m.nowFn()
	m.applyRolloverLocked(now, cfg)
	m.enrichHostsLocked(cfg, sessions)
	m.mu.Unlock()
}

func (m *Manager) reconcileAndEnforce(cfg *config.Config) {
	sessions := m.sessionMap()

	type pendingAlert struct {
		ip      string
		user    string
		action  string
		quotaGB int
	}
	var alerts []pendingAlert
	var blockIPs, throttleIPs []string

	m.mu.Lock()
	now := m.nowFn()
	m.applyRolloverLocked(now, cfg)
	m.enrichHostsLocked(cfg, sessions)

	action := cfg.Accounting.QuotaAction
	if action == "" {
		action = "throttle"
	}
	for ip, h := range m.store.Hosts {
		if cfg.Accounting.Enabled && h.Exceeded {
			switch action {
			case "block":
				blockIPs = append(blockIPs, ip)
			case "throttle":
				throttleIPs = append(throttleIPs, ip)
			}
			if !m.alerted[ip] {
				m.alerted[ip] = true
				alerts = append(alerts, pendingAlert{
					ip:      ip,
					user:    h.Username,
					action:  action,
					quotaGB: h.QuotaGB,
				})
			}
		} else {
			delete(m.alerted, ip)
		}
	}
	sort.Strings(blockIPs)
	sort.Strings(throttleIPs)

	needSyncBlock := !stringSlicesEqual(m.lastBlock, blockIPs)
	needSyncThrot := !stringSlicesEqual(m.lastThrot, throttleIPs)
	if needSyncBlock {
		m.lastBlock = append([]string(nil), blockIPs...)
	}
	if needSyncThrot {
		m.lastThrot = append([]string(nil), throttleIPs...)
	}
	sink := m.eventSink
	m.mu.Unlock()

	_ = m.saveToDisk()

	if m.drv != nil {
		if needSyncBlock {
			_ = m.drv.SyncSetElements("quota_exceeded_v4", blockIPs)
		}
		if needSyncThrot {
			_ = m.drv.SyncSetElements("quota_throttled_v4", throttleIPs)
		}
	}
	if sink != nil {
		for _, a := range alerts {
			sev := "warn"
			if a.action == "block" {
				sev = "block"
			}
			sink("quota_exceeded", sev, a.ip, a.user,
				fmt.Sprintf("Host %s (%s) exceeded monthly quota %d GB -> action=%s", a.ip, a.user, a.quotaGB, a.action))
		}
	}
}

func (m *Manager) sessionMap() map[string]driver.ActiveSession {
	out := make(map[string]driver.ActiveSession)
	if m.drv == nil {
		return out
	}
	for _, s := range m.drv.ListActiveSessions() {
		out[s.IP] = s
	}
	return out
}

func (m *Manager) applyRolloverLocked(now time.Time, cfg *config.Config) {
	dayKey := now.Format("2006-01-02")
	if m.store.CurrentDay != "" && m.store.CurrentDay != dayKey {
		for ip, h := range m.store.Hosts {
			h.DailyRx = 0
			h.DailyTx = 0
			m.store.Hosts[ip] = h
		}
	}
	m.store.CurrentDay = dayKey

	resetDay := 1
	if cfg != nil && cfg.Accounting.ResetDayOfMonth >= 1 && cfg.Accounting.ResetDayOfMonth <= 28 {
		resetDay = cfg.Accounting.ResetDayOfMonth
	}
	cycleKey := billingCycleKey(now, resetDay)
	if m.store.LastResetKey != "" && m.store.LastResetKey != cycleKey {
		for ip, h := range m.store.Hosts {
			h.DailyRx = 0
			h.DailyTx = 0
			h.MonthlyRx = 0
			h.MonthlyTx = 0
			h.MonthlyTotal = 0
			h.PercentUsed = 0
			h.Exceeded = false
			h.Action = "none"
			m.store.Hosts[ip] = h
		}
		m.alerted = make(map[string]bool)
	}
	m.store.LastResetKey = cycleKey
}

func (m *Manager) enrichHostsLocked(cfg *config.Config, sessions map[string]driver.ActiveSession) {
	if cfg == nil {
		return
	}
	userByID := make(map[string]config.User, len(cfg.Users))
	userByName := make(map[string]config.User, len(cfg.Users))
	for _, u := range cfg.Users {
		userByID[u.ID] = u
		userByName[strings.ToLower(u.Username)] = u
	}
	groupQuota := make(map[string]int, len(cfg.Groups))
	for _, g := range cfg.Groups {
		if g.QuotaGB > 0 {
			groupQuota[g.ID] = g.QuotaGB
			groupQuota[strings.ToLower(g.Name)] = g.QuotaGB
		}
	}
	resByIP := make(map[string]config.DHCPReservation, len(cfg.DHCP.Reservations))
	for _, r := range cfg.DHCP.Reservations {
		resByIP[r.IP] = r
	}

	action := cfg.Accounting.QuotaAction
	if action == "" {
		action = "throttle"
	}

	for ip, h := range m.store.Hosts {
		var uname string
		var groups []string
		if sess, ok := sessions[ip]; ok {
			uname = sess.Username
			groups = append([]string(nil), sess.Groups...)
		} else if res, ok := resByIP[ip]; ok {
			if u, ok2 := userByID[res.UserID]; ok2 {
				uname = u.Username
				groups = append([]string(nil), u.Groups...)
			} else if res.Hostname != "" {
				uname = res.Hostname
			}
		}
		if uname != "" {
			h.Username = uname
			if u, ok := userByName[strings.ToLower(uname)]; ok && len(groups) == 0 {
				groups = append([]string(nil), u.Groups...)
			}
		}
		h.Groups = groups

		quotaGB := 0
		if u, ok := userByName[strings.ToLower(h.Username)]; ok && u.QuotaGB > 0 {
			quotaGB = u.QuotaGB
		} else {
			for _, g := range groups {
				if q := groupQuota[g]; q > 0 && (quotaGB == 0 || q < quotaGB) {
					quotaGB = q
				} else if q := groupQuota[strings.ToLower(g)]; q > 0 && (quotaGB == 0 || q < quotaGB) {
					quotaGB = q
				}
			}
		}
		h.QuotaGB = quotaGB
		h.MonthlyTotal = h.MonthlyRx + h.MonthlyTx
		if quotaGB > 0 {
			quotaBytes := float64(quotaGB) * 1024 * 1024 * 1024
			pct := (float64(h.MonthlyTotal) / quotaBytes) * 100.0
			h.PercentUsed = float64(int(pct*100)) / 100.0
			h.Exceeded = h.MonthlyTotal >= uint64(quotaGB)*1024*1024*1024
		} else {
			h.PercentUsed = 0
			h.Exceeded = false
		}
		if h.Exceeded && cfg.Accounting.Enabled {
			h.Action = action
		} else {
			h.Action = "none"
		}
		m.store.Hosts[ip] = h
	}
}

func billingCycleKey(t time.Time, resetDay int) string {
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	y, mon, d := t.UTC().Date()
	if d < resetDay {
		prev := time.Date(y, mon, 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0)
		return fmt.Sprintf("%04d-%02d-%02d", prev.Year(), prev.Month(), resetDay)
	}
	return fmt.Sprintf("%04d-%02d-%02d", y, mon, resetDay)
}

func (m *Manager) loadFromDisk() error {
	raw, err := os.ReadFile(m.usagePath)
	if err != nil {
		return err
	}
	var loaded UsageStore
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if loaded.Hosts == nil {
		loaded.Hosts = make(map[string]HostUsage)
	}
	m.mu.Lock()
	m.store = loaded
	m.mu.Unlock()
	return nil
}

func (m *Manager) saveToDisk() error {
	if m.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.dataDir, 0o750); err != nil {
		return err
	}
	m.mu.RLock()
	raw, err := json.MarshalIndent(m.store, "", "  ")
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := m.usagePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, m.usagePath)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
