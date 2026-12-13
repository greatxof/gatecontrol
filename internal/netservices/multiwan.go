package netservices

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

// WANChannelState represents the health state of a WAN channel.
type WANChannelState string

const (
	StateUp       WANChannelState = "up"
	StateDegraded WANChannelState = "degraded"
	StateDown     WANChannelState = "down"
	StateDisabled WANChannelState = "disabled"
)

// WANChannelStatus describes the live status and probe metrics of a WAN channel.
type WANChannelStatus struct {
	ID              string          `json:"id"`
	Interface       string          `json:"interface"`
	Name            string          `json:"name"`
	Gateway         string          `json:"gateway"`
	Priority        int             `json:"priority"`
	Weight          int             `json:"weight"`
	Enabled         bool            `json:"enabled"`
	State           WANChannelState `json:"state"`
	Active          bool            `json:"active"`
	SimulatedDown   bool            `json:"simulatedDown,omitempty"`
	LatencyMs       int             `json:"latencyMs"`
	ConsecutiveOK   int             `json:"consecutiveOk"`
	ConsecutiveFail int             `json:"consecutiveFail"`
	LastProbe       string          `json:"lastProbe,omitempty"`
	LastError       string          `json:"lastError,omitempty"`
}

// MultiWANStatus is the aggregate runtime status returned by the API.
type MultiWANStatus struct {
	Enabled          bool               `json:"enabled"`
	Mode             string             `json:"mode"`
	ActiveChannelID  string             `json:"activeChannelId"`
	ActiveInterface  string             `json:"activeInterface"`
	ActiveGateway    string             `json:"activeGateway"`
	FailThreshold    int                `json:"failThreshold"`
	RecoverThreshold int                `json:"recoverThreshold"`
	IntervalSec      int                `json:"intervalSec"`
	ProbeTargets     []string           `json:"probeTargets"`
	LastProbe        string             `json:"lastProbe,omitempty"`
	Channels         []WANChannelStatus `json:"channels"`
}

// ProbeFunc probes a WAN channel against the configured targets and returns RTT in ms or an error.
type ProbeFunc func(ctx context.Context, ch config.MultiWANChannel, targets []string) (int, error)

// MultiWANEventSink receives Multi-WAN state transition events outside internal locks.
type MultiWANEventSink func(action, severity, target, message string)

type pendingEvent struct {
	action   string
	severity string
	target   string
	message  string
}

// MultiWANManager monitors WAN channels and performs automatic failover via SystemDriver.ApplyRoutes.
type MultiWANManager struct {
	drv       driver.SystemDriver
	getConfig func() *config.Config

	mu              sync.RWMutex
	channels        map[string]*WANChannelStatus
	order           []string
	simulatedDown   map[string]bool
	forcedChannelID string
	activeChannelID string
	lastProbe       time.Time
	probeFn         ProbeFunc
	eventSink       MultiWANEventSink
}

// NewMultiWANManager creates a MultiWANManager wired to a SystemDriver and config getter.
func NewMultiWANManager(drv driver.SystemDriver, getConfig func() *config.Config) *MultiWANManager {
	m := &MultiWANManager{
		drv:           drv,
		getConfig:     getConfig,
		channels:      make(map[string]*WANChannelStatus),
		simulatedDown: make(map[string]bool),
	}
	m.probeFn = m.defaultProbe
	if getConfig != nil {
		if cfg := getConfig(); cfg != nil {
			m.SyncConfig(cfg)
		}
	}
	return m
}

// SetEventSink registers a callback for WAN up/down/failover events.
func (m *MultiWANManager) SetEventSink(sink MultiWANEventSink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.eventSink = sink
}

// SetProbeFunc overrides the default probe implementation (primarily for unit tests).
func (m *MultiWANManager) SetProbeFunc(fn ProbeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.probeFn = fn
	} else {
		m.probeFn = m.defaultProbe
	}
}

// SyncConfig reconciles internal channel tracking with the latest configuration.
func (m *MultiWANManager) SyncConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	defs := resolveChannels(cfg)
	nextMap := make(map[string]*WANChannelStatus, len(defs))
	order := make([]string, 0, len(defs))

	for _, ch := range defs {
		order = append(order, ch.ID)
		prev, exists := m.channels[ch.ID]
		st := &WANChannelStatus{
			ID:            ch.ID,
			Interface:     ch.Interface,
			Name:          ch.Name,
			Gateway:       ch.Gateway,
			Priority:      ch.Priority,
			Weight:        ch.Weight,
			Enabled:       ch.Enabled,
			SimulatedDown: m.simulatedDown[ch.ID],
		}
		if !ch.Enabled {
			st.State = StateDisabled
		} else if exists && prev.State != StateDisabled {
			st.State = prev.State
			st.LatencyMs = prev.LatencyMs
			st.ConsecutiveOK = prev.ConsecutiveOK
			st.ConsecutiveFail = prev.ConsecutiveFail
			st.LastProbe = prev.LastProbe
			st.LastError = prev.LastError
		} else {
			st.State = StateUp
		}
		nextMap[ch.ID] = st
	}
	m.channels = nextMap
	m.order = order
	if m.activeChannelID == "" || nextMap[m.activeChannelID] == nil || !nextMap[m.activeChannelID].Enabled {
		m.activeChannelID = selectBestChannelLocked(nextMap, order, m.forcedChannelID)
	}
	for id, st := range nextMap {
		st.Active = (id == m.activeChannelID)
	}
}

// SetSimulatedDown marks a channel as simulated down/up for mock testing.
func (m *MultiWANManager) SetSimulatedDown(channelID string, down bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.channels[channelID]; !ok {
		return fmt.Errorf("wan channel %q not found", channelID)
	}
	if down {
		m.simulatedDown[channelID] = true
	} else {
		delete(m.simulatedDown, channelID)
	}
	m.channels[channelID].SimulatedDown = down
	return nil
}

// ForceActiveChannel pins a specific enabled, non-down channel as active and triggers route application.
func (m *MultiWANManager) ForceActiveChannel(ctx context.Context, channelID string) (MultiWANStatus, error) {
	m.mu.Lock()
	st, ok := m.channels[channelID]
	if !ok {
		m.mu.Unlock()
		return MultiWANStatus{}, fmt.Errorf("wan channel %q not found", channelID)
	}
	if !st.Enabled || st.State == StateDown {
		m.mu.Unlock()
		return MultiWANStatus{}, fmt.Errorf("wan channel %q is not available", channelID)
	}
	m.forcedChannelID = channelID
	m.mu.Unlock()
	return m.ProbeNow(ctx)
}

// Start runs the periodic Multi-WAN health probe loop until ctx is cancelled.
func (m *MultiWANManager) Start(ctx context.Context) {
	for {
		interval := 10 * time.Second
		if m.getConfig != nil {
			if cfg := m.getConfig(); cfg != nil && cfg.MultiWAN.IntervalSec > 0 {
				interval = time.Duration(cfg.MultiWAN.IntervalSec) * time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			_, _ = m.ProbeNow(ctx)
		}
	}
}

// ProbeNow probes all enabled WAN channels, updates hysteresis state, switches active gateway if needed,
// and dispatches events and route updates without holding internal mutexes.
func (m *MultiWANManager) ProbeNow(ctx context.Context) (MultiWANStatus, error) {
	if m.getConfig == nil {
		return m.Status(), nil
	}
	cfg := m.getConfig()
	if cfg == nil {
		return m.Status(), nil
	}
	m.SyncConfig(cfg)

	m.mu.RLock()
	mw := cfg.MultiWAN
	failThresh := mw.FailThreshold
	if failThresh <= 0 {
		failThresh = 3
	}
	recThresh := mw.RecoverThreshold
	if recThresh <= 0 {
		recThresh = 2
	}
	targets := append([]string(nil), mw.ProbeTargets...)
	if len(targets) == 0 {
		targets = []string{"1.1.1.1"}
	}
	probeFn := m.probeFn
	defs := resolveChannels(cfg)
	simMap := make(map[string]bool, len(m.simulatedDown))
	for k, v := range m.simulatedDown {
		simMap[k] = v
	}
	m.mu.RUnlock()

	type probeResult struct {
		ch  config.MultiWANChannel
		rtt int
		err error
	}
	results := make([]probeResult, 0, len(defs))
	for _, ch := range defs {
		if !ch.Enabled {
			continue
		}
		if simMap[ch.ID] {
			results = append(results, probeResult{ch: ch, err: fmt.Errorf("simulated link down")})
			continue
		}
		rtt, err := probeFn(ctx, ch, targets)
		results = append(results, probeResult{ch: ch, rtt: rtt, err: err})
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	m.mu.Lock()
	m.lastProbe = now
	var eventsOut []pendingEvent
	for _, res := range results {
		st, ok := m.channels[res.ch.ID]
		if !ok {
			continue
		}
		st.LastProbe = nowStr
		prevState := st.State
		if res.err != nil {
			st.ConsecutiveOK = 0
			st.ConsecutiveFail++
			st.LastError = res.err.Error()
			st.LatencyMs = 0
			if st.ConsecutiveFail >= failThresh {
				st.State = StateDown
				if prevState != StateDown {
					eventsOut = append(eventsOut, pendingEvent{
						action:   "wan_down",
						severity: "error",
						target:   st.Interface,
						message:  fmt.Sprintf("WAN channel %s (%s) marked DOWN after %d failed probes: %s", st.Name, st.Interface, st.ConsecutiveFail, st.LastError),
					})
				}
			} else if prevState != StateDown {
				st.State = StateDegraded
			}
		} else {
			st.ConsecutiveFail = 0
			st.ConsecutiveOK++
			st.LastError = ""
			st.LatencyMs = res.rtt
			if prevState == StateDown {
				if st.ConsecutiveOK >= recThresh {
					st.State = StateUp
					eventsOut = append(eventsOut, pendingEvent{
						action:   "wan_recovered",
						severity: "info",
						target:   st.Interface,
						message:  fmt.Sprintf("WAN channel %s (%s) recovered (RTT %dms)", st.Name, st.Interface, st.LatencyMs),
					})
				}
			} else {
				st.State = StateUp
			}
		}
	}

	prevActive := m.activeChannelID
	nextActive := prevActive
	if mw.Enabled {
		if m.forcedChannelID != "" {
			if fst, ok := m.channels[m.forcedChannelID]; !ok || !fst.Enabled || fst.State == StateDown {
				m.forcedChannelID = ""
			}
		}
		nextActive = selectBestChannelLocked(m.channels, m.order, m.forcedChannelID)
	}
	m.activeChannelID = nextActive
	for id, st := range m.channels {
		st.Active = (id == nextActive)
	}

	var activeCh *WANChannelStatus
	if st, ok := m.channels[nextActive]; ok {
		cp := *st
		activeCh = &cp
	}
	if mw.Enabled && nextActive != "" && nextActive != prevActive && activeCh != nil {
		eventsOut = append(eventsOut, pendingEvent{
			action:   "wan_failover",
			severity: "warn",
			target:   activeCh.Interface,
			message:  fmt.Sprintf("Active WAN switched from %q to %s (%s, gw %s)", prevActive, activeCh.Name, activeCh.Interface, activeCh.Gateway),
		})
	}
	sink := m.eventSink
	m.mu.Unlock()

	var applyErr error
	if mw.Enabled && nextActive != "" && nextActive != prevActive && activeCh != nil && m.drv != nil {
		routes := buildActiveRoutes(activeCh, cfg.Routing.StaticRoutes)
		applyErr = m.drv.ApplyRoutes(routes)
	}

	if sink != nil {
		for _, ev := range eventsOut {
			sink(ev.action, ev.severity, ev.target, ev.message)
		}
	}

	return m.Status(), applyErr
}

// Status returns a snapshot of the Multi-WAN manager state.
func (m *MultiWANManager) Status() MultiWANStatus {
	cfg := (*config.Config)(nil)
	if m.getConfig != nil {
		cfg = m.getConfig()
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	out := MultiWANStatus{
		Channels: make([]WANChannelStatus, 0, len(m.order)),
	}
	if cfg != nil {
		out.Enabled = cfg.MultiWAN.Enabled
		out.Mode = cfg.MultiWAN.Mode
		if out.Mode == "" {
			out.Mode = "failover"
		}
		out.FailThreshold = cfg.MultiWAN.FailThreshold
		if out.FailThreshold <= 0 {
			out.FailThreshold = 3
		}
		out.RecoverThreshold = cfg.MultiWAN.RecoverThreshold
		if out.RecoverThreshold <= 0 {
			out.RecoverThreshold = 2
		}
		out.IntervalSec = cfg.MultiWAN.IntervalSec
		if out.IntervalSec <= 0 {
			out.IntervalSec = 10
		}
		out.ProbeTargets = append([]string(nil), cfg.MultiWAN.ProbeTargets...)
	}
	if !m.lastProbe.IsZero() {
		out.LastProbe = m.lastProbe.Format(time.RFC3339)
	}
	out.ActiveChannelID = m.activeChannelID
	for _, id := range m.order {
		if st, ok := m.channels[id]; ok {
			out.Channels = append(out.Channels, *st)
			if st.Active {
				out.ActiveInterface = st.Interface
				out.ActiveGateway = st.Gateway
			}
		}
	}
	return out
}

func (m *MultiWANManager) defaultProbe(ctx context.Context, ch config.MultiWANChannel, targets []string) (int, error) {
	if m.drv != nil && m.drv.Mode() != "linux" {
		if ch.Priority <= 1 {
			return 14, nil
		}
		return 26, nil
	}
	for _, target := range targets {
		addr := strings.TrimSpace(target)
		if addr == "" {
			continue
		}
		if !strings.Contains(addr, ":") {
			addr = net.JoinHostPort(addr, "53")
		}
		start := time.Now()
		dialer := net.Dialer{Timeout: 2 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			rtt := int(time.Since(start).Milliseconds())
			if rtt < 1 {
				rtt = 1
			}
			return rtt, nil
		}
	}
	return 0, fmt.Errorf("all probe targets unreachable")
}

func resolveChannels(cfg *config.Config) []config.MultiWANChannel {
	if len(cfg.MultiWAN.Channels) > 0 {
		out := make([]config.MultiWANChannel, 0, len(cfg.MultiWAN.Channels))
		for i, ch := range cfg.MultiWAN.Channels {
			if ch.ID == "" {
				ch.ID = fmt.Sprintf("wan%d", i+1)
			}
			if ch.Name == "" {
				ch.Name = ch.Interface
			}
			if ch.Priority <= 0 {
				ch.Priority = i + 1
			}
			if ch.Weight <= 0 {
				ch.Weight = 100
			}
			out = append(out, ch)
		}
		return out
	}
	// Fallback: derive from Interfaces with Role == "wan"
	out := make([]config.MultiWANChannel, 0, 2)
	for i, iface := range cfg.Interfaces {
		if iface.Role != "wan" {
			continue
		}
		id := iface.ID
		if id == "" {
			id = iface.Name
		}
		out = append(out, config.MultiWANChannel{
			ID:        id,
			Interface: iface.Name,
			Name:      iface.Name,
			Gateway:   iface.Gateway,
			Priority:  i + 1,
			Weight:    iface.Weight,
			Enabled:   iface.Enabled,
		})
	}
	return out
}

func selectBestChannelLocked(channels map[string]*WANChannelStatus, order []string, forcedID string) string {
	if forcedID != "" {
		if st, ok := channels[forcedID]; ok && st.Enabled && st.State != StateDown {
			return forcedID
		}
	}
	candidates := make([]*WANChannelStatus, 0, len(order))
	for _, id := range order {
		st := channels[id]
		if st != nil && st.Enabled && st.State != StateDown {
			candidates = append(candidates, st)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].Priority != candidates[j].Priority {
			return candidates[i].Priority < candidates[j].Priority
		}
		if candidates[i].Weight != candidates[j].Weight {
			return candidates[i].Weight > candidates[j].Weight
		}
		return candidates[i].ID < candidates[j].ID
	})
	return candidates[0].ID
}

func buildActiveRoutes(active *WANChannelStatus, staticRoutes []config.StaticRoute) []config.StaticRoute {
	out := make([]config.StaticRoute, 0, len(staticRoutes)+1)
	if active != nil && active.Interface != "" {
		out = append(out, config.StaticRoute{
			ID:        "multiwan_default",
			Name:      "Multi-WAN Active Default (" + active.Name + ")",
			Enabled:   true,
			Network:   "0.0.0.0/0",
			Gateway:   active.Gateway,
			Interface: active.Interface,
			Metric:    10,
			Comment:   "Managed by Active Multi-WAN",
		})
	}
	out = append(out, staticRoutes...)
	return out
}
