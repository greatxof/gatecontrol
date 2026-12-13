package ips

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
)

// CheckResult represents the evaluation of an IPv4 address against IPS feeds, whitelist, and GeoIP.
type CheckResult struct {
	IP             string   `json:"ip"`
	Whitelisted    bool     `json:"whitelisted"`
	MatchedThreat  bool     `json:"matchedThreat"`
	MatchedFeeds   []string `json:"matchedFeeds"`
	MatchedGeoIP   bool     `json:"matchedGeoip"`
	MatchedCountry string   `json:"matchedCountry,omitempty"`
	Verdict        string   `json:"verdict"` // allow | log_only | drop
	Reason         string   `json:"reason"`
}

// Counters tracks IPS inspection and update metrics.
type Counters struct {
	ChecksTotal        uint64 `json:"checksTotal"`
	ThreatMatchesTotal uint64 `json:"threatMatchesTotal"`
	GeoIPMatchesTotal  uint64 `json:"geoipMatchesTotal"`
	UpdatesTotal       uint64 `json:"updatesTotal"`
}

// StatusSnapshot is returned by GET /api/v1/ips/status.
type StatusSnapshot struct {
	Enabled             bool         `json:"enabled"`
	Mode                string       `json:"mode"`
	AnomalyProfile      string       `json:"anomalyProfile"`
	UpdateIntervalHours int          `json:"updateIntervalHours"`
	TotalThreatEntries  int          `json:"totalThreatEntries"`
	Feeds               []FeedStatus `json:"feeds"`
	GeoIP               GeoIPStatus  `json:"geoip"`
	Counters            Counters     `json:"counters"`
	MockMode            bool         `json:"mockMode"`
}

type ipMatcher struct {
	ips  map[[4]byte]struct{}
	nets []*net.IPNet
}

func buildIPMatcher(entries []string) *ipMatcher {
	m := &ipMatcher{
		ips: make(map[[4]byte]struct{}),
	}
	for _, e := range entries {
		s := strings.TrimSpace(e)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil && ipNet.IP.To4() != nil {
				m.nets = append(m.nets, ipNet)
			}
			continue
		}
		if ip := net.ParseIP(s).To4(); ip != nil {
			var k [4]byte
			copy(k[:], ip)
			m.ips[k] = struct{}{}
		}
	}
	return m
}

func (m *ipMatcher) contains(ip4 net.IP) bool {
	if m == nil || ip4 == nil {
		return false
	}
	var k [4]byte
	copy(k[:], ip4)
	if _, ok := m.ips[k]; ok {
		return true
	}
	for _, n := range m.nets {
		if n.Contains(ip4) {
			return true
		}
	}
	return false
}

// Manager coordinates IPS threat feeds, GeoIP CIDR sets, disk caching, and nftables synchronization.
type Manager struct {
	drv     driver.SystemDriver
	getCfg  func() *config.Config
	dataDir string

	mu            sync.RWMutex
	feedFetcher   FeedFetcher
	geoipProvider GeoIPProvider
	feedEntries   map[string][]string
	feedMatchers  map[string]*ipMatcher
	feedStatuses  map[string]FeedStatus
	geoipEntries  map[string][]string
	geoipMatchers map[string]*ipMatcher
	geoipUpdated  string
	geoipLastErr  string
	counters      Counters
	onEvent       func(action, severity, srcIP, target, message string)
}

// NewManager creates an IPS Manager. In mock driver mode it defaults to deterministic offline mock providers.
func NewManager(drv driver.SystemDriver, getCfg func() *config.Config, dataDir string) *Manager {
	isMock := drv == nil || drv.Mode() != "linux"
	m := &Manager{
		drv:           drv,
		getCfg:        getCfg,
		dataDir:       dataDir,
		feedEntries:   make(map[string][]string),
		feedMatchers:  make(map[string]*ipMatcher),
		feedStatuses:  make(map[string]FeedStatus),
		geoipEntries:  make(map[string][]string),
		geoipMatchers: make(map[string]*ipMatcher),
	}
	if isMock {
		m.feedFetcher = func(_ context.Context, feed config.IPSFeed) ([]byte, error) {
			return []byte(MockFeedData(feed.ID)), nil
		}
		m.geoipProvider = func(_ context.Context, cc string) ([]byte, error) {
			return []byte(MockGeoIPZone(cc)), nil
		}
	} else {
		m.feedFetcher = DefaultHTTPFeedFetcher
		m.geoipProvider = DefaultHTTPGeoIPProvider
	}
	return m
}

// SetFeedFetcher overrides the feed fetcher (primarily for unit tests).
func (m *Manager) SetFeedFetcher(fn FeedFetcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.feedFetcher = fn
	}
}

// SetGeoIPProvider overrides the GeoIP provider (primarily for unit tests).
func (m *Manager) SetGeoIPProvider(fn GeoIPProvider) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.geoipProvider = fn
	}
}

// SetEventSink registers a callback for IPS feed updates and threat/GeoIP detections.
func (m *Manager) SetEventSink(fn func(action, severity, srcIP, target, message string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onEvent = fn
}

func (m *Manager) emitEvent(action, severity, srcIP, target, message string) {
	m.mu.RLock()
	sink := m.onEvent
	m.mu.RUnlock()
	if sink != nil {
		sink(action, severity, srcIP, target, message)
	}
}

// Start runs an initial feed/GeoIP sync and schedules periodic updates until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	_, _ = m.UpdateNow(ctx)

	for {
		intervalHours := 6
		if cfg := m.currentConfig(); cfg != nil && cfg.IPS.UpdateIntervalHours > 0 {
			intervalHours = cfg.IPS.UpdateIntervalHours
		}
		timer := time.NewTimer(time.Duration(intervalHours) * time.Hour)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			_, _ = m.UpdateNow(ctx)
		}
	}
}

// SyncConfig synchronizes cached/mock nftables sets immediately on config apply without blocking on HTTP.
func (m *Manager) SyncConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	feeds := resolvedFeeds(cfg)

	m.mu.Lock()
	// Load disk cache for any feed not yet in memory.
	for _, f := range feeds {
		if _, ok := m.feedEntries[f.ID]; !ok && m.dataDir != "" {
			if raw, err := loadCache(filepath.Join(m.dataDir, "feeds", sanitizeFileID(f.ID)+".txt")); err == nil {
				if entries, perr := ParseFeedLines(f.Format, bytes.NewReader(raw)); perr == nil && len(entries) > 0 {
					m.feedEntries[f.ID] = entries
					m.feedMatchers[f.ID] = buildIPMatcher(entries)
					m.feedStatuses[f.ID] = FeedStatus{
						ID:         f.ID,
						Name:       f.Name,
						Format:     f.Format,
						URL:        f.URL,
						Enabled:    f.Enabled,
						EntryCount: len(entries),
						FromCache:  true,
						MockMode:   m.isMockMode(),
					}
				}
			}
		}
	}
	for _, rawCC := range cfg.GeoIP.Countries {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if len(cc) != 2 {
			continue
		}
		if _, ok := m.geoipEntries[cc]; !ok && m.dataDir != "" {
			if raw, err := loadCache(filepath.Join(m.dataDir, "geoip", cc+".zone")); err == nil {
				if cidrs := parseCIDRList(bytes.NewReader(raw)); len(cidrs) > 0 {
					m.geoipEntries[cc] = cidrs
					m.geoipMatchers[cc] = buildIPMatcher(cidrs)
				}
			}
		}
	}
	threatMerged := m.collectThreatElementsLocked(cfg, feeds)
	geoMerged, missingCountries := m.collectGeoIPElementsLocked(cfg)
	m.mu.Unlock()

	if m.drv != nil {
		_ = m.drv.SyncSetElements("ips_threat_v4", threatMerged)
		_ = m.drv.SyncSetElements("geoip_blocked_v4", geoMerged)
	}

	if cfg.GeoIP.Enabled && len(missingCountries) > 0 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = m.UpdateNow(ctx)
		}()
	}
}

// UpdateNow fetches all enabled threat feeds and configured GeoIP zones, updates caches, and syncs nftables sets.
func (m *Manager) UpdateNow(ctx context.Context) (StatusSnapshot, error) {
	cfg := m.currentConfig()
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	feeds := resolvedFeeds(cfg)

	m.mu.RLock()
	fetcher := m.feedFetcher
	geoProvider := m.geoipProvider
	mockMode := m.isMockMode()
	m.mu.RUnlock()

	nowStr := time.Now().UTC().Format(time.RFC3339)

	for _, f := range feeds {
		if !f.Enabled {
			m.mu.Lock()
			st := m.feedStatuses[f.ID]
			st.ID = f.ID
			st.Name = f.Name
			st.Format = f.Format
			st.URL = f.URL
			st.Enabled = false
			st.MockMode = mockMode
			m.feedStatuses[f.ID] = st
			m.mu.Unlock()
			continue
		}

		raw, fetchErr := fetcher(ctx, f)
		var parsed []string
		var parseErr error
		if fetchErr == nil {
			parsed, parseErr = ParseFeedLines(f.Format, bytes.NewReader(raw))
			if parseErr == nil && len(parsed) == 0 {
				parseErr = fmt.Errorf("empty feed response")
			}
		}

		cachePath := ""
		if m.dataDir != "" {
			cachePath = filepath.Join(m.dataDir, "feeds", sanitizeFileID(f.ID)+".txt")
		}

		if fetchErr == nil && parseErr == nil {
			if cachePath != "" {
				_ = saveCacheAtomic(cachePath, raw)
			}
			m.mu.Lock()
			m.feedEntries[f.ID] = parsed
			m.feedMatchers[f.ID] = buildIPMatcher(parsed)
			m.feedStatuses[f.ID] = FeedStatus{
				ID:          f.ID,
				Name:        f.Name,
				Format:      f.Format,
				URL:         f.URL,
				Enabled:     true,
				EntryCount:  len(parsed),
				LastUpdated: nowStr,
				FromCache:   false,
				MockMode:    mockMode,
			}
			m.mu.Unlock()
			continue
		}

		errMsg := ""
		if fetchErr != nil {
			errMsg = fetchErr.Error()
		} else if parseErr != nil {
			errMsg = parseErr.Error()
		}

		// Protect working cache: keep in-memory or disk cache if available.
		m.mu.Lock()
		existing := m.feedEntries[f.ID]
		if len(existing) == 0 && cachePath != "" {
			if cachedRaw, cerr := loadCache(cachePath); cerr == nil {
				if cachedEntries, perr := ParseFeedLines(f.Format, bytes.NewReader(cachedRaw)); perr == nil && len(cachedEntries) > 0 {
					existing = cachedEntries
					m.feedEntries[f.ID] = existing
					m.feedMatchers[f.ID] = buildIPMatcher(existing)
				}
			}
		}
		prevStatus := m.feedStatuses[f.ID]
		m.feedStatuses[f.ID] = FeedStatus{
			ID:          f.ID,
			Name:        f.Name,
			Format:      f.Format,
			URL:         f.URL,
			Enabled:     true,
			EntryCount:  len(existing),
			LastUpdated: prevStatus.LastUpdated,
			LastError:   errMsg,
			FromCache:   len(existing) > 0,
			MockMode:    mockMode,
		}
		m.mu.Unlock()
	}

	// Update GeoIP country zones
	var geoLastErr string
	for _, rawCC := range cfg.GeoIP.Countries {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if len(cc) != 2 {
			continue
		}
		raw, gErr := geoProvider(ctx, cc)
		var cidrs []string
		if gErr == nil {
			cidrs = parseCIDRList(bytes.NewReader(raw))
			if len(cidrs) == 0 {
				gErr = fmt.Errorf("empty GeoIP zone for %s", cc)
			}
		}
		cachePath := ""
		if m.dataDir != "" {
			cachePath = filepath.Join(m.dataDir, "geoip", cc+".zone")
		}
		if gErr == nil {
			if cachePath != "" {
				_ = saveCacheAtomic(cachePath, raw)
			}
			m.mu.Lock()
			m.geoipEntries[cc] = cidrs
			m.geoipMatchers[cc] = buildIPMatcher(cidrs)
			m.mu.Unlock()
		} else {
			geoLastErr = fmt.Sprintf("%s: %v", cc, gErr)
			m.mu.Lock()
			if len(m.geoipEntries[cc]) == 0 && cachePath != "" {
				if cachedRaw, cerr := loadCache(cachePath); cerr == nil {
					if cachedCIDRs := parseCIDRList(bytes.NewReader(cachedRaw)); len(cachedCIDRs) > 0 {
						m.geoipEntries[cc] = cachedCIDRs
						m.geoipMatchers[cc] = buildIPMatcher(cachedCIDRs)
					}
				}
			}
			m.mu.Unlock()
		}
	}

	m.mu.Lock()
	if len(cfg.GeoIP.Countries) > 0 {
		m.geoipUpdated = nowStr
	}
	m.geoipLastErr = geoLastErr
	m.counters.UpdatesTotal++
	threatMerged := m.collectThreatElementsLocked(cfg, feeds)
	geoMerged, _ := m.collectGeoIPElementsLocked(cfg)
	m.mu.Unlock()

	if m.drv != nil {
		_ = m.drv.SyncSetElements("ips_threat_v4", threatMerged)
		_ = m.drv.SyncSetElements("geoip_blocked_v4", geoMerged)
	}

	m.emitEvent(
		"feeds_updated",
		"info",
		"",
		"ips_threat_v4",
		fmt.Sprintf("IPS feeds updated: %d threat entries, %d GeoIP CIDRs", len(threatMerged), len(geoMerged)),
	)

	return m.Status(), nil
}

// CheckIP evaluates an IPv4 address against IPS whitelist, threat feeds, and GeoIP rules.
func (m *Manager) CheckIP(ipStr string) (CheckResult, error) {
	ip4 := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip4 == nil {
		return CheckResult{}, fmt.Errorf("invalid IPv4 address %q", ipStr)
	}

	cfg := m.currentConfig()
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	feeds := resolvedFeeds(cfg)

	wlMatcher := buildIPMatcher(cfg.IPS.WhitelistCIDRs)
	whitelisted := wlMatcher.contains(ip4)

	m.mu.Lock()
	m.counters.ChecksTotal++

	var matchedFeeds []string
	if !whitelisted {
		for _, f := range feeds {
			if !f.Enabled {
				continue
			}
			if fm := m.feedMatchers[f.ID]; fm != nil && fm.contains(ip4) {
				matchedFeeds = append(matchedFeeds, f.ID)
			}
		}
	}

	var matchedCountry string
	for _, rawCC := range cfg.GeoIP.Countries {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if gm := m.geoipMatchers[cc]; gm != nil && gm.contains(ip4) {
			matchedCountry = cc
			break
		}
	}
	matchedThreat := len(matchedFeeds) > 0
	matchedGeoIP := matchedCountry != ""

	if matchedThreat {
		m.counters.ThreatMatchesTotal++
	}
	if matchedGeoIP {
		m.counters.GeoIPMatchesTotal++
	}
	m.mu.Unlock()

	verdict := "allow"
	reason := "Clean"
	if whitelisted {
		reason = "Matched IPS whitelist"
	} else if matchedThreat {
		if cfg.IPS.Enabled && cfg.IPS.Mode == "log_only" {
			verdict = "log_only"
		} else {
			verdict = "drop"
		}
		reason = fmt.Sprintf("Matched threat feed(s): %s", strings.Join(matchedFeeds, ", "))
	} else if cfg.GeoIP.Enabled {
		if cfg.GeoIP.Mode == "allow_only" && !matchedGeoIP {
			verdict = "drop"
			reason = "Country not in GeoIP allow_only list"
		} else if cfg.GeoIP.Mode != "allow_only" && matchedGeoIP {
			verdict = "drop"
			reason = fmt.Sprintf("Matched GeoIP blocked country: %s", matchedCountry)
		}
	}

	if verdict != "allow" {
		sev := "block"
		if verdict == "log_only" {
			sev = "warn"
		}
		m.emitEvent("ips_check_match", sev, ip4.String(), strings.Join(matchedFeeds, ","), reason)
	}

	return CheckResult{
		IP:             ip4.String(),
		Whitelisted:    whitelisted,
		MatchedThreat:  matchedThreat,
		MatchedFeeds:   matchedFeeds,
		MatchedGeoIP:   matchedGeoIP,
		MatchedCountry: matchedCountry,
		Verdict:        verdict,
		Reason:         reason,
	}, nil
}

// Status returns a thread-safe snapshot of all feeds, GeoIP state, and counters.
func (m *Manager) Status() StatusSnapshot {
	cfg := m.currentConfig()
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	feeds := resolvedFeeds(cfg)
	mockMode := m.isMockMode()

	m.mu.RLock()
	defer m.mu.RUnlock()

	feedList := make([]FeedStatus, 0, len(feeds))
	for _, f := range feeds {
		if st, ok := m.feedStatuses[f.ID]; ok {
			st.Enabled = f.Enabled
			st.Name = f.Name
			st.Format = f.Format
			st.URL = f.URL
			st.MockMode = mockMode
			feedList = append(feedList, st)
		} else {
			feedList = append(feedList, FeedStatus{
				ID:       f.ID,
				Name:     f.Name,
				Format:   f.Format,
				URL:      f.URL,
				Enabled:  f.Enabled,
				MockMode: mockMode,
			})
		}
	}

	threatMerged := m.collectThreatElementsLocked(cfg, feeds)
	geoMerged, _ := m.collectGeoIPElementsLocked(cfg)

	countryCounts := make(map[string]int, len(cfg.GeoIP.Countries))
	countries := make([]string, 0, len(cfg.GeoIP.Countries))
	for _, rawCC := range cfg.GeoIP.Countries {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if cc == "" {
			continue
		}
		countries = append(countries, cc)
		countryCounts[cc] = len(m.geoipEntries[cc])
	}

	mode := cfg.IPS.Mode
	if mode == "" {
		mode = "drop"
	}
	profile := cfg.IPS.AnomalyProfile
	if profile == "" {
		profile = "medium"
	}
	interval := cfg.IPS.UpdateIntervalHours
	if interval <= 0 {
		interval = 6
	}
	geoMode := cfg.GeoIP.Mode
	if geoMode == "" {
		geoMode = "block"
	}
	geoDir := cfg.GeoIP.Direction
	if geoDir == "" {
		geoDir = "inbound"
	}

	return StatusSnapshot{
		Enabled:             cfg.IPS.Enabled,
		Mode:                mode,
		AnomalyProfile:      profile,
		UpdateIntervalHours: interval,
		TotalThreatEntries:  len(threatMerged),
		Feeds:               feedList,
		GeoIP: GeoIPStatus{
			Enabled:       cfg.GeoIP.Enabled,
			Mode:          geoMode,
			Direction:     geoDir,
			Countries:     countries,
			TotalCIDRs:    len(geoMerged),
			CountryCounts: countryCounts,
			LastUpdated:   m.geoipUpdated,
			LastError:     m.geoipLastErr,
			MockMode:      mockMode,
		},
		Counters: m.counters,
		MockMode: mockMode,
	}
}

func (m *Manager) currentConfig() *config.Config {
	if m.getCfg == nil {
		return nil
	}
	return m.getCfg()
}

func (m *Manager) isMockMode() bool {
	return m.drv == nil || m.drv.Mode() != "linux"
}

func (m *Manager) collectThreatElementsLocked(cfg *config.Config, feeds []config.IPSFeed) []string {
	if !cfg.IPS.Enabled {
		return nil
	}
	seen := make(map[string]struct{})
	for _, f := range feeds {
		if !f.Enabled {
			continue
		}
		for _, e := range m.feedEntries[f.ID] {
			seen[e] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) collectGeoIPElementsLocked(cfg *config.Config) ([]string, []string) {
	if !cfg.GeoIP.Enabled || len(cfg.GeoIP.Countries) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{})
	var missing []string
	for _, rawCC := range cfg.GeoIP.Countries {
		cc := strings.ToUpper(strings.TrimSpace(rawCC))
		if len(cc) != 2 {
			continue
		}
		entries, ok := m.geoipEntries[cc]
		if !ok || len(entries) == 0 {
			missing = append(missing, cc)
			continue
		}
		for _, e := range entries {
			seen[e] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, missing
}

func resolvedFeeds(cfg *config.Config) []config.IPSFeed {
	if cfg != nil && len(cfg.IPS.Feeds) > 0 {
		return cfg.IPS.Feeds
	}
	return config.DefaultIPSFeeds()
}
