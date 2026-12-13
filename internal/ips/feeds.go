package ips

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gatecontrol/internal/config"
)

// FeedStatus describes the runtime state of a single IPS threat feed.
type FeedStatus struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Format      string `json:"format"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	EntryCount  int    `json:"entryCount"`
	LastUpdated string `json:"lastUpdated,omitempty"`
	LastError   string `json:"lastError,omitempty"`
	FromCache   bool   `json:"fromCache"`
	MockMode    bool   `json:"mockMode"`
}

// FeedFetcher retrieves raw feed bytes from upstream or a mock/test source.
type FeedFetcher func(ctx context.Context, feed config.IPSFeed) ([]byte, error)

// DefaultHTTPFeedFetcher downloads an IPS feed over HTTP/HTTPS with a bounded response size.
func DefaultHTTPFeedFetcher(ctx context.Context, feed config.IPSFeed) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GateControl-IPS/1.0")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// Limit to 16 MiB per feed to protect gateway memory.
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// MockFeedData returns deterministic RFC 5737 / TEST-NET sample data in the native format of each feed.
func MockFeedData(feedID string) string {
	switch strings.ToLower(strings.TrimSpace(feedID)) {
	case "feodo":
		return "# Feodo Tracker IP blocklist (mock)\n198.51.100.10\n198.51.100.11\n203.0.113.50\n"
	case "dshield":
		return "# DShield Top Attackers (mock)\nStart\tEnd\tNetmask\tAttacks\tName\tCountry\tEmail\n198.51.100.0\t198.51.100.255\t24\t1200\tMockNet\tXX\tnoc@example.net\n203.0.113.0\t203.0.113.255\t24\t950\tMockNet2\tXX\tnoc@example.net\n"
	case "compromised":
		return "# Emerging Threats Compromised IPs (mock)\n192.0.2.44\n192.0.2.45\n198.51.100.77\n"
	case "spamhaus_drop":
		return "; Spamhaus DROP List (mock)\n192.0.2.0/24 ; SBL999001\n198.51.100.128/25 ; SBL999002\n"
	case "tor":
		return "# Tor Exit Nodes (mock)\n203.0.113.200\n203.0.113.201\n"
	default:
		return "# Generic IPS feed (mock)\n192.0.2.99\n"
	}
}

// ParseFeedLines parses IPv4 addresses and CIDRs from plain, spamhaus_drop, dshield, or tor feeds.
func ParseFeedLines(format string, r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	seen := make(map[string]struct{})
	fmtNorm := strings.ToLower(strings.TrimSpace(format))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		var entry string
		switch fmtNorm {
		case "spamhaus_drop":
			if idx := strings.IndexByte(line, ';'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			entry = normalizeIPv4OrCIDR(line)
		case "dshield":
			entry = parseDShieldLine(line)
		default:
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			if idx := strings.IndexByte(line, ';'); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			fields := strings.Fields(line)
			if len(fields) > 0 {
				entry = normalizeIPv4OrCIDR(fields[0])
			}
		}
		if entry != "" {
			seen[entry] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func parseDShieldLine(line string) string {
	cols := strings.Split(line, "\t")
	if len(cols) < 3 {
		return ""
	}
	startIP := net.ParseIP(strings.TrimSpace(cols[0])).To4()
	if startIP == nil {
		return ""
	}
	prefix, err := strconv.Atoi(strings.TrimSpace(cols[2]))
	if err != nil || prefix < 0 || prefix > 32 {
		return ""
	}
	return normalizeIPv4OrCIDR(fmt.Sprintf("%s/%d", startIP.String(), prefix))
}

func normalizeIPv4OrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil || ipNet == nil || ipNet.IP.To4() == nil {
			return ""
		}
		return ipNet.String()
	}
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return ""
	}
	return ip.String()
}

func saveCacheAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadCache(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func sanitizeFileID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(id)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "feed"
	}
	return b.String()
}
