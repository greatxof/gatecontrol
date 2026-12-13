package ips

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// GeoIPStatus describes the runtime state of the GeoIP country filter.
type GeoIPStatus struct {
	Enabled       bool           `json:"enabled"`
	Mode          string         `json:"mode"`
	Direction     string         `json:"direction"`
	Countries     []string       `json:"countries"`
	TotalCIDRs    int            `json:"totalCidrs"`
	CountryCounts map[string]int `json:"countryCounts"`
	LastUpdated   string         `json:"lastUpdated,omitempty"`
	LastError     string         `json:"lastError,omitempty"`
	MockMode      bool           `json:"mockMode"`
}

// GeoIPProvider fetches raw CIDR zone data for a 2-letter ISO country code.
type GeoIPProvider func(ctx context.Context, countryCode string) ([]byte, error)

// DefaultHTTPGeoIPProvider downloads aggregated IPv4 country blocks from ipdeny.com.
func DefaultHTTPGeoIPProvider(ctx context.Context, countryCode string) ([]byte, error) {
	cc := strings.ToLower(strings.TrimSpace(countryCode))
	url := fmt.Sprintf("https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone", cc)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GateControl-GeoIP/1.0")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// MockGeoIPZone returns deterministic IPv4 CIDRs for offline testing and mock dev mode.
func MockGeoIPZone(countryCode string) string {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	zones := map[string]string{
		"CN": "1.0.1.0/24\n1.0.2.0/23\n223.0.0.0/24\n",
		"KP": "175.45.176.0/22\n",
		"RU": "5.8.0.0/16\n77.88.0.0/18\n",
		"IR": "2.144.0.0/14\n5.22.0.0/16\n",
		"US": "8.8.8.0/24\n1.1.1.0/24\n",
		"DE": "46.4.0.0/16\n85.10.0.0/16\n",
		"NL": "94.142.240.0/20\n",
		"BR": "177.0.0.0/16\n",
		"IN": "14.96.0.0/14\n",
		"UA": "91.196.0.0/16\n",
		"GB": "51.140.0.0/14\n",
		"FR": "51.15.0.0/16\n",
		"JP": "133.0.0.0/16\n",
	}
	if z, ok := zones[cc]; ok {
		return z
	}
	if len(cc) == 2 {
		// Deterministic RFC 5737 / TEST-NET fallback for any other ISO code
		octet := 100 + int(cc[0]-'A')
		return fmt.Sprintf("198.18.%d.0/24\n", octet)
	}
	return ""
}

func parseCIDRList(r io.Reader) []string {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 32*1024), 1024*1024)
	seen := make(map[string]struct{})
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if norm := normalizeIPv4OrCIDR(line); norm != "" {
			seen[norm] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
