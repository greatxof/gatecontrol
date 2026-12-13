package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ForbiddenManagementPorts lists well-known gateway/hypervisor ports that expose
// product fingerprints to external scanners (including Kerio 4080/4081).
var ForbiddenManagementPorts = map[int]string{
	4080:  "Kerio Control Web Portal",
	4081:  "Kerio Control Web Admin",
	8006:  "Proxmox VE",
	8080:  "Standard HTTP Alt",
	10000: "Webmin",
}

// ValidateManagementPort enforces the zero-fingerprint port policy:
//   - must be an unprivileged port in [1024, 65535]
//   - must NOT contain the substring "443" (e.g. 443, 4430, 8443, 14430)
//   - must NOT match known management/Kerio ports
func ValidateManagementPort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("port %d must be between 1024 and 65535", port)
	}
	s := strconv.Itoa(port)
	if strings.Contains(s, "443") {
		return fmt.Errorf("port %d is forbidden: must not contain '443'", port)
	}
	if reason, bad := ForbiddenManagementPorts[port]; bad {
		return fmt.Errorf("port %d is forbidden (%s)", port, reason)
	}
	return nil
}

// SuggestSafePort picks a cryptographically random port in [20000, 59000]
// that satisfies ValidateManagementPort and is not equal to any excluded port.
func SuggestSafePort(exclude ...int) int {
	excl := make(map[int]bool, len(exclude))
	for _, p := range exclude {
		excl[p] = true
	}
	for i := 0; i < 128; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(39000))
		if err != nil {
			continue
		}
		candidate := 20000 + int(n.Int64())
		if excl[candidate] {
			continue
		}
		if ValidateManagementPort(candidate) == nil {
			return candidate
		}
	}
	return 27520
}

// BanAction is invoked by BruteforceWarden when an IP exceeds failed login limits.
type BanAction func(ip string, ttl time.Duration, reason string) error

// BruteforceWarden tracks failed authentication attempts per source IP
// across Web Admin, Captive Portal, and VPN endpoints.
type BruteforceWarden struct {
	mu          sync.Mutex
	attempts    map[string][]time.Time
	maxAttempts int
	window      time.Duration
	banTTL      time.Duration
	onBan       BanAction
}

func NewBruteforceWarden(maxAttempts int, window, banTTL time.Duration, onBan BanAction) *BruteforceWarden {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if window <= 0 {
		window = 2 * time.Minute
	}
	if banTTL <= 0 {
		banTTL = 24 * time.Hour
	}
	return &BruteforceWarden{
		attempts:    make(map[string][]time.Time),
		maxAttempts: maxAttempts,
		window:      window,
		banTTL:      banTTL,
		onBan:       onBan,
	}
}

func (w *BruteforceWarden) UpdatePolicy(maxAttempts int, window, banTTL time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if maxAttempts > 0 {
		w.maxAttempts = maxAttempts
	}
	if window > 0 {
		w.window = window
	}
	if banTTL > 0 {
		w.banTTL = banTTL
	}
}

// RecordFailure records a failed login for ip. Returns true if the IP was banned.
func (w *BruteforceWarden) RecordFailure(ip, source string) bool {
	if ip == "" {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-w.window)

	w.mu.Lock()
	list := w.attempts[ip]
	pruned := make([]time.Time, 0, len(list)+1)
	for _, ts := range list {
		if ts.After(cutoff) {
			pruned = append(pruned, ts)
		}
	}
	pruned = append(pruned, now)
	w.attempts[ip] = pruned
	exceeded := len(pruned) >= w.maxAttempts
	banTTL := w.banTTL
	if exceeded {
		delete(w.attempts, ip)
	}
	w.mu.Unlock()

	if exceeded && w.onBan != nil {
		_ = w.onBan(ip, banTTL, "bruteforce:"+source)
	}
	return exceeded
}

// RecordSuccess clears failed attempts for ip after a successful login.
func (w *BruteforceWarden) RecordSuccess(ip string) {
	if ip == "" {
		return
	}
	w.mu.Lock()
	delete(w.attempts, ip)
	w.mu.Unlock()
}

// GenerateTOTPSecret generates a 20-byte RFC 6238 base32-encoded secret without padding.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// TOTPProvisioningURI builds an otpauth:// URI for authenticator apps.
func TOTPProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// VerifyTOTP checks a 6-digit RFC 6238 TOTP code allowing +-1 time step (30s) drift.
func VerifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	norm := strings.ToUpper(strings.TrimRight(strings.TrimSpace(secret), "="))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil {
		return false
	}
	counter := now.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		if computeHOTP(key, uint64(counter+offset)) == code {
			return true
		}
	}
	return false
}

func computeHOTP(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}
