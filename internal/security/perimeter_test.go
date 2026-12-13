package security

import (
	"testing"
	"time"
)

func TestValidateManagementPort(t *testing.T) {
	badPorts := []int{80, 443, 4430, 8443, 14430, 44399, 4080, 4081, 8080, 8006, 10000, 70000}
	for _, p := range badPorts {
		if err := ValidateManagementPort(p); err == nil {
			t.Fatalf("expected port %d to be rejected", p)
		}
	}
	goodPorts := []int{27520, 17510, 31999, 55112}
	for _, p := range goodPorts {
		if err := ValidateManagementPort(p); err != nil {
			t.Fatalf("expected port %d to be accepted, got %v", p, err)
		}
	}
	for i := 0; i < 20; i++ {
		p := SuggestSafePort(27520)
		if p == 27520 || ValidateManagementPort(p) != nil {
			t.Fatalf("SuggestSafePort returned invalid port %d", p)
		}
	}
}

func TestBruteforceWarden(t *testing.T) {
	var banned []string
	w := NewBruteforceWarden(3, time.Minute, time.Hour, func(ip string, ttl time.Duration, reason string) error {
		banned = append(banned, ip)
		return nil
	})
	if w.RecordFailure("1.2.3.4", "admin") {
		t.Fatal("should not ban on 1st attempt")
	}
	if w.RecordFailure("1.2.3.4", "admin") {
		t.Fatal("should not ban on 2nd attempt")
	}
	if !w.RecordFailure("1.2.3.4", "admin") {
		t.Fatal("should ban on 3rd attempt")
	}
	if len(banned) != 1 || banned[0] != "1.2.3.4" {
		t.Fatalf("unexpected banned list: %v", banned)
	}
}

func TestTOTPVerification(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0)
	// RFC 6238 / computeHOTP consistency check
	code := computeHOTP([]byte("Hello!\xde\xad\xbe\xef"), uint64(now.Unix()/30))
	if !VerifyTOTP(secret, code, now) {
		t.Fatalf("expected valid TOTP code %s to verify", code)
	}
	if VerifyTOTP(secret, "000000", now) && code != "000000" {
		t.Fatal("invalid TOTP code should fail")
	}
}
