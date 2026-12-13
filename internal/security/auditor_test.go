package security

import "testing"

func TestRunAuditDefaultHardenedPosture(t *testing.T) {
	rep := RunAudit(AuditInput{
		AdminPort:          27520,
		PortalPort:         17510,
		AllowAdminOnWAN:    false,
		SSHEnabled:         false,
		DefaultPassword:    false,
		AdminTOTPEnabled:   true,
		StealthWAN:         true,
		BlockWANPing:       true,
		PortScanTrap:       true,
		BogonFilter:        true,
		ThreatFeedsEnabled: true,
	})
	if rep.Score != 100 || rep.Grade != "A+" {
		t.Fatalf("expected 100/A+ on hardened default posture, got %d/%s", rep.Score, rep.Grade)
	}
	for _, c := range rep.Checks {
		if c.Severity == "critical" {
			t.Fatalf("unexpected critical finding: %+v", c)
		}
	}

	// Default config with initial password still has 0 critical findings for WAN/port/DNAT once password is changed;
	// verify exposed WAN admin triggers critical finding.
	bad := RunAudit(AuditInput{
		AdminPort:       27520,
		PortalPort:      17510,
		AllowAdminOnWAN: true,
	})
	hasCrit := false
	for _, c := range bad.Checks {
		if c.Severity == "critical" && !c.Passed {
			hasCrit = true
		}
	}
	if !hasCrit {
		t.Fatalf("expected critical finding when Admin is exposed to entire WAN")
	}
}
