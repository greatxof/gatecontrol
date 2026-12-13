package qos

import (
	"strings"
	"testing"

	"gatecontrol/internal/config"
)

func TestCompileTCDisabledTeardown(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.QoS.Enabled = false
	cfg.Accounting.Enabled = false

	plan := CompileTC(cfg)
	if plan.Enabled {
		t.Fatal("expected QoS plan to be disabled")
	}
	if len(plan.Commands) != 1 || plan.Commands[0] != "tc qdisc del dev eth0 root" {
		t.Fatalf("unexpected teardown commands: %#v", plan.Commands)
	}
}

func TestCompileTCMultiWANAndNoMarkCollision(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Interfaces = append(cfg.Interfaces, config.InterfaceConfig{
		ID:      "if_wan2",
		Name:    "eth2",
		Role:    "wan",
		Mode:    "dhcp",
		Enabled: true,
	})
	cfg.QoS.Enabled = true
	cfg.QoS.UploadMbps = 50
	cfg.QoS.DownloadMbps = 100
	cfg.QoS.WANLimits = []config.QoSWANLimit{
		{Interface: "eth2", UploadMbps: 20, DownloadMbps: 40},
	}
	cfg.QoS.Rules = []config.QoSRule{
		{
			ID:             "qos_voip",
			Order:          1,
			Name:           "VoIP Priority",
			Enabled:        true,
			Priority:       1,
			GuaranteedKbps: 2000,
			CeilingKbps:    10000,
		},
		{
			ID:             "qos_disabled",
			Order:          2,
			Name:           "Disabled Rule",
			Enabled:        false,
			Priority:       2,
			GuaranteedKbps: 1000,
			CeilingKbps:    2000,
		},
		{
			ID:             "qos_bulk",
			Order:          3,
			Name:           "Bulk Downloads",
			Enabled:        true,
			Priority:       4,
			GuaranteedKbps: 500,
			CeilingKbps:    15000,
			PacketMark:     0x10055,
		},
	}
	cfg.Accounting.Enabled = true
	cfg.Accounting.QuotaAction = "throttle"
	cfg.Accounting.QuotaThrottleKbps = 512

	plan := CompileTC(cfg)
	if !plan.Enabled {
		t.Fatal("expected QoS plan enabled")
	}
	if len(plan.Interfaces) != 2 {
		t.Fatalf("expected 2 WAN interface plans, got %d", len(plan.Interfaces))
	}
	if plan.Interfaces[0].UploadMbps != 50 || plan.Interfaces[1].UploadMbps != 20 {
		t.Fatalf("unexpected WAN upload limits: %+v", plan.Interfaces)
	}

	script := plan.Script
	for _, want := range []string{
		"tc qdisc add dev eth0 root handle 1: htb default 990",
		"tc class add dev eth0 parent 1: classid 1:1 htb rate 50mbit ceil 50mbit",
		"tc class add dev eth0 parent 1:1 classid 1:10 htb rate 2000kbit ceil 10000kbit prio 1",
		"tc qdisc add dev eth0 parent 1:10 handle 10: fq_codel",
		"tc filter add dev eth0 protocol ip parent 1: prio 1 handle 0x10001 fw flowid 1:10",
		"tc filter add dev eth0 protocol ip parent 1: prio 4 handle 0x10055 fw flowid 1:11",
		"tc class add dev eth0 parent 1:1 classid 1:999 htb rate 512kbit ceil 512kbit prio 4",
		"tc filter add dev eth0 protocol ip parent 1: prio 4 handle 0x10fff fw flowid 1:999",
		"tc class add dev eth2 parent 1: classid 1:1 htb rate 20mbit ceil 20mbit",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in tc script:\n%s", want, script)
		}
	}
	if strings.Contains(script, "0x29a") {
		t.Fatalf("tc script must never use Mihomo routing-mark 0x29a:\n%s", script)
	}
	if strings.Contains(script, "Disabled Rule") {
		t.Fatalf("disabled rule should not be compiled")
	}
}

func TestResolveRuleMarkAvoidsCollision(t *testing.T) {
	if got := ResolveRuleMark(config.QoSRule{PacketMark: MihomoRoutingMark}, 0); got == MihomoRoutingMark {
		t.Fatalf("ResolveRuleMark must not return MihomoRoutingMark 0x%x", got)
	}
	if got := ResolveRuleMark(config.QoSRule{PacketMark: QuotaThrottleMark}, 0); got == QuotaThrottleMark {
		t.Fatalf("ResolveRuleMark must not return QuotaThrottleMark 0x%x", got)
	}
	if got := ResolveRuleMark(config.QoSRule{PacketMark: 0x10010}, 0); got != 0x10010 {
		t.Fatalf("expected custom mark 0x10010, got 0x%x", got)
	}
	if got := ResolveRuleMark(config.QoSRule{}, 2); got != 0x10003 {
		t.Fatalf("expected auto mark 0x10003, got 0x%x", got)
	}
}

func TestCompileTCNilAndRateClamping(t *testing.T) {
	if p := CompileTC(nil); p.Enabled || len(p.Commands) != 0 {
		t.Fatalf("expected empty plan for nil config")
	}
	cfg := config.DefaultConfig()
	cfg.Interfaces = nil
	cfg.QoS.Enabled = true
	cfg.QoS.UploadMbps = 10
	cfg.QoS.DownloadMbps = 10
	cfg.QoS.WANLimits = []config.QoSWANLimit{{Interface: "ppp0", UploadMbps: 10, DownloadMbps: 20}}
	cfg.QoS.Rules = []config.QoSRule{
		{ID: "r1", Name: "Clamp", Enabled: true, Priority: 9, GuaranteedKbps: 50000, CeilingKbps: 20000},
	}
	plan := CompileTC(cfg)
	if len(plan.Interfaces) != 1 || plan.Interfaces[0].Interface != "ppp0" {
		t.Fatalf("expected fallback to WANLimits interface ppp0: %+v", plan.Interfaces)
	}
	if !strings.Contains(plan.Script, "rate 10000kbit ceil 10000kbit prio 2") {
		t.Fatalf("expected clamped rate/ceil and normalized prio 2, got:\n%s", plan.Script)
	}
}
