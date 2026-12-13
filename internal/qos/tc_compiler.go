package qos

import (
	"fmt"
	"sort"
	"strings"

	"gatecontrol/internal/config"
)

// Packet mark ranges for QoS and Quota throttling.
// Strictly disjoint from Mihomo routing-mark (0x29a) and TPROXY mark (0x1).
const (
	MihomoRoutingMark uint32 = 0x29a
	TProxyMark        uint32 = 0x1
	QoSMarkBase       uint32 = 0x10000
	QoSMarkMax        uint32 = 0x10FFE
	QuotaThrottleMark uint32 = 0x10FFF
)

// TCClassMeta describes a compiled HTB class and its associated fwmark.
type TCClassMeta struct {
	ClassID        string `json:"classId"`
	RuleID         string `json:"ruleId,omitempty"`
	Name           string `json:"name"`
	Priority       int    `json:"priority"`
	GuaranteedKbps int    `json:"guaranteedKbps"`
	CeilingKbps    int    `json:"ceilingKbps"`
	MarkHex        string `json:"markHex,omitempty"`
}

// TCInterfacePlan holds the tc commands and class metadata for a single WAN interface.
type TCInterfacePlan struct {
	Interface    string        `json:"interface"`
	UploadMbps   int           `json:"uploadMbps"`
	DownloadMbps int           `json:"downloadMbps"`
	Classes      []TCClassMeta `json:"classes"`
	Commands     []string      `json:"commands"`
}

// TCPlan is the full compiled tc HTB + fq_codel plan across all WAN interfaces.
type TCPlan struct {
	Enabled    bool              `json:"enabled"`
	Interfaces []TCInterfacePlan `json:"interfaces"`
	Commands   []string          `json:"commands"`
	Script     string            `json:"script"`
}

// ResolveRuleMark returns the packet mark for a QoS rule.
// If PacketMark is unset or collides with reserved marks, it assigns a deterministic
// mark in [0x10001, 0x10FFE].
func ResolveRuleMark(rule config.QoSRule, index int) uint32 {
	if rule.PacketMark >= QoSMarkBase && rule.PacketMark <= QoSMarkMax &&
		rule.PacketMark != MihomoRoutingMark && rule.PacketMark != TProxyMark && rule.PacketMark != QuotaThrottleMark {
		return rule.PacketMark
	}
	offset := uint32(index) + 1
	if QoSMarkBase+offset > QoSMarkMax {
		offset = (offset % (QoSMarkMax - QoSMarkBase)) + 1
	}
	return QoSMarkBase + offset
}

// CompileTC translates QoS and Accounting throttling settings into an atomic set of
// Linux tc HTB + fq_codel commands per enabled WAN interface.
func CompileTC(cfg *config.Config) TCPlan {
	if cfg == nil {
		return TCPlan{}
	}

	wanLimits := make(map[string]config.QoSWANLimit)
	for _, wl := range cfg.QoS.WANLimits {
		name := strings.TrimSpace(wl.Interface)
		if name != "" {
			wanLimits[name] = wl
		}
	}

	var wanIfaces []string
	for _, iface := range cfg.Interfaces {
		if iface.Enabled && iface.Role == "wan" && strings.TrimSpace(iface.Name) != "" {
			wanIfaces = append(wanIfaces, strings.TrimSpace(iface.Name))
		}
	}
	if len(wanIfaces) == 0 {
		for name := range wanLimits {
			wanIfaces = append(wanIfaces, name)
		}
		sort.Strings(wanIfaces)
	}

	throttleEnabled := cfg.Accounting.Enabled && (cfg.Accounting.QuotaAction == "" || cfg.Accounting.QuotaAction == "throttle")
	active := cfg.QoS.Enabled || throttleEnabled

	plan := TCPlan{
		Enabled:    active,
		Interfaces: make([]TCInterfacePlan, 0, len(wanIfaces)),
		Commands:   []string{},
	}

	if !active {
		for _, ifName := range wanIfaces {
			cmd := fmt.Sprintf("tc qdisc del dev %s root", ifName)
			plan.Interfaces = append(plan.Interfaces, TCInterfacePlan{
				Interface: ifName,
				Classes:   []TCClassMeta{},
				Commands:  []string{cmd},
			})
			plan.Commands = append(plan.Commands, cmd)
		}
		plan.Script = strings.Join(plan.Commands, "\n")
		return plan
	}

	rules := append([]config.QoSRule(nil), cfg.QoS.Rules...)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Order < rules[j].Order
	})

	for _, ifName := range wanIfaces {
		upMbps := cfg.QoS.UploadMbps
		downMbps := cfg.QoS.DownloadMbps
		if wl, ok := wanLimits[ifName]; ok {
			if wl.UploadMbps > 0 {
				upMbps = wl.UploadMbps
			}
			if wl.DownloadMbps > 0 {
				downMbps = wl.DownloadMbps
			}
		}
		if upMbps <= 0 {
			upMbps = 100
		}
		if downMbps <= 0 {
			downMbps = 100
		}
		totalUpKbps := upMbps * 1000

		ifPlan := TCInterfacePlan{
			Interface:    ifName,
			UploadMbps:   upMbps,
			DownloadMbps: downMbps,
			Classes:      []TCClassMeta{},
			Commands: []string{
				fmt.Sprintf("tc qdisc del dev %s root", ifName),
				fmt.Sprintf("tc qdisc add dev %s root handle 1: htb default 990", ifName),
				fmt.Sprintf("tc class add dev %s parent 1: classid 1:1 htb rate %dmbit ceil %dmbit", ifName, upMbps, upMbps),
			},
		}

		if cfg.QoS.Enabled {
			ruleIdx := 0
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				minor := 10 + ruleIdx
				mark := ResolveRuleMark(r, ruleIdx)
				markHex := fmt.Sprintf("0x%x", mark)
				prio := r.Priority
				if prio < 1 || prio > 4 {
					prio = 2
				}
				guar := r.GuaranteedKbps
				if guar <= 0 {
					guar = maxInt(64, totalUpKbps/10)
				}
				if guar > totalUpKbps {
					guar = totalUpKbps
				}
				ceil := r.CeilingKbps
				if ceil <= 0 || ceil > totalUpKbps {
					ceil = totalUpKbps
				}
				if ceil < guar {
					ceil = guar
				}

				classID := fmt.Sprintf("1:%d", minor)
				ifPlan.Commands = append(ifPlan.Commands,
					fmt.Sprintf("tc class add dev %s parent 1:1 classid %s htb rate %dkbit ceil %dkbit prio %d", ifName, classID, guar, ceil, prio),
					fmt.Sprintf("tc qdisc add dev %s parent %s handle %d: fq_codel", ifName, classID, minor),
					fmt.Sprintf("tc filter add dev %s protocol ip parent 1: prio %d handle %s fw flowid %s", ifName, prio, markHex, classID),
				)
				ifPlan.Classes = append(ifPlan.Classes, TCClassMeta{
					ClassID:        classID,
					RuleID:         r.ID,
					Name:           r.Name,
					Priority:       prio,
					GuaranteedKbps: guar,
					CeilingKbps:    ceil,
					MarkHex:        markHex,
				})
				ruleIdx++
			}
		}

		// Default class 1:990 with fq_codel
		defRate := maxInt(128, totalUpKbps/4)
		ifPlan.Commands = append(ifPlan.Commands,
			fmt.Sprintf("tc class add dev %s parent 1:1 classid 1:990 htb rate %dkbit ceil %dkbit prio 3", ifName, defRate, totalUpKbps),
			fmt.Sprintf("tc qdisc add dev %s parent 1:990 handle 990: fq_codel", ifName),
		)
		ifPlan.Classes = append(ifPlan.Classes, TCClassMeta{
			ClassID:        "1:990",
			Name:           "Default Traffic",
			Priority:       3,
			GuaranteedKbps: defRate,
			CeilingKbps:    totalUpKbps,
		})

		// Quota throttled class 1:999
		if throttleEnabled {
			thKbps := cfg.Accounting.QuotaThrottleKbps
			if thKbps <= 0 {
				thKbps = 512
			}
			if thKbps > totalUpKbps {
				thKbps = totalUpKbps
			}
			thMarkHex := fmt.Sprintf("0x%x", QuotaThrottleMark)
			ifPlan.Commands = append(ifPlan.Commands,
				fmt.Sprintf("tc class add dev %s parent 1:1 classid 1:999 htb rate %dkbit ceil %dkbit prio 4", ifName, thKbps, thKbps),
				fmt.Sprintf("tc qdisc add dev %s parent 1:999 handle 999: fq_codel", ifName),
				fmt.Sprintf("tc filter add dev %s protocol ip parent 1: prio 4 handle %s fw flowid 1:999", ifName, thMarkHex),
			)
			ifPlan.Classes = append(ifPlan.Classes, TCClassMeta{
				ClassID:        "1:999",
				Name:           "Quota Throttled",
				Priority:       4,
				GuaranteedKbps: thKbps,
				CeilingKbps:    thKbps,
				MarkHex:        thMarkHex,
			})
		}

		plan.Interfaces = append(plan.Interfaces, ifPlan)
		plan.Commands = append(plan.Commands, ifPlan.Commands...)
	}

	plan.Script = strings.Join(plan.Commands, "\n")
	return plan
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
