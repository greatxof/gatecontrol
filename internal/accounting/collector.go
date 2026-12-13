package accounting

import (
	"os/exec"
	"strconv"
	"strings"
)

// ParseConntrackBytes parses `conntrack -L` output into per-source-IP [rxBytes, txBytes] totals.
// In Linux conntrack output, the first `bytes=N` corresponds to the original direction (LAN -> WAN = tx)
// and the second `bytes=M` corresponds to the reply direction (WAN -> LAN = rx).
func ParseConntrackBytes(output string) map[string][2]uint64 {
	res := make(map[string][2]uint64)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var srcIP string
		var byteVals []uint64
		for _, tok := range strings.Fields(line) {
			if srcIP == "" && strings.HasPrefix(tok, "src=") {
				srcIP = strings.TrimPrefix(tok, "src=")
				continue
			}
			if strings.HasPrefix(tok, "bytes=") {
				v, err := strconv.ParseUint(strings.TrimPrefix(tok, "bytes="), 10, 64)
				if err == nil {
					byteVals = append(byteVals, v)
				}
			}
		}
		if srcIP == "" || len(byteVals) == 0 {
			continue
		}
		cur := res[srcIP]
		tx := byteVals[0]
		var rx uint64
		if len(byteVals) > 1 {
			rx = byteVals[1]
		}
		cur[0] += rx
		cur[1] += tx
		res[srcIP] = cur
	}
	return res
}

func collectLinuxConntrackBytes() map[string][2]uint64 {
	out, err := exec.Command("conntrack", "-L").Output()
	if err != nil {
		return nil
	}
	return ParseConntrackBytes(string(out))
}
