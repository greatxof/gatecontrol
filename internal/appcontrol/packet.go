package appcontrol

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"gatecontrol/internal/config"
)

const (
	VerdictDrop   uint32 = 0
	VerdictAccept uint32 = 1

	protoTCP = 6
	protoUDP = 17
)

// ParsedPacket holds L3/L4 metadata and payload extracted from a raw IPv4 packet.
type ParsedPacket struct {
	Version  uint8
	Protocol string // "tcp" | "udp" | ""
	SrcIP    string
	DstIP    string
	SrcPort  int
	DstPort  int
	Payload  []byte
}

// ParseIPv4Packet parses a raw IPv4 packet into L3/L4 fields and L7 payload.
func ParseIPv4Packet(raw []byte) (ParsedPacket, error) {
	if len(raw) < 20 {
		return ParsedPacket{}, fmt.Errorf("packet too short for IPv4 header: %d bytes", len(raw))
	}
	version := raw[0] >> 4
	if version != 4 {
		return ParsedPacket{}, fmt.Errorf("unsupported IP version %d", version)
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || len(raw) < ihl {
		return ParsedPacket{}, fmt.Errorf("invalid IPv4 IHL %d (len=%d)", ihl, len(raw))
	}

	totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if totalLen >= ihl && totalLen < len(raw) {
		raw = raw[:totalLen]
	}

	pkt := ParsedPacket{
		Version: version,
		SrcIP:   net.IP(raw[12:16]).String(),
		DstIP:   net.IP(raw[16:20]).String(),
	}

	l4 := raw[ihl:]
	switch raw[9] {
	case protoTCP:
		if len(l4) < 20 {
			return ParsedPacket{}, fmt.Errorf("truncated TCP header: %d bytes", len(l4))
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || len(l4) < dataOff {
			return ParsedPacket{}, fmt.Errorf("invalid TCP data offset %d (len=%d)", dataOff, len(l4))
		}
		pkt.Protocol = "tcp"
		pkt.SrcPort = int(binary.BigEndian.Uint16(l4[0:2]))
		pkt.DstPort = int(binary.BigEndian.Uint16(l4[2:4]))
		pkt.Payload = l4[dataOff:]
	case protoUDP:
		if len(l4) < 8 {
			return ParsedPacket{}, fmt.Errorf("truncated UDP header: %d bytes", len(l4))
		}
		pkt.Protocol = "udp"
		pkt.SrcPort = int(binary.BigEndian.Uint16(l4[0:2]))
		pkt.DstPort = int(binary.BigEndian.Uint16(l4[2:4]))
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		if udpLen >= 8 && udpLen <= len(l4) {
			pkt.Payload = l4[8:udpLen]
		} else {
			pkt.Payload = l4[8:]
		}
	default:
		// Non-TCP/UDP protocols are passed through without L7 inspection.
	}

	return pkt, nil
}

type flowKey struct {
	srcIP   string
	dstIP   string
	srcPort int
	dstPort int
	proto   string
}

type flowState struct {
	count    int
	lastSeen time.Time
}

// PacketProcessor bridges raw NFQUEUE packets with the L7 AppControl Engine.
type PacketProcessor struct {
	engine       *Engine
	getConfig    func() *config.Config
	lookupGroups func(srcIP string) []string

	mu    sync.Mutex
	flows map[flowKey]*flowState
}

// NewPacketProcessor creates a PacketProcessor for NFQUEUE packet evaluation.
func NewPacketProcessor(engine *Engine, getConfig func() *config.Config, lookupGroups func(srcIP string) []string) *PacketProcessor {
	return &PacketProcessor{
		engine:       engine,
		getConfig:    getConfig,
		lookupGroups: lookupGroups,
		flows:        make(map[flowKey]*flowState, 256),
	}
}

// EvaluateRawPacket parses a raw IPv4 packet and returns NF_ACCEPT or NF_DROP.
// Malformed packets or disabled inspection safely fall back to NF_ACCEPT.
func (p *PacketProcessor) EvaluateRawPacket(raw []byte) (uint32, Decision) {
	if p == nil || p.engine == nil || p.getConfig == nil {
		return VerdictAccept, Decision{Allowed: true, Reason: "processor unconfigured", Action: "allow", Stage: "fast_path"}
	}
	cfg := p.getConfig()
	if cfg == nil || !cfg.AppControl.InspectFirstPackets {
		return VerdictAccept, Decision{Allowed: true, Reason: "inspection disabled", Action: "allow", Stage: "fast_path"}
	}

	pkt, err := ParseIPv4Packet(raw)
	if err != nil || pkt.Protocol == "" {
		return VerdictAccept, Decision{Allowed: true, Reason: "non-inspectable packet", Action: "allow", Stage: "fast_path"}
	}

	pktNum := p.nextFlowPacket(pkt)
	var groups []string
	if p.lookupGroups != nil {
		groups = p.lookupGroups(pkt.SrcIP)
	}

	dec := p.engine.Inspect(cfg, PacketInspectRequest{
		SrcIP:        pkt.SrcIP,
		DstIP:        pkt.DstIP,
		DstPort:      pkt.DstPort,
		Protocol:     pkt.Protocol,
		Payload:      pkt.Payload,
		PacketNumber: pktNum,
		UserGroups:   groups,
	})

	if !dec.Allowed && (dec.Action == "drop" || dec.Action == "reject") {
		return VerdictDrop, dec
	}
	return VerdictAccept, dec
}

func (p *PacketProcessor) nextFlowPacket(pkt ParsedPacket) int {
	key := flowKey{
		srcIP:   pkt.SrcIP,
		dstIP:   pkt.DstIP,
		srcPort: pkt.SrcPort,
		dstPort: pkt.DstPort,
		proto:   pkt.Protocol,
	}
	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.flows) > 4096 {
		cutoff := now.Add(-2 * time.Minute)
		for k, st := range p.flows {
			if st.lastSeen.Before(cutoff) {
				delete(p.flows, k)
			}
		}
		if len(p.flows) > 4096 {
			p.flows = make(map[flowKey]*flowState, 256)
		}
	}

	st, ok := p.flows[key]
	if !ok || now.Sub(st.lastSeen) > 2*time.Minute {
		st = &flowState{count: 1, lastSeen: now}
		p.flows[key] = st
		return 1
	}
	st.count++
	st.lastSeen = now
	return st.count
}
