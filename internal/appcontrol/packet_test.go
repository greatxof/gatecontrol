package appcontrol

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"gatecontrol/internal/config"
)

func buildTestIPv4TCPPacket(srcIP, dstIP string, srcPort, dstPort int, payload []byte) []byte {
	ipHdrLen := 20
	tcpHdrLen := 20
	totalLen := ipHdrLen + tcpHdrLen + len(payload)
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = protoTCP
	copy(pkt[12:16], net.ParseIP(srcIP).To4())
	copy(pkt[16:20], net.ParseIP(dstIP).To4())

	tcp := pkt[ipHdrLen:]
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	tcp[12] = 0x50 // Data offset = 5 (20 bytes)
	copy(tcp[tcpHdrLen:], payload)
	return pkt
}

func buildTestIPv4UDPPacket(srcIP, dstIP string, srcPort, dstPort int, payload []byte) []byte {
	ipHdrLen := 20
	udpHdrLen := 8
	udpLen := udpHdrLen + len(payload)
	totalLen := ipHdrLen + udpLen
	pkt := make([]byte, totalLen)

	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = protoUDP
	copy(pkt[12:16], net.ParseIP(srcIP).To4())
	copy(pkt[16:20], net.ParseIP(dstIP).To4())

	udp := pkt[ipHdrLen:]
	binary.BigEndian.PutUint16(udp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(udp[2:4], uint16(dstPort))
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[udpHdrLen:], payload)
	return pkt
}

func TestParseIPv4Packet(t *testing.T) {
	tcpRaw := buildTestIPv4TCPPacket("192.168.10.50", "93.184.216.34", 51234, 443, []byte("hello-tcp"))
	pkt, err := ParseIPv4Packet(tcpRaw)
	if err != nil {
		t.Fatalf("ParseIPv4Packet TCP failed: %v", err)
	}
	if pkt.Protocol != "tcp" || pkt.SrcIP != "192.168.10.50" || pkt.DstPort != 443 || string(pkt.Payload) != "hello-tcp" {
		t.Fatalf("unexpected parsed TCP packet: %+v", pkt)
	}

	udpRaw := buildTestIPv4UDPPacket("192.168.10.50", "1.1.1.1", 55000, 53, []byte("hello-udp"))
	udpPkt, err := ParseIPv4Packet(udpRaw)
	if err != nil {
		t.Fatalf("ParseIPv4Packet UDP failed: %v", err)
	}
	if udpPkt.Protocol != "udp" || udpPkt.DstPort != 53 || string(udpPkt.Payload) != "hello-udp" {
		t.Fatalf("unexpected parsed UDP packet: %+v", udpPkt)
	}

	if _, err := ParseIPv4Packet([]byte{0x45, 0x00}); err == nil {
		t.Fatalf("expected error on truncated IPv4 packet")
	}
	if _, err := ParseIPv4Packet(make([]byte, 20)); err == nil {
		t.Fatalf("expected error on IP version 0")
	}
}

func TestPacketProcessorEvaluateRawPacket(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AppControl.MaxInspectPackets = 2
	engine := NewEngine()
	groupsByIP := map[string][]string{
		"192.168.10.10": {"grp_it"},
		"192.168.10.50": {"grp_staff"},
	}
	proc := NewPacketProcessor(engine, func() *config.Config { return cfg }, func(ip string) []string {
		return groupsByIP[ip]
	})

	// 1. BitTorrent first packet -> VerdictDrop
	btRaw := buildTestIPv4TCPPacket("192.168.10.50", "185.1.2.3", 50001, 51413, []byte("\x13BitTorrent protocol\x00\x00"))
	verdict, dec := proc.EvaluateRawPacket(btRaw)
	if verdict != VerdictDrop || dec.MatchedApp != "BitTorrent" {
		t.Fatalf("expected BitTorrent VerdictDrop, got verdict=%d dec=%+v", verdict, dec)
	}

	// 2. TLS ClientHello with AnyDesk SNI -> VerdictDrop
	ch := buildTestClientHello("boot.net.anydesk.com")
	adRaw := buildTestIPv4TCPPacket("192.168.10.50", "104.16.1.1", 50002, 443, ch)
	verdict, dec = proc.EvaluateRawPacket(adRaw)
	if verdict != VerdictDrop || dec.MatchedApp != "AnyDesk" {
		t.Fatalf("expected AnyDesk SNI VerdictDrop, got verdict=%d dec=%+v", verdict, dec)
	}

	// 3. Exempt group -> VerdictAccept even for BitTorrent
	itRaw := buildTestIPv4TCPPacket("192.168.10.10", "185.1.2.3", 50003, 51413, []byte("\x13BitTorrent protocol\x00\x00"))
	verdict, dec = proc.EvaluateRawPacket(itRaw)
	if verdict != VerdictAccept || dec.Stage != "exempt" {
		t.Fatalf("expected exempt VerdictAccept, got verdict=%d dec=%+v", verdict, dec)
	}

	// 4. Clean HTTP packet -> VerdictAccept, and packet 3 hits fast_path
	cleanRaw := buildTestIPv4TCPPacket("192.168.10.50", "93.184.216.34", 50004, 80, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	for i := 1; i <= 2; i++ {
		verdict, _ = proc.EvaluateRawPacket(cleanRaw)
		if verdict != VerdictAccept {
			t.Fatalf("packet %d expected VerdictAccept", i)
		}
	}
	verdict, dec = proc.EvaluateRawPacket(cleanRaw)
	if verdict != VerdictAccept || dec.Stage != "fast_path" {
		t.Fatalf("packet 3 expected fast_path VerdictAccept, got verdict=%d dec=%+v", verdict, dec)
	}

	// 5. Malformed packet -> safe fallback VerdictAccept
	verdict, _ = proc.EvaluateRawPacket([]byte{0x01, 0x02})
	if verdict != VerdictAccept {
		t.Fatalf("expected safe fallback VerdictAccept on malformed packet")
	}
}

func TestNFQueueWireHelpersAndWorker(t *testing.T) {
	vMsg := BuildNFQVerdictMsg(7, 100, 42, VerdictDrop)
	if len(vMsg) != 32 {
		t.Fatalf("unexpected verdict msg length %d", len(vMsg))
	}
	if binary.BigEndian.Uint32(vMsg[24:28]) != VerdictDrop || binary.BigEndian.Uint32(vMsg[28:32]) != 42 {
		t.Fatalf("unexpected verdict payload")
	}

	// Build a synthetic NFQNL_MSG_PACKET netlink message
	var hdr [7]byte
	binary.BigEndian.PutUint32(hdr[0:4], 99)
	binary.BigEndian.PutUint16(hdr[4:6], 0x0800)
	hdr[6] = 2
	attrs := appendNLAttr(nil, nfqaPacketHdr, hdr[:])
	payload := buildTestIPv4TCPPacket("192.168.10.50", "1.1.1.1", 1234, 80, []byte("GET / HTTP/1.1\r\n\r\n"))
	attrs = appendNLAttr(attrs, nfqaPayload, payload)
	pktMsg := buildNFNetlinkMsg(uint16((nfnlSubsysQueue<<8)|nfqnlMsgPacket), 0, 1, 100, 2, attrs)

	pktID, parsedPayload, isPacket, err := ParseNFQPacketMsg(pktMsg)
	if err != nil || !isPacket || pktID != 99 || len(parsedPayload) != len(payload) {
		t.Fatalf("ParseNFQPacketMsg failed: id=%d isPacket=%v len=%d err=%v", pktID, isPacket, len(parsedPayload), err)
	}

	worker := NewNFQueueWorker(100, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := worker.Start(ctx); err != nil {
		t.Fatalf("worker.Start returned error: %v", err)
	}
	if worker.Stats().QueueNum != 100 {
		t.Fatalf("unexpected queue number %d", worker.Stats().QueueNum)
	}
}
