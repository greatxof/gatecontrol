package appcontrol

import (
	"encoding/binary"
	"testing"

	"gatecontrol/internal/config"
)

func buildTestClientHello(sni string) []byte {
	nameBytes := []byte(sni)
	// server_name entry: type(1)=0x00, len(2), host
	entry := make([]byte, 3+len(nameBytes))
	entry[0] = 0x00
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(nameBytes)))
	copy(entry[3:], nameBytes)

	// server_name list: len(2) + entry
	sniList := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(len(entry)))
	copy(sniList[2:], entry)

	// extension: type(2)=0x0000, len(2) + sniList
	ext := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniList)))
	copy(ext[4:], sniList)

	// ClientHello body: version(2) + random(32) + sessLen(1=0) + csLen(2=2) + cs(2) + compLen(1=1) + comp(1=0) + extTotal(2) + ext
	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03) // TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x00, 0x02) // cipher suites len
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00) // compression
	extLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(extLenBuf, uint16(len(ext)))
	body = append(body, extLenBuf...)
	body = append(body, ext...)

	// Handshake header: type=0x01, len(3)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record: 0x16, 0x03, 0x01, len(2)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestAppControlDNSAndSNIBlocking(t *testing.T) {
	cfg := config.DefaultConfig()
	eng := NewEngine()

	// Staff group should be blocked for AnyDesk, TeamViewer, RustDesk, RuDesktop, BitTorrent
	cases := []struct {
		host string
		app  string
	}{
		{"relay-1.net.anydesk.com", "AnyDesk"},
		{"router.teamviewer.com", "TeamViewer"},
		{"rs-ny.rustdesk.com", "RustDesk"},
		{"relay.rudesktop.ru", "RuDesktop"},
		{"rutracker.org", "BitTorrent"},
	}
	for _, tc := range cases {
		d := eng.EvaluateDNS(cfg, "192.168.10.50", tc.host, []string{"grp_staff"})
		if d.Allowed || d.MatchedApp != tc.app {
			t.Fatalf("expected %s to be blocked as %s, got %+v", tc.host, tc.app, d)
		}
	}

	// Exempt IT group should be allowed
	dExempt := eng.EvaluateDNS(cfg, "192.168.10.10", "relay-1.net.anydesk.com", []string{"grp_it"})
	if !dExempt.Allowed || dExempt.Stage != "exempt" {
		t.Fatalf("expected grp_it to be exempt, got %+v", dExempt)
	}
}

func TestAppControlFirstPacketAndFastPath(t *testing.T) {
	cfg := config.DefaultConfig()
	eng := NewEngine()

	// TLS ClientHello SNI extraction
	hello := buildTestClientHello("boot.net.anydesk.com")
	sni, ok := ExtractTLSSNI(hello)
	if !ok || sni != "boot.net.anydesk.com" {
		t.Fatalf("ExtractTLSSNI failed: ok=%v sni=%q", ok, sni)
	}
	dTLS := eng.Inspect(cfg, PacketInspectRequest{
		SrcIP:        "192.168.10.50",
		DstIP:        "1.2.3.4",
		DstPort:      443,
		Protocol:     "tcp",
		Payload:      hello,
		PacketNumber: 1,
		UserGroups:   []string{"grp_staff"},
	})
	if dTLS.Allowed || dTLS.MatchedApp != "AnyDesk" || dTLS.Stage != "sni" {
		t.Fatalf("expected TLS SNI AnyDesk block, got %+v", dTLS)
	}

	// BitTorrent handshake in first packet
	dBT := eng.Inspect(cfg, PacketInspectRequest{
		SrcIP:        "192.168.10.50",
		DstIP:        "45.10.10.10",
		DstPort:      40000,
		Protocol:     "tcp",
		Payload:      []byte("\x13BitTorrent protocol\x00\x00\x00\x00"),
		PacketNumber: 1,
		UserGroups:   []string{"grp_staff"},
	})
	if dBT.Allowed || dBT.MatchedApp != "BitTorrent" || dBT.Stage != "first_packet" {
		t.Fatalf("expected BitTorrent first_packet block, got %+v", dBT)
	}

	// Fast-path bypass after MaxInspectPackets (8)
	dFast := eng.Inspect(cfg, PacketInspectRequest{
		SrcIP:        "192.168.10.50",
		DstIP:        "45.10.10.10",
		DstPort:      40000,
		Protocol:     "tcp",
		Payload:      []byte("\x13BitTorrent protocol"),
		PacketNumber: 9,
		UserGroups:   []string{"grp_staff"},
	})
	if !dFast.Allowed || dFast.Stage != "fast_path" {
		t.Fatalf("expected fast_path allow for packet 9, got %+v", dFast)
	}
}

func TestEngineEventSink(t *testing.T) {
	cfg := config.DefaultConfig()
	e := NewEngine()
	var got []BlockEvent
	var reasons []string
	e.SetEventSink(func(ev BlockEvent, reason string) {
		got = append(got, ev)
		reasons = append(reasons, reason)
	})
	dec := e.EvaluateDNS(cfg, "192.168.10.22", "relay-1.net.anydesk.com", []string{"grp_staff"})
	if dec.Allowed {
		t.Fatalf("expected AnyDesk DNS blocked")
	}
	if len(got) != 1 || got[0].App != "AnyDesk" || got[0].SrcIP != "192.168.10.22" || len(reasons[0]) == 0 {
		t.Fatalf("expected event sink callback, got %+v %+v", got, reasons)
	}
}
