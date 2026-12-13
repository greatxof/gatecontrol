package appcontrol

import (
	"context"
	"encoding/binary"
	"fmt"
)

const (
	netlinkNetfilter = 12
	nfNetlinkV0      = 0

	nfnlSubsysQueue = 3
	nfqnlMsgPacket  = 0
	nfqnlMsgVerdict = 1
	nfqnlMsgConfig  = 2

	nfqnlCfgCmdNone     = 0
	nfqnlCfgCmdBind     = 1
	nfqnlCfgCmdUnbind   = 2
	nfqnlCfgCmdPFBind   = 3
	nfqnlCfgCmdPFUnbind = 4

	nfqaCfgCmd      = 1
	nfqaCfgParams   = 2
	nfqaCfgFlags    = 4
	nfqaCfgMask     = 5
	nfqaCfgFailOpen = 1 << 0

	nfqnlCopyPacket = 2

	nfqaPacketHdr = 1
	nfqaPayload   = 10

	nfqaVerdictHdr = 1

	nlMsgHdrLen   = 16
	nfGenMsgLen   = 4
	nlaHdrLen     = 4
	nlMsgTypeDone = 3
	nlMsgTypeErr  = 2
	nlmFRequest   = 1
	nlmFAck       = 4
)

// NFQueueStats tracks runtime statistics for the NFQUEUE worker.
type NFQueueStats struct {
	QueueNum    uint16 `json:"queueNum"`
	Running     bool   `json:"running"`
	PacketsRead uint64 `json:"packetsRead"`
	Accepted    uint64 `json:"accepted"`
	Dropped     uint64 `json:"dropped"`
	Errors      uint64 `json:"errors"`
}

// NFQueueWorker reads packets from an nftables queue and issues verdicts.
type NFQueueWorker interface {
	Start(ctx context.Context) error
	Stats() NFQueueStats
}

// NewNFQueueWorker constructs the platform-appropriate NFQUEUE worker.
func NewNFQueueWorker(queueNum uint16, proc *PacketProcessor) NFQueueWorker {
	return newPlatformNFQueueWorker(queueNum, proc)
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func buildNFNetlinkMsg(msgType uint16, flags uint16, seq uint32, resID uint16, family uint8, attrs []byte) []byte {
	totalLen := nlMsgHdrLen + nfGenMsgLen + len(attrs)
	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint16(buf[4:6], msgType)
	binary.LittleEndian.PutUint16(buf[6:8], flags)
	binary.LittleEndian.PutUint32(buf[8:12], seq)
	binary.LittleEndian.PutUint32(buf[12:16], 0)

	buf[16] = family
	buf[17] = nfNetlinkV0
	binary.BigEndian.PutUint16(buf[18:20], resID)
	copy(buf[20:], attrs)
	return buf
}

func appendNLAttr(dst []byte, attrType uint16, val []byte) []byte {
	rawLen := nlaHdrLen + len(val)
	padded := align4(rawLen)
	start := len(dst)
	dst = append(dst, make([]byte, padded)...)
	binary.LittleEndian.PutUint16(dst[start:start+2], uint16(rawLen))
	binary.LittleEndian.PutUint16(dst[start+2:start+4], attrType)
	copy(dst[start+4:], val)
	return dst
}

// BuildNFQConfigCmdMsg constructs a netlink NFQNL_MSG_CONFIG command message.
func BuildNFQConfigCmdMsg(seq uint32, queueNum uint16, cmd uint8, pf uint16) []byte {
	var val [4]byte
	val[0] = cmd
	val[1] = 0
	binary.BigEndian.PutUint16(val[2:4], pf)
	attrs := appendNLAttr(nil, nfqaCfgCmd, val[:])
	msgType := uint16((nfnlSubsysQueue << 8) | nfqnlMsgConfig)
	return buildNFNetlinkMsg(msgType, nlmFRequest|nlmFAck, seq, queueNum, 0, attrs)
}

// BuildNFQConfigParamsMsg constructs a netlink NFQNL_MSG_CONFIG params + fail-open flags message.
func BuildNFQConfigParamsMsg(seq uint32, queueNum uint16, copyRange uint32, failOpen bool) []byte {
	var params [5]byte
	binary.BigEndian.PutUint32(params[0:4], copyRange)
	params[4] = nfqnlCopyPacket
	attrs := appendNLAttr(nil, nfqaCfgParams, params[:])

	if failOpen {
		var flags [4]byte
		binary.BigEndian.PutUint32(flags[:], nfqaCfgFailOpen)
		attrs = appendNLAttr(attrs, nfqaCfgFlags, flags[:])
		attrs = appendNLAttr(attrs, nfqaCfgMask, flags[:])
	}

	msgType := uint16((nfnlSubsysQueue << 8) | nfqnlMsgConfig)
	return buildNFNetlinkMsg(msgType, nlmFRequest|nlmFAck, seq, queueNum, 0, attrs)
}

// BuildNFQVerdictMsg constructs a netlink NFQNL_MSG_VERDICT message for a packet ID.
func BuildNFQVerdictMsg(seq uint32, queueNum uint16, packetID uint32, verdict uint32) []byte {
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], verdict)
	binary.BigEndian.PutUint32(hdr[4:8], packetID)
	attrs := appendNLAttr(nil, nfqaVerdictHdr, hdr[:])
	msgType := uint16((nfnlSubsysQueue << 8) | nfqnlMsgVerdict)
	return buildNFNetlinkMsg(msgType, nlmFRequest, seq, queueNum, 0, attrs)
}

// ParseNFQPacketMsg extracts the NFQUEUE packet ID and raw L3 payload from a netlink message.
func ParseNFQPacketMsg(msg []byte) (packetID uint32, payload []byte, isPacket bool, err error) {
	if len(msg) < nlMsgHdrLen {
		return 0, nil, false, fmt.Errorf("netlink message too short: %d", len(msg))
	}
	msgLen := int(binary.LittleEndian.Uint32(msg[0:4]))
	msgType := binary.LittleEndian.Uint16(msg[4:6])
	if msgLen < nlMsgHdrLen || msgLen > len(msg) {
		return 0, nil, false, fmt.Errorf("invalid netlink length %d (buf=%d)", msgLen, len(msg))
	}
	expectedType := uint16((nfnlSubsysQueue << 8) | nfqnlMsgPacket)
	if msgType != expectedType {
		return 0, nil, false, nil
	}
	if msgLen < nlMsgHdrLen+nfGenMsgLen {
		return 0, nil, false, fmt.Errorf("truncated nfgenmsg")
	}

	var hasHdr bool
	pos := nlMsgHdrLen + nfGenMsgLen
	for pos+nlaHdrLen <= msgLen {
		nlaLen := int(binary.LittleEndian.Uint16(msg[pos : pos+2]))
		nlaType := binary.LittleEndian.Uint16(msg[pos+2 : pos+4]) & 0x7fff
		if nlaLen < nlaHdrLen || pos+nlaLen > msgLen {
			break
		}
		val := msg[pos+nlaHdrLen : pos+nlaLen]
		switch nlaType {
		case nfqaPacketHdr:
			if len(val) >= 4 {
				packetID = binary.BigEndian.Uint32(val[0:4])
				hasHdr = true
			}
		case nfqaPayload:
			payload = val
		}
		pos += align4(nlaLen)
	}
	if !hasHdr {
		return 0, nil, false, fmt.Errorf("missing NFQA_PACKET_HDR attribute")
	}
	return packetID, payload, true, nil
}
