//go:build linux

package appcontrol

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
)

type linuxNFQueueWorker struct {
	queueNum uint16
	proc     *PacketProcessor
	seq      uint32

	running     atomic.Bool
	packetsRead atomic.Uint64
	accepted    atomic.Uint64
	dropped     atomic.Uint64
	errors      atomic.Uint64
	mu          sync.Mutex
}

func newPlatformNFQueueWorker(queueNum uint16, proc *PacketProcessor) NFQueueWorker {
	return &linuxNFQueueWorker{
		queueNum: queueNum,
		proc:     proc,
	}
}

func (w *linuxNFQueueWorker) Stats() NFQueueStats {
	return NFQueueStats{
		QueueNum:    w.queueNum,
		Running:     w.running.Load(),
		PacketsRead: w.packetsRead.Load(),
		Accepted:    w.accepted.Load(),
		Dropped:     w.dropped.Load(),
		Errors:      w.errors.Load(),
	}
}

func (w *linuxNFQueueWorker) nextSeq() uint32 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	return w.seq
}

func (w *linuxNFQueueWorker) Start(ctx context.Context) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("open netlink nfqueue socket: %w", err)
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind netlink nfqueue socket: %w", err)
	}

	tv := syscall.Timeval{Sec: 0, Usec: 500000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("set netlink SO_RCVTIMEO: %w", err)
	}

	if err := w.configureQueue(fd); err != nil {
		return err
	}
	defer w.unbindQueue(fd)

	w.running.Store(true)
	defer w.running.Store(false)

	buf := make([]byte, 65535)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			w.errors.Add(1)
			return fmt.Errorf("nfqueue recvfrom: %w", err)
		}
		if n <= 0 {
			continue
		}
		w.handleBuffer(fd, buf[:n])
	}
}

func (w *linuxNFQueueWorker) configureQueue(fd int) error {
	peer := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	msgs := [][]byte{
		BuildNFQConfigCmdMsg(w.nextSeq(), w.queueNum, nfqnlCfgCmdPFUnbind, syscall.AF_INET),
		BuildNFQConfigCmdMsg(w.nextSeq(), w.queueNum, nfqnlCfgCmdPFBind, syscall.AF_INET),
		BuildNFQConfigCmdMsg(w.nextSeq(), w.queueNum, nfqnlCfgCmdBind, syscall.AF_INET),
		BuildNFQConfigParamsMsg(w.nextSeq(), w.queueNum, 2048, true),
	}
	for _, m := range msgs {
		if err := syscall.Sendto(fd, m, 0, peer); err != nil {
			return fmt.Errorf("nfqueue config sendto: %w", err)
		}
	}
	return nil
}

func (w *linuxNFQueueWorker) unbindQueue(fd int) {
	peer := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	msg := BuildNFQConfigCmdMsg(w.nextSeq(), w.queueNum, nfqnlCfgCmdUnbind, syscall.AF_INET)
	_ = syscall.Sendto(fd, msg, 0, peer)
}

func (w *linuxNFQueueWorker) handleBuffer(fd int, data []byte) {
	peer := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	offset := 0
	for offset+nlMsgHdrLen <= len(data) {
		msgLen := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		if msgLen < nlMsgHdrLen || offset+msgLen > len(data) {
			break
		}
		msg := data[offset : offset+msgLen]
		offset += align4(msgLen)

		pktID, payload, isPacket, err := ParseNFQPacketMsg(msg)
		if err != nil {
			w.errors.Add(1)
			continue
		}
		if !isPacket {
			continue
		}

		w.packetsRead.Add(1)
		verdict := VerdictAccept
		if w.proc != nil {
			verdict, _ = w.proc.EvaluateRawPacket(payload)
		}
		if verdict == VerdictDrop {
			w.dropped.Add(1)
		} else {
			w.accepted.Add(1)
		}

		vMsg := BuildNFQVerdictMsg(w.nextSeq(), w.queueNum, pktID, verdict)
		if err := syscall.Sendto(fd, vMsg, 0, peer); err != nil {
			w.errors.Add(1)
		}
	}
}
