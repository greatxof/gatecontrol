//go:build linux

package proxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

// GetOriginalDst retrieves the original IPv4 destination (ip:port) before nftables REDIRECT.
func GetOriginalDst(conn net.Conn) (string, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return "", fmt.Errorf("connection does not implement syscall.Conn")
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return "", err
	}

	var raw [16]byte
	addrLen := uint32(len(raw))
	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.SOL_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if err != nil {
		return "", err
	}
	if sockErr != nil {
		return "", fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", sockErr)
	}

	port := binary.BigEndian.Uint16(raw[2:4])
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7]).String()
	return fmt.Sprintf("%s:%d", ip, port), nil
}
