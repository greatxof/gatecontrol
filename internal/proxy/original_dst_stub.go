//go:build !linux

package proxy

import (
	"errors"
	"net"
)

// ErrOriginalDstUnsupported is returned on non-Linux platforms where SO_ORIGINAL_DST is unavailable.
var ErrOriginalDstUnsupported = errors.New("SO_ORIGINAL_DST is only supported on Linux")

// GetOriginalDst returns ErrOriginalDstUnsupported on non-Linux platforms.
func GetOriginalDst(_ net.Conn) (string, error) {
	return "", ErrOriginalDstUnsupported
}
