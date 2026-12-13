package antivirus

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type ScanResult struct {
	Clean      bool   `json:"clean"`
	Infected   bool   `json:"infected"`
	Signature  string `json:"signature,omitempty"`
	Skipped    bool   `json:"skipped,omitempty"`
	SkipReason string `json:"skipReason,omitempty"`
	Action     string `json:"action"` // allow | block
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"durationMs"`
}

// VersionInfo holds parsed output of the clamd zVERSION command.
type VersionInfo struct {
	Raw           string `json:"raw"`
	EngineVersion string `json:"engineVersion"`
	DBVersion     string `json:"dbVersion"`
	DBDate        string `json:"dbDate"`
	Mock          bool   `json:"mock,omitempty"`
}

// ParseVersionResponse parses a clamd VERSION string like "ClamAV 1.3.1/27250/Thu Apr 18 09:20:00 2024".
func ParseVersionResponse(raw string) VersionInfo {
	clean := strings.TrimSpace(strings.TrimRight(raw, "\x00"))
	info := VersionInfo{Raw: clean}
	parts := strings.SplitN(clean, "/", 3)
	if len(parts) >= 1 {
		eng := strings.TrimSpace(parts[0])
		eng = strings.TrimSpace(strings.TrimPrefix(eng, "ClamAV"))
		info.EngineVersion = eng
	}
	if len(parts) >= 2 {
		info.DBVersion = strings.TrimSpace(parts[1])
	}
	if len(parts) >= 3 {
		info.DBDate = strings.TrimSpace(parts[2])
	}
	return info
}

// MockVersionInfo returns a deterministic ClamAV version response for mock/dev mode.
func MockVersionInfo() VersionInfo {
	return VersionInfo{
		Raw:           "ClamAV 1.3.1/27500/Mock Dev DB",
		EngineVersion: "1.3.1",
		DBVersion:     "27500",
		DBDate:        "Mock Dev DB",
		Mock:          true,
	}
}

type ClamAVClient struct {
	Address     string
	Timeout     time.Duration
	MaxFileSize int64
	FailPolicy  string // fail_open | fail_closed
}

func NewClamAVClient(address string, timeoutSec, maxFileSizeMB int, failPolicy string) *ClamAVClient {
	if address == "" {
		address = "127.0.0.1:3310"
	}
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	if maxFileSizeMB <= 0 {
		maxFileSizeMB = 25
	}
	if failPolicy != "fail_closed" {
		failPolicy = "fail_open"
	}
	return &ClamAVClient{
		Address:     address,
		Timeout:     time.Duration(timeoutSec) * time.Second,
		MaxFileSize: int64(maxFileSizeMB) * 1024 * 1024,
		FailPolicy:  failPolicy,
	}
}

func (c *ClamAVClient) dial(ctx context.Context) (net.Conn, error) {
	network := "tcp"
	addr := c.Address
	if strings.HasPrefix(addr, "unix://") {
		network = "unix"
		addr = strings.TrimPrefix(addr, "unix://")
	}
	d := net.Dialer{Timeout: c.Timeout}
	return d.DialContext(ctx, network, addr)
}

func (c *ClamAVClient) Ping(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.Timeout))

	if _, err := conn.Write([]byte("zPING\x00")); err != nil {
		return err
	}
	resp, err := bufio.NewReader(conn).ReadString('\x00')
	if err != nil && err != io.EOF {
		return err
	}
	resp = strings.TrimSpace(strings.TrimRight(resp, "\x00"))
	if resp != "PONG" {
		return fmt.Errorf("unexpected clamd PING response %q", resp)
	}
	return nil
}

// Version queries clamd via zVERSION and parses the engine and virus database version.
func (c *ClamAVClient) Version(ctx context.Context) (VersionInfo, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return VersionInfo{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.Timeout))

	if _, err := conn.Write([]byte("zVERSION\x00")); err != nil {
		return VersionInfo{}, err
	}
	resp, err := bufio.NewReader(conn).ReadString('\x00')
	if err != nil && err != io.EOF {
		return VersionInfo{}, err
	}
	clean := strings.TrimSpace(strings.TrimRight(resp, "\x00"))
	if clean == "" {
		return VersionInfo{}, fmt.Errorf("empty clamd VERSION response")
	}
	return ParseVersionResponse(clean), nil
}

func (c *ClamAVClient) ScanStream(ctx context.Context, r io.Reader, sizeHint int64) ScanResult {
	start := time.Now()
	if c.MaxFileSize > 0 && sizeHint > c.MaxFileSize {
		return ScanResult{
			Clean:      true,
			Skipped:    true,
			SkipReason: fmt.Sprintf("file size %d exceeds max limit %d bytes", sizeHint, c.MaxFileSize),
			Action:     "allow",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	failResult := func(err error) ScanResult {
		action := "allow"
		if c.FailPolicy == "fail_closed" {
			action = "block"
		}
		return ScanResult{
			Clean:      false,
			Action:     action,
			Error:      err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return failResult(fmt.Errorf("clamd connect: %w", err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.Timeout))

	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return failResult(fmt.Errorf("clamd write INSTREAM: %w", err))
	}

	buf := make([]byte, 32*1024)
	var hdr [4]byte
	var total int64

	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if c.MaxFileSize > 0 && total > c.MaxFileSize {
				return ScanResult{
					Clean:      true,
					Skipped:    true,
					SkipReason: fmt.Sprintf("stream exceeded max limit %d bytes", c.MaxFileSize),
					Action:     "allow",
					DurationMs: time.Since(start).Milliseconds(),
				}
			}
			binary.BigEndian.PutUint32(hdr[:], uint32(n))
			if _, err := conn.Write(hdr[:]); err != nil {
				return failResult(fmt.Errorf("clamd chunk header: %w", err))
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return failResult(fmt.Errorf("clamd chunk body: %w", err))
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return failResult(fmt.Errorf("read stream: %w", readErr))
		}
	}

	// Zero-length chunk terminates INSTREAM
	binary.BigEndian.PutUint32(hdr[:], 0)
	if _, err := conn.Write(hdr[:]); err != nil {
		return failResult(fmt.Errorf("clamd EOF chunk: %w", err))
	}

	resp, err := bufio.NewReader(conn).ReadString('\x00')
	if err != nil && err != io.EOF {
		return failResult(fmt.Errorf("clamd response: %w", err))
	}
	resp = strings.TrimSpace(strings.TrimRight(resp, "\x00"))
	dur := time.Since(start).Milliseconds()

	if strings.HasSuffix(resp, "OK") {
		return ScanResult{
			Clean:      true,
			Infected:   false,
			Action:     "allow",
			DurationMs: dur,
		}
	}
	if strings.HasSuffix(resp, "FOUND") {
		sig := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(resp, "stream:"), "FOUND"))
		return ScanResult{
			Clean:      false,
			Infected:   true,
			Signature:  sig,
			Action:     "block",
			DurationMs: dur,
		}
	}

	return failResult(fmt.Errorf("unexpected clamd response: %s", resp))
}
