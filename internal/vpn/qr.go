package vpn

import (
	"encoding/base64"
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// GenerateQRSVG renders content as a crisp, scalable SVG QR code using pure Go.
func GenerateQRSVG(content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", fmt.Errorf("qr content cannot be empty")
	}
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("generate qr: %w", err)
	}
	bitmap := q.Bitmap()
	n := len(bitmap)
	if n == 0 {
		return "", fmt.Errorf("empty qr bitmap")
	}

	var path strings.Builder
	for y, row := range bitmap {
		for x, dark := range row {
			if dark {
				path.WriteString(fmt.Sprintf("M%d %dh1v1h-1z", x, y))
			}
		}
	}

	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#ffffff"/><path d="%s" fill="#000000"/></svg>`,
		n, n, n, n, path.String(),
	), nil
}

// GenerateQRSVGDataURI returns a base64-encoded SVG data URI for inline <img> rendering.
func GenerateQRSVGDataURI(content string) (string, error) {
	svg, err := GenerateQRSVG(content)
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}

// GenerateQRPNG renders content as a PNG QR code of the requested pixel size.
func GenerateQRPNG(content string, size int) ([]byte, error) {
	if strings.TrimSpace(content) == "" {
		return nil, fmt.Errorf("qr content cannot be empty")
	}
	if size <= 0 {
		size = 256
	}
	pngBytes, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		return nil, fmt.Errorf("generate qr png: %w", err)
	}
	return pngBytes, nil
}
