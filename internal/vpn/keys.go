package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"gatecontrol/internal/config"
)

// KeyPair holds a base64-encoded private and public key pair.
type KeyPair struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
}

// GenerateWireGuardKeyPair generates a Curve25519 key pair in standard WireGuard base64 format.
func GenerateWireGuardKeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate wireguard key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// DeriveWireGuardPublicKey derives the WireGuard public key from a standard base64 private key.
func DeriveWireGuardPublicKey(privateKeyB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKeyB64))
	if err != nil {
		return "", fmt.Errorf("decode wireguard private key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("invalid wireguard private key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// GeneratePresharedKey generates a 32-byte random WireGuard preshared key in standard base64.
func GeneratePresharedKey() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// GenerateX25519KeyPair generates a Reality X25519 key pair in raw URL-safe base64 (no padding).
func GenerateX25519KeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate x25519 key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// GenerateShortID generates a random hex ShortID for VLESS-Reality (1 to 8 bytes).
func GenerateShortID(byteLen int) (string, error) {
	if byteLen <= 0 || byteLen > 8 {
		byteLen = 8
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate short id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateUUIDv4 generates an RFC 4122 version 4 UUID using crypto/rand.
func GenerateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// BuildWireGuardClientConfig renders a standard WireGuard client .conf file for a peer.
func BuildWireGuardClientConfig(iface config.WireGuardInterface, peer config.WireGuardPeer, clientPrivateKey string) (string, error) {
	priv := strings.TrimSpace(clientPrivateKey)
	if priv == "" {
		priv = strings.TrimSpace(peer.PrivateKey)
	}
	if priv == "" {
		return "", fmt.Errorf("client private key is not available for peer %q", peer.Name)
	}
	if strings.TrimSpace(iface.PublicKey) == "" {
		return "", fmt.Errorf("interface %q has no public key", iface.Name)
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", priv))
	if len(peer.AllowedIPs) > 0 {
		b.WriteString(fmt.Sprintf("Address = %s\n", strings.Join(peer.AllowedIPs, ", ")))
	}
	if len(iface.DNS) > 0 {
		b.WriteString(fmt.Sprintf("DNS = %s\n", strings.Join(iface.DNS, ", ")))
	}
	if iface.MTU > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", iface.MTU))
	}

	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", strings.TrimSpace(iface.PublicKey)))
	if strings.TrimSpace(peer.PresharedKey) != "" {
		b.WriteString(fmt.Sprintf("PresharedKey = %s\n", strings.TrimSpace(peer.PresharedKey)))
	}
	host := strings.TrimSpace(iface.EndpointHost)
	if host == "" {
		host = "YOUR_GATEWAY_PUBLIC_IP"
	}
	b.WriteString(fmt.Sprintf("Endpoint = %s:%d\n", host, iface.ListenPort))
	b.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	keepalive := peer.PersistentKeepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", keepalive))
	return b.String(), nil
}
