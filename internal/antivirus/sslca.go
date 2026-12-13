package antivirus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CAInfo struct {
	Exists            bool      `json:"exists"`
	CommonName        string    `json:"commonName,omitempty"`
	FingerprintSHA256 string    `json:"fingerprintSha256,omitempty"`
	Serial            string    `json:"serial,omitempty"`
	NotBefore         time.Time `json:"notBefore,omitempty"`
	NotAfter          time.Time `json:"notAfter,omitempty"`
}

type CAManager struct {
	mu       sync.RWMutex
	certPath string
	keyPath  string
}

func NewCAManager(certDir string) *CAManager {
	return &CAManager{
		certPath: filepath.Join(certDir, "inspection-ca.crt"),
		keyPath:  filepath.Join(certDir, "inspection-ca.key"),
	}
}

func (m *CAManager) Status() CAInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cert, _, err := m.loadLocked()
	if err != nil {
		return CAInfo{Exists: false}
	}
	sum := sha256.Sum256(cert.Raw)
	return CAInfo{
		Exists:            true,
		CommonName:        cert.Subject.CommonName,
		FingerprintSHA256: strings.ToUpper(hex.EncodeToString(sum[:])),
		Serial:            cert.SerialNumber.Text(16),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
	}
}

func (m *CAManager) Generate(commonName string) (CAInfo, error) {
	if strings.TrimSpace(commonName) == "" {
		commonName = "GateControl Local Inspection Root CA"
	}
	if err := os.MkdirAll(filepath.Dir(m.certPath), 0o700); err != nil {
		return CAInfo{}, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CAInfo{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"GateControl SSL Inspection"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return CAInfo{}, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return CAInfo{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.WriteFile(m.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), 0o644); err != nil {
		return CAInfo{}, err
	}
	if err := os.WriteFile(m.keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0o600); err != nil {
		return CAInfo{}, err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return CAInfo{}, err
	}
	sum := sha256.Sum256(cert.Raw)
	return CAInfo{
		Exists:            true,
		CommonName:        cert.Subject.CommonName,
		FingerprintSHA256: strings.ToUpper(hex.EncodeToString(sum[:])),
		Serial:            cert.SerialNumber.Text(16),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
	}, nil
}

func (m *CAManager) ExportCertPEM() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, err := os.ReadFile(m.certPath)
	if err != nil {
		return nil, fmt.Errorf("inspection Root CA not generated yet: %w", err)
	}
	return raw, nil
}

// ExportBundlePEM returns the Root CA certificate and private key PEM bytes,
// or nil, nil, nil if the CA has not been generated yet.
func (m *CAManager) ExportBundlePEM() (certPEM, keyPEM []byte, err error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	certRaw, err := os.ReadFile(m.certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	keyRaw, err := os.ReadFile(m.keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return certRaw, keyRaw, nil
}

// ValidateCABundlePEM verifies that certPEM and keyPEM form a valid matching ECDSA Root CA pair.
func ValidateCABundlePEM(certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return fmt.Errorf("both CA certificate and private key PEM are required")
	}
	certBlk, _ := pem.Decode(certPEM)
	if certBlk == nil {
		return fmt.Errorf("invalid CA cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlk.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return fmt.Errorf("certificate is not a CA")
	}
	keyBlk, _ := pem.Decode(keyPEM)
	if keyBlk == nil {
		return fmt.Errorf("invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlk.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA key: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return fmt.Errorf("CA private key does not match certificate public key")
	}
	return nil
}

// ImportBundlePEM validates and atomically installs a Root CA certificate + key pair.
func (m *CAManager) ImportBundlePEM(certPEM, keyPEM []byte) error {
	if err := ValidateCABundlePEM(certPEM, keyPEM); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.certPath), 0o700); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.WriteFile(m.certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(m.keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

func (m *CAManager) MintLeafCert(host string) (*tls.Certificate, error) {
	m.mu.RLock()
	caCert, caKey, err := m.loadLocked()
	m.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{derBytes, caCert.Raw},
		PrivateKey:  priv,
	}, nil
}

func (m *CAManager) loadLocked() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(m.certPath)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(m.keyPath)
	if err != nil {
		return nil, nil, err
	}
	certBlk, _ := pem.Decode(certPEM)
	if certBlk == nil {
		return nil, nil, fmt.Errorf("invalid CA cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	keyBlk, _ := pem.Decode(keyPEM)
	if keyBlk == nil {
		return nil, nil, fmt.Errorf("invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func ShouldBypass(domain string, bypassList []string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return false
	}
	for _, entry := range bypassList {
		p := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), "."), "*.")
		if p == "" {
			continue
		}
		if d == p || strings.HasSuffix(d, "."+p) {
			return true
		}
	}
	return false
}
