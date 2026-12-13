package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CertMeta describes a custom SSL certificate managed by GateControl.
type CertMeta struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Source      string   `json:"source"` // uploaded | self_signed | acme
	Domains     []string `json:"domains"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	NotBefore   string   `json:"notBefore,omitempty"`
	NotAfter    string   `json:"notAfter,omitempty"`
}

// CertStore manages custom SSL certificates (PEM upload & self-signed generation) on disk.
type CertStore struct {
	mu  sync.RWMutex
	dir string
}

// NewCertStore creates a certificate store rooted at dir.
func NewCertStore(dir string) *CertStore {
	return &CertStore{dir: dir}
}

func sanitizeCertID(id string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(id) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// List returns all stored custom certificates sorted by name.
func (s *CertStore) List() ([]CertMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []CertMeta{}, nil
		}
		return nil, err
	}

	var out []CertMeta
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var m CertMeta
		if err := json.Unmarshal(raw, &m); err == nil && m.ID != "" {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// UploadPEM validates a PEM-encoded certificate + private key pair and saves it.
func (s *CertStore) UploadPEM(id, name string, certPEM, keyPEM []byte) (CertMeta, error) {
	cleanID := sanitizeCertID(id)
	if cleanID == "" {
		cleanID = fmt.Sprintf("cert_%d", time.Now().UnixNano())
	}
	if strings.TrimSpace(name) == "" {
		name = cleanID
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return CertMeta{}, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return CertMeta{}, fmt.Errorf("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return CertMeta{}, fmt.Errorf("parse x509 certificate: %w", err)
	}

	meta := buildCertMeta(cleanID, name, "uploaded", leaf)
	if err := s.saveFiles(cleanID, certPEM, keyPEM, meta); err != nil {
		return CertMeta{}, err
	}
	return meta, nil
}

// GenerateSelfSigned mints an ECDSA P-256 certificate for the given domains.
func (s *CertStore) GenerateSelfSigned(id, name string, domains []string) (CertMeta, error) {
	cleanID := sanitizeCertID(id)
	if cleanID == "" {
		cleanID = fmt.Sprintf("cert_%d", time.Now().UnixNano())
	}
	if strings.TrimSpace(name) == "" {
		name = cleanID
	}

	var dnsNames []string
	var ips []net.IP
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if ip := net.ParseIP(d); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, d)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = []string{"gatecontrol.local"}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertMeta{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return CertMeta{}, err
	}

	cn := name
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"GateControl Custom Certificate"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return CertMeta{}, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return CertMeta{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return CertMeta{}, err
	}
	meta := buildCertMeta(cleanID, name, "self_signed", leaf)
	if err := s.saveFiles(cleanID, certPEM, keyPEM, meta); err != nil {
		return CertMeta{}, err
	}
	return meta, nil
}

// Delete removes a certificate and its metadata by ID.
func (s *CertStore) Delete(id string) error {
	cleanID := sanitizeCertID(id)
	if cleanID == "" {
		return fmt.Errorf("invalid certificate id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, ext := range []string{".crt", ".key", ".meta.json"} {
		p := filepath.Join(s.dir, cleanID+ext)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// LoadKeyPair loads a tls.Certificate from disk for the given certificate ID.
func (s *CertStore) LoadKeyPair(id string) (tls.Certificate, error) {
	cleanID := sanitizeCertID(id)
	if cleanID == "" {
		return tls.Certificate{}, fmt.Errorf("invalid certificate id")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return tls.LoadX509KeyPair(
		filepath.Join(s.dir, cleanID+".crt"),
		filepath.Join(s.dir, cleanID+".key"),
	)
}

func (s *CertStore) saveFiles(cleanID string, certPEM, keyPEM []byte, meta CertMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.dir, cleanID+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.dir, cleanID+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	metaRaw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, cleanID+".meta.json"), metaRaw, 0o640)
}

func buildCertMeta(id, name, source string, leaf *x509.Certificate) CertMeta {
	sum := sha256.Sum256(leaf.Raw)
	domains := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		domains = append(domains, ip.String())
	}
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	return CertMeta{
		ID:          id,
		Name:        name,
		Source:      source,
		Domains:     domains,
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		NotBefore:   leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    leaf.NotAfter.UTC().Format(time.RFC3339),
	}
}
