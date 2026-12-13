package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	EnvelopeMagic      = "GCBAK1"
	EnvelopeVersion    = 1
	BundleFormatVer    = 1
	MinPasswordLength  = 8
	defaultKDFTime     = 3
	defaultKDFMemory   = 64 * 1024 // 64 MiB
	defaultKDFThreads  = 4
	maxDecompressedLen = 16 << 20 // 16 MiB
	aadString          = "GCBAK1|v1|argon2id"
)

// Bundle holds the full appliance state to be encrypted and archived.
type Bundle struct {
	FormatVersion int       `json:"formatVersion"`
	CreatedAt     time.Time `json:"createdAt"`
	Hostname      string    `json:"hostname"`
	ConfigYAML    string    `json:"configYaml"`
	RootCACertPEM string    `json:"rootCaCertPem,omitempty"`
	RootCAKeyPEM  string    `json:"rootCaKeyPem,omitempty"`
	SHA256        string    `json:"sha256"`
}

// Envelope is the authenticated, encrypted on-disk representation (.gcbak).
type Envelope struct {
	Magic      string `json:"magic"`
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	KDFTime    uint32 `json:"kdfTime"`
	KDFMemory  uint32 `json:"kdfMemory"`
	KDFThreads uint8  `json:"kdfThreads"`
	SaltB64    string `json:"salt"`
	NonceB64   string `json:"nonce"`
	CipherB64  string `json:"ciphertext"`
}

// Encrypt compresses, integrity-hashes, and encrypts bundle with AES-256-GCM + Argon2id.
func Encrypt(bundle Bundle, password string) ([]byte, error) {
	if len(password) < MinPasswordLength {
		return nil, fmt.Errorf("backup password must be at least %d characters", MinPasswordLength)
	}
	if bundle.FormatVersion == 0 {
		bundle.FormatVersion = BundleFormatVer
	}
	if bundle.CreatedAt.IsZero() {
		bundle.CreatedAt = time.Now().UTC()
	} else {
		bundle.CreatedAt = bundle.CreatedAt.UTC()
	}
	bundle.SHA256 = computeBundleHash(bundle)

	plainJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle: %w", err)
	}

	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(plainJSON); err != nil {
		return nil, fmt.Errorf("compress bundle: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip: %w", err)
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, defaultKDFTime, defaultKDFMemory, defaultKDFThreads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, compressed.Bytes(), []byte(aadString))

	env := Envelope{
		Magic:      EnvelopeMagic,
		Version:    EnvelopeVersion,
		KDF:        "argon2id",
		KDFTime:    defaultKDFTime,
		KDFMemory:  defaultKDFMemory,
		KDFThreads: defaultKDFThreads,
		SaltB64:    base64.StdEncoding.EncodeToString(salt),
		NonceB64:   base64.StdEncoding.EncodeToString(nonce),
		CipherB64:  base64.StdEncoding.EncodeToString(ciphertext),
	}
	return json.MarshalIndent(env, "", "  ")
}

// Decrypt authenticates, decrypts, decompresses, and verifies the integrity hash of a .gcbak envelope.
func Decrypt(raw []byte, password string) (*Bundle, error) {
	if password == "" {
		return nil, errors.New("backup password is required")
	}

	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid backup format: %w", err)
	}
	if env.Magic != EnvelopeMagic || env.Version != EnvelopeVersion {
		return nil, errors.New("unsupported backup magic or version")
	}
	if env.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported KDF %q", env.KDF)
	}
	if env.KDFTime == 0 || env.KDFTime > 10 || env.KDFMemory < 8192 || env.KDFMemory > 262144 || env.KDFThreads == 0 || env.KDFThreads > 16 {
		return nil, errors.New("backup KDF parameters out of safe bounds")
	}

	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil || len(salt) < 8 {
		return nil, errors.New("invalid backup salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, errors.New("invalid backup nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CipherB64)
	if err != nil || len(ciphertext) == 0 {
		return nil, errors.New("invalid backup ciphertext")
	}

	key := argon2.IDKey([]byte(password), salt, env.KDFTime, env.KDFMemory, env.KDFThreads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}

	compressed, err := gcm.Open(nil, nonce, ciphertext, []byte(aadString))
	if err != nil {
		return nil, errors.New("decryption failed: wrong password or corrupted backup")
	}

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("decompress backup: %w", err)
	}
	defer gz.Close()

	plainJSON, err := io.ReadAll(io.LimitReader(gz, maxDecompressedLen+1))
	if err != nil {
		return nil, fmt.Errorf("read decompressed backup: %w", err)
	}
	if len(plainJSON) > maxDecompressedLen {
		return nil, errors.New("decompressed backup exceeds maximum allowed size")
	}

	var bundle Bundle
	if err := json.Unmarshal(plainJSON, &bundle); err != nil {
		return nil, fmt.Errorf("unmarshal bundle: %w", err)
	}

	expected := computeBundleHash(bundle)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(bundle.SHA256)) != 1 {
		return nil, errors.New("backup integrity checksum mismatch")
	}
	return &bundle, nil
}

func computeBundleHash(b Bundle) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s",
		b.FormatVersion,
		b.CreatedAt.UTC().Format(time.RFC3339Nano),
		b.Hostname,
		b.ConfigYAML,
		b.RootCACertPEM,
		b.RootCAKeyPEM,
	)
	return hex.EncodeToString(h.Sum(nil))
}
