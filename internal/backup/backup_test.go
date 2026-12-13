package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	b := Bundle{
		Hostname:      "gw-office-01",
		ConfigYAML:    "version: 1\nsystem:\n  hostname: gw-office-01\n",
		RootCACertPEM: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
		RootCAKeyPEM:  "-----BEGIN EC PRIVATE KEY-----\nTESTKEY\n-----END EC PRIVATE KEY-----\n",
	}

	enc, err := Encrypt(b, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	dec, err := Decrypt(enc, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec.Hostname != b.Hostname || dec.ConfigYAML != b.ConfigYAML ||
		dec.RootCACertPEM != b.RootCACertPEM || dec.RootCAKeyPEM != b.RootCAKeyPEM {
		t.Fatalf("round-trip mismatch: %+v", dec)
	}
}

func TestEncryptDecryptWithoutCA(t *testing.T) {
	b := Bundle{
		Hostname:   "gw-noca",
		ConfigYAML: "version: 1\n",
	}
	enc, err := Encrypt(b, "AnotherPass!99")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	dec, err := Decrypt(enc, "AnotherPass!99")
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if dec.RootCACertPEM != "" || dec.RootCAKeyPEM != "" {
		t.Fatalf("expected empty CA PEMs, got %+v", dec)
	}
}

func TestDecryptFailures(t *testing.T) {
	b := Bundle{
		Hostname:   "gw-sec",
		ConfigYAML: "version: 1\n",
	}
	if _, err := Encrypt(b, "short"); err == nil {
		t.Fatal("expected error for short password")
	}

	enc, err := Encrypt(b, "ValidPass!123")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := Decrypt(enc, ""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := Decrypt(enc, "WrongPass!123"); err == nil {
		t.Fatal("expected error for wrong password")
	}

	// Tamper ciphertext
	var env Envelope
	if err := json.Unmarshal(enc, &env); err != nil {
		t.Fatalf("Unmarshal envelope: %v", err)
	}
	ct, _ := base64.StdEncoding.DecodeString(env.CipherB64)
	ct[0] ^= 0xff
	env.CipherB64 = base64.StdEncoding.EncodeToString(ct)
	tampered, _ := json.Marshal(env)
	if _, err := Decrypt(tampered, "ValidPass!123"); err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}

	// Tamper KDF bounds
	var envBadKDF Envelope
	_ = json.Unmarshal(enc, &envBadKDF)
	envBadKDF.KDFMemory = 9999999
	badKDFBytes, _ := json.Marshal(envBadKDF)
	if _, err := Decrypt(badKDFBytes, "ValidPass!123"); err == nil {
		t.Fatal("expected error for out-of-bounds KDFMemory")
	}

	// Tamper magic
	var envBadMagic Envelope
	_ = json.Unmarshal(enc, &envBadMagic)
	envBadMagic.Magic = "OTHER"
	badMagicBytes, _ := json.Marshal(envBadMagic)
	if _, err := Decrypt(badMagicBytes, "ValidPass!123"); err == nil {
		t.Fatal("expected error for bad magic")
	}
}

func TestDecryptChecksumMismatch(t *testing.T) {
	b := Bundle{
		FormatVersion: 1,
		CreatedAt:     time.Now().UTC(),
		Hostname:      "gw-hash",
		ConfigYAML:    "version: 1\n",
		SHA256:        strings.Repeat("0", 64),
	}
	plainJSON, _ := json.Marshal(b)
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	_, _ = gz.Write(plainJSON)
	_ = gz.Close()

	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("ValidPass!123"), salt, defaultKDFTime, defaultKDFMemory, defaultKDFThreads, 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	ct := gcm.Seal(nil, nonce, compressed.Bytes(), []byte(aadString))

	env := Envelope{
		Magic:      EnvelopeMagic,
		Version:    EnvelopeVersion,
		KDF:        "argon2id",
		KDFTime:    defaultKDFTime,
		KDFMemory:  defaultKDFMemory,
		KDFThreads: defaultKDFThreads,
		SaltB64:    base64.StdEncoding.EncodeToString(salt),
		NonceB64:   base64.StdEncoding.EncodeToString(nonce),
		CipherB64:  base64.StdEncoding.EncodeToString(ct),
	}
	raw, _ := json.Marshal(env)
	if _, err := Decrypt(raw, "ValidPass!123"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
}

func TestDecryptMalformedInputs(t *testing.T) {
	if _, err := Decrypt([]byte("not-json"), "ValidPass!123"); err == nil {
		t.Fatal("expected error for invalid JSON")
	}

	// Unsupported KDF
	env := Envelope{
		Magic:      EnvelopeMagic,
		Version:    EnvelopeVersion,
		KDF:        "scrypt",
		KDFTime:    3,
		KDFMemory:  65536,
		KDFThreads: 4,
	}
	b, _ := json.Marshal(env)
	if _, err := Decrypt(b, "ValidPass!123"); err == nil {
		t.Fatal("expected error for unsupported KDF")
	}

	// Invalid salt / nonce / ciphertext base64
	env.KDF = "argon2id"
	env.SaltB64 = "short"
	b, _ = json.Marshal(env)
	if _, err := Decrypt(b, "ValidPass!123"); err == nil {
		t.Fatal("expected error for short salt")
	}

	env.SaltB64 = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	env.NonceB64 = "!!!"
	b, _ = json.Marshal(env)
	if _, err := Decrypt(b, "ValidPass!123"); err == nil {
		t.Fatal("expected error for invalid nonce base64")
	}

	env.NonceB64 = base64.StdEncoding.EncodeToString([]byte("123456789012"))
	env.CipherB64 = "!!!"
	b, _ = json.Marshal(env)
	if _, err := Decrypt(b, "ValidPass!123"); err == nil {
		t.Fatal("expected error for invalid ciphertext base64")
	}

	// Wrong nonce length
	env.NonceB64 = base64.StdEncoding.EncodeToString([]byte("short"))
	env.CipherB64 = base64.StdEncoding.EncodeToString([]byte("cipher"))
	b, _ = json.Marshal(env)
	if _, err := Decrypt(b, "ValidPass!123"); err == nil {
		t.Fatal("expected error for wrong nonce length")
	}
}
