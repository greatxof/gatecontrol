package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCertStoreLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom-certs")
	store := NewCertStore(dir)

	list, err := store.List()
	if err != nil {
		t.Fatalf("initial List: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %d", len(list))
	}

	meta, err := store.GenerateSelfSigned("mail_cert", "iRedMail", []string{"mail.office.local", "192.168.0.105"})
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	if meta.ID != "mail_cert" || meta.Source != "self_signed" || meta.Fingerprint == "" {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	if _, err := store.LoadKeyPair("mail_cert"); err != nil {
		t.Fatalf("LoadKeyPair: %v", err)
	}

	certPEM, err := os.ReadFile(filepath.Join(dir, "mail_cert.crt"))
	if err != nil {
		t.Fatalf("read generated crt: %v", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "mail_cert.key"))
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}

	uploaded, err := store.UploadPEM("uploaded_1", "Uploaded Cert", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("UploadPEM: %v", err)
	}
	if uploaded.Source != "uploaded" {
		t.Fatalf("expected source=uploaded, got %s", uploaded.Source)
	}

	if _, err := store.UploadPEM("bad", "Bad", []byte("not-a-cert"), keyPEM); err == nil {
		t.Fatalf("expected error on invalid PEM")
	}

	list, err = store.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 certs, got %d (err=%v)", len(list), err)
	}

	if err := store.Delete("mail_cert"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	list, _ = store.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 cert after delete, got %d", len(list))
	}
}
