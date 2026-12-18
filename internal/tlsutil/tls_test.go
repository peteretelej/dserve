package tlsutil

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestGenerateSelfSignedCert(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}

	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
	if len(keyPEM) == 0 {
		t.Error("keyPEM is empty")
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	if cert.Subject.CommonName != "localhost" {
		t.Errorf("expected CN=localhost, got %s", cert.Subject.CommonName)
	}

	foundLocalhost := false
	foundWildcard := false
	for _, name := range cert.DNSNames {
		if name == "localhost" {
			foundLocalhost = true
		}
		if name == "*.localhost" {
			foundWildcard = true
		}
	}
	if !foundLocalhost {
		t.Error("localhost not found in DNS names")
	}
	if !foundWildcard {
		t.Error("*.localhost not found in DNS names")
	}
}

func TestCertCanBeLoadedByTLS(t *testing.T) {
	certPEM, keyPEM, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}

	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("certificate/key pair invalid: %v", err)
	}
}

func TestSaveCert(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	certPEM, keyPEM, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}

	if err := SaveCertTo(tmpDir, certPEM, keyPEM); err != nil {
		t.Fatalf("SaveCertTo failed: %v", err)
	}

	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")

	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("cert.pem not created: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("key.pem not created: %v", err)
	}

	if runtime.GOOS != "windows" {
		keyInfo, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if keyInfo.Mode().Perm() != 0600 {
			t.Errorf("key.pem has wrong permissions: %v", keyInfo.Mode().Perm())
		}
	}
}

func TestCertValid(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	certPath, keyPath := CertPathsIn(tmpDir)

	if CertValid(certPath, keyPath) {
		t.Error("CertValid returned true for non-existent files")
	}

	_ = os.WriteFile(certPath, []byte("cert"), 0644)
	_ = os.WriteFile(keyPath, []byte("key"), 0600)
	if CertValid(certPath, keyPath) {
		t.Error("CertValid returned true for invalid PEM")
	}

	expiredCert, expiredKey, err := GenerateSelfSignedCertForWindow(
		time.Now().Add(-48*time.Hour),
		time.Now().Add(-24*time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveCertTo(tmpDir, expiredCert, expiredKey); err != nil {
		t.Fatal(err)
	}
	if CertValid(certPath, keyPath) {
		t.Error("CertValid returned true for expired certificate")
	}

	validCert, validKey, err := GenerateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveCertTo(tmpDir, validCert, validKey); err != nil {
		t.Fatal(err)
	}
	if !CertValid(certPath, keyPath) {
		t.Error("CertValid returned false for valid certificate")
	}
}

func TestGetLocalIPs(t *testing.T) {
	ips := GetLocalIPs()
	for _, ip := range ips {
		if ip.IsLoopback() {
			t.Error("GetLocalIPs returned loopback address")
		}
		if ip.To4() == nil {
			t.Error("GetLocalIPs returned non-IPv4 address")
		}
	}
}

func TestLoadOrGenerateCert(t *testing.T) {
	t.Parallel()

	t.Run("generates new cert when none exists", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		certPath, keyPath, err := LoadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("LoadOrGenerateCertIn failed: %v", err)
		}

		if certPath == "" || keyPath == "" {
			t.Error("expected non-empty cert and key paths")
		}
		if !CertValid(certPath, keyPath) {
			t.Error("generated cert is invalid")
		}
	})

	t.Run("reuses existing valid cert", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		certPath1, keyPath1, err := LoadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		firstBytes, _ := os.ReadFile(certPath1)

		certPath2, keyPath2, err := LoadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("LoadOrGenerateCertIn failed: %v", err)
		}
		secondBytes, _ := os.ReadFile(certPath2)

		if certPath1 != certPath2 || keyPath1 != keyPath2 {
			t.Error("expected same paths for existing cert")
		}
		if !bytes.Equal(firstBytes, secondBytes) {
			t.Error("expected existing valid cert to be reused")
		}
	})

	t.Run("regenerates expired cert", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		expiredCert, expiredKey, err := GenerateSelfSignedCertForWindow(
			time.Now().Add(-48*time.Hour),
			time.Now().Add(-24*time.Hour),
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveCertTo(tmpDir, expiredCert, expiredKey); err != nil {
			t.Fatal(err)
		}

		certPath, keyPath, err := LoadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("LoadOrGenerateCertIn failed: %v", err)
		}
		if !CertValid(certPath, keyPath) {
			t.Error("expected regenerated cert to be valid")
		}
		newBytes, _ := os.ReadFile(certPath)
		if bytes.Equal(expiredCert, newBytes) {
			t.Error("expected expired cert to be replaced")
		}
	})
}

func TestCertPaths(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	certPath, keyPath := CertPathsIn(tmpDir)
	if certPath != filepath.Join(tmpDir, "cert.pem") {
		t.Errorf("unexpected cert path: %s", certPath)
	}
	if keyPath != filepath.Join(tmpDir, "key.pem") {
		t.Errorf("unexpected key path: %s", keyPath)
	}
}

func TestMigrateLegacyCerts(t *testing.T) {
	t.Parallel()

	t.Run("copies valid certs without deleting legacy files and is idempotent", func(t *testing.T) {
		t.Parallel()
		legacyDir := filepath.Join(t.TempDir(), "legacy")
		targetDir := filepath.Join(t.TempDir(), "state", "certs")

		certPEM, keyPEM, err := GenerateSelfSignedCert()
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveCertTo(legacyDir, certPEM, keyPEM); err != nil {
			t.Fatal(err)
		}

		migrated, err := MigrateLegacyCerts(legacyDir, targetDir)
		if err != nil {
			t.Fatalf("MigrateLegacyCerts failed: %v", err)
		}
		if !migrated {
			t.Fatal("expected migrated=true on first run")
		}

		targetCert, targetKey := CertPathsIn(targetDir)
		gotCert, err := os.ReadFile(targetCert)
		if err != nil {
			t.Fatalf("read target cert: %v", err)
		}
		gotKey, err := os.ReadFile(targetKey)
		if err != nil {
			t.Fatalf("read target key: %v", err)
		}
		if !bytes.Equal(gotCert, certPEM) || !bytes.Equal(gotKey, keyPEM) {
			t.Error("migrated cert/key bytes differ from legacy source")
		}

		// Legacy files must stay untouched for lossless v3 rollback.
		legacyCert, legacyKey := CertPathsIn(legacyDir)
		if _, err := os.Stat(legacyCert); err != nil {
			t.Errorf("legacy cert.pem was removed: %v", err)
		}
		if _, err := os.Stat(legacyKey); err != nil {
			t.Errorf("legacy key.pem was removed: %v", err)
		}

		if runtime.GOOS != "windows" {
			keyInfo, err := os.Stat(targetKey)
			if err != nil {
				t.Fatal(err)
			}
			if keyInfo.Mode().Perm() != 0600 {
				t.Errorf("migrated key.pem mode = %o, want 0600", keyInfo.Mode().Perm())
			}
		}

		// Second call is idempotent and does not overwrite target.
		migrated2, err := MigrateLegacyCerts(legacyDir, targetDir)
		if err != nil {
			t.Fatalf("second MigrateLegacyCerts failed: %v", err)
		}
		if migrated2 {
			t.Error("expected migrated=false when target already holds valid certs")
		}
	})

	t.Run("skips expired legacy certs", func(t *testing.T) {
		t.Parallel()
		legacyDir := filepath.Join(t.TempDir(), "legacy")
		targetDir := filepath.Join(t.TempDir(), "state", "certs")

		expiredCert, expiredKey, err := GenerateSelfSignedCertForWindow(
			time.Now().Add(-48*time.Hour),
			time.Now().Add(-24*time.Hour),
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveCertTo(legacyDir, expiredCert, expiredKey); err != nil {
			t.Fatal(err)
		}

		migrated, err := MigrateLegacyCerts(legacyDir, targetDir)
		if err != nil {
			t.Fatalf("MigrateLegacyCerts failed: %v", err)
		}
		if migrated {
			t.Error("expected migrated=false for expired legacy cert")
		}
	})
}

func TestLoadOrGenerateCertUsesStateDir(t *testing.T) {
	stateHome := filepath.Join(t.TempDir(), "dserve-home")
	t.Setenv("DSERVE_HOME", stateHome)

	certPath1, keyPath1, err := LoadOrGenerateCert()
	if err != nil {
		t.Fatalf("LoadOrGenerateCert failed: %v", err)
	}
	wantDir := filepath.Join(stateHome, "certs")
	if filepath.Dir(certPath1) != wantDir || filepath.Dir(keyPath1) != wantDir {
		t.Errorf("got cert=%q key=%q, want under %q", certPath1, keyPath1, wantDir)
	}
	if !CertValid(certPath1, keyPath1) {
		t.Error("cert returned by LoadOrGenerateCert is invalid")
	}

	firstBytes, err := os.ReadFile(certPath1)
	if err != nil {
		t.Fatal(err)
	}
	certPath2, keyPath2, err := LoadOrGenerateCert()
	if err != nil {
		t.Fatalf("second LoadOrGenerateCert failed: %v", err)
	}
	if certPath1 != certPath2 || keyPath1 != keyPath2 {
		t.Errorf("paths changed on second call: (%q,%q) vs (%q,%q)", certPath1, keyPath1, certPath2, keyPath2)
	}
	secondBytes, err := os.ReadFile(certPath2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Error("expected second LoadOrGenerateCert call to reuse existing certs")
	}
}
