package main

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
	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert failed: %v", err)
	}

	if len(certPEM) == 0 {
		t.Error("certPEM is empty")
	}
	if len(keyPEM) == 0 {
		t.Error("keyPEM is empty")
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Error("failed to decode certificate PEM")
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
	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert failed: %v", err)
	}

	_, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("certificate/key pair invalid: %v", err)
	}
}

func TestSaveCert(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert failed: %v", err)
	}

	if err := saveCertTo(tmpDir, certPEM, keyPEM); err != nil {
		t.Fatalf("saveCertTo failed: %v", err)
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
		keyInfo, _ := os.Stat(keyPath)
		if keyInfo.Mode().Perm() != 0600 {
			t.Errorf("key.pem has wrong permissions: %v", keyInfo.Mode().Perm())
		}
	}
}

func TestCertValid(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	certPath, keyPath := certPathsIn(tmpDir)

	if certValid(certPath, keyPath) {
		t.Error("certValid returned true for non-existent files")
	}

	_ = os.WriteFile(certPath, []byte("cert"), 0644)
	_ = os.WriteFile(keyPath, []byte("key"), 0600)
	if certValid(certPath, keyPath) {
		t.Error("certValid returned true for invalid PEM")
	}

	expiredCert, expiredKey, err := generateSelfSignedCertForWindow(
		time.Now().Add(-48*time.Hour),
		time.Now().Add(-24*time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveCertTo(tmpDir, expiredCert, expiredKey); err != nil {
		t.Fatal(err)
	}
	if certValid(certPath, keyPath) {
		t.Error("certValid returned true for expired certificate")
	}

	validCert, validKey, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveCertTo(tmpDir, validCert, validKey); err != nil {
		t.Fatal(err)
	}
	if !certValid(certPath, keyPath) {
		t.Error("certValid returned false for valid certificate")
	}
}

func TestGetLocalIPs(t *testing.T) {
	ips := getLocalIPs()
	for _, ip := range ips {
		if ip.IsLoopback() {
			t.Error("getLocalIPs returned loopback address")
		}
		if ip.To4() == nil {
			t.Error("getLocalIPs returned non-IPv4 address")
		}
	}
}

func TestLoadOrGenerateCert(t *testing.T) {
	t.Parallel()

	t.Run("generates new cert when none exists", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		certPath, keyPath, err := loadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("loadOrGenerateCertIn failed: %v", err)
		}

		if certPath == "" || keyPath == "" {
			t.Error("expected non-empty cert and key paths")
		}
		if !certValid(certPath, keyPath) {
			t.Error("generated cert is invalid")
		}
	})

	t.Run("reuses existing valid cert", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		certPath1, keyPath1, err := loadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		firstBytes, _ := os.ReadFile(certPath1)

		certPath2, keyPath2, err := loadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("loadOrGenerateCertIn failed: %v", err)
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
		expiredCert, expiredKey, err := generateSelfSignedCertForWindow(
			time.Now().Add(-48*time.Hour),
			time.Now().Add(-24*time.Hour),
		)
		if err != nil {
			t.Fatal(err)
		}
		if err := saveCertTo(tmpDir, expiredCert, expiredKey); err != nil {
			t.Fatal(err)
		}

		certPath, keyPath, err := loadOrGenerateCertIn(tmpDir)
		if err != nil {
			t.Fatalf("loadOrGenerateCertIn failed: %v", err)
		}
		if !certValid(certPath, keyPath) {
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

	certPath, keyPath := certPathsIn(tmpDir)
	if certPath != filepath.Join(tmpDir, "cert.pem") {
		t.Errorf("unexpected cert path: %s", certPath)
	}
	if keyPath != filepath.Join(tmpDir, "key.pem") {
		t.Errorf("unexpected key path: %s", keyPath)
	}
}
