package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v4/internal/security"
)

func CertPathsIn(dir string) (string, string) {
	return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
}

func LoadOrGenerateCert() (string, string, error) {
	var targetDir string
	stateDir, err := security.StateDir()
	if err != nil || stateDir == "" {
		// Create a private per-process temp dir rather than ./.dserve or a
		// predictable shared /tmp/dserve path.
		targetDir, err = os.MkdirTemp("", "dserve-tls-*")
		if err != nil {
			return "", "", err
		}
	} else {
		targetDir = filepath.Join(stateDir, "certs")
	}

	if err := security.EnsurePrivateDir(targetDir); err != nil {
		return "", "", err
	}

	certPath, keyPath := CertPathsIn(targetDir)
	if CertValid(certPath, keyPath) {
		return certPath, keyPath, nil
	}

	if cfgDir, cfgErr := os.UserConfigDir(); cfgErr == nil && cfgDir != "" {
		legacyDir := filepath.Join(cfgDir, "dserve")
		migrated, migErr := MigrateLegacyCerts(legacyDir, targetDir)
		if migErr != nil {
			return "", "", migErr
		}
		if migrated {
			return certPath, keyPath, nil
		}
	}

	return LoadOrGenerateCertIn(targetDir)
}

func LoadOrGenerateCertIn(dir string) (string, string, error) {
	if err := security.EnsurePrivateDir(dir); err != nil {
		return "", "", err
	}

	certPath, keyPath := CertPathsIn(dir)
	if CertValid(certPath, keyPath) {
		return certPath, keyPath, nil
	}

	certPEM, keyPEM, err := GenerateSelfSignedCert()
	if err != nil {
		return "", "", err
	}

	if err := SaveCertTo(dir, certPEM, keyPEM); err != nil {
		return "", "", err
	}

	return certPath, keyPath, nil
}

// MigrateLegacyCerts copies valid TLS certs from legacyDir into targetDir atomically
// without removing the legacy files so v3 rollback remains lossless.
func MigrateLegacyCerts(legacyDir, targetDir string) (bool, error) {
	if legacyDir == "" || targetDir == "" {
		return false, nil
	}
	if sameDirPath(legacyDir, targetDir) {
		return false, nil
	}

	targetCert, targetKey := CertPathsIn(targetDir)
	if CertValid(targetCert, targetKey) {
		return false, nil
	}

	legacyCert, legacyKey := CertPathsIn(legacyDir)
	if !CertValid(legacyCert, legacyKey) {
		return false, nil
	}

	certPEM, err := os.ReadFile(legacyCert)
	if err != nil {
		return false, fmt.Errorf("read legacy cert %s: %w", legacyCert, err)
	}
	keyPEM, err := os.ReadFile(legacyKey)
	if err != nil {
		return false, fmt.Errorf("read legacy key %s: %w", legacyKey, err)
	}
	if !certBytesValid(certPEM, keyPEM) {
		return false, nil
	}

	if err := SaveCertTo(targetDir, certPEM, keyPEM); err != nil {
		return false, err
	}
	return true, nil
}

func CertValid(certPath, keyPath string) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	return leafValid(pair.Certificate[0])
}

func certBytesValid(certPEM, keyPEM []byte) bool {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	return leafValid(pair.Certificate[0])
}

func leafValid(der []byte) bool {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	now := time.Now()
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func GenerateSelfSignedCert() ([]byte, []byte, error) {
	return GenerateSelfSignedCertForWindow(time.Now().Add(-5*time.Minute), time.Now().Add(365*24*time.Hour))
}

func GenerateSelfSignedCertForWindow(notBefore, notAfter time.Time) ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "*.localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	template.IPAddresses = append(template.IPAddresses, GetLocalIPs()...)

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, nil
}

func SaveCertTo(dir string, certPEM, keyPEM []byte) error {
	if err := security.EnsurePrivateDir(dir); err != nil {
		return err
	}

	certPath, keyPath := CertPathsIn(dir)
	if err := writeFileAtomic(certPath, certPEM, 0644, false); err != nil {
		return err
	}
	return writeFileAtomic(keyPath, keyPEM, 0600, true)
}

func GetLocalIPs() []net.IP {
	var ips []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				ips = append(ips, ipnet.IP)
			}
		}
	}
	return ips
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode, private bool) error {
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return security.NewError(security.CodePolicyDenied, fmt.Sprintf("refusing to overwrite symlink %s", dst), "remove the symlink before generating certificates")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", dst, err)
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".dserve-tls-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	closed := false
	cleanup := func() {
		if !closed {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpName)
	}

	if private {
		if err := tmp.Chmod(0600); err != nil {
			cleanup()
			return fmt.Errorf("chmod temp key file %s: %w", tmpName, err)
		}
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		closed = true
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	closed = true

	if private {
		if err := security.EnsurePrivateFile(tmpName); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
	} else {
		if err := os.Chmod(tmpName, perm); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("chmod temp file %s: %w", tmpName, err)
		}
	}

	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename temp file to %s: %w", dst, err)
	}
	return nil
}

func sameDirPath(a, b string) bool {
	ca, errA := filepath.Abs(a)
	if errA != nil {
		ca = filepath.Clean(a)
	}
	cb, errB := filepath.Abs(b)
	if errB != nil {
		cb = filepath.Clean(b)
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(ca), filepath.Clean(cb))
	}
	return filepath.Clean(ca) == filepath.Clean(cb)
}
