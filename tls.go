package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func defaultCertDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		// Create a private per-process temp dir rather than ./.dserve or a
		// predictable shared /tmp/dserve path.
		return os.MkdirTemp("", "dserve-tls-*")
	}
	return filepath.Join(dir, "dserve"), nil
}

func certPathsIn(dir string) (string, string) {
	return filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
}

func loadOrGenerateCert() (string, string, error) {
	dir, err := defaultCertDir()
	if err != nil {
		return "", "", err
	}
	return loadOrGenerateCertIn(dir)
}

func loadOrGenerateCertIn(dir string) (string, string, error) {
	certPath, keyPath := certPathsIn(dir)

	if certValid(certPath, keyPath) {
		return certPath, keyPath, nil
	}

	certPEM, keyPEM, err := generateSelfSignedCert()
	if err != nil {
		return "", "", err
	}

	if err := saveCertTo(dir, certPEM, keyPEM); err != nil {
		return "", "", err
	}

	return certPath, keyPath, nil
}

func certValid(certPath, keyPath string) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	now := time.Now()
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func generateSelfSignedCert() ([]byte, []byte, error) {
	return generateSelfSignedCertForWindow(time.Now().Add(-5*time.Minute), time.Now().Add(365*24*time.Hour))
}

func generateSelfSignedCertForWindow(notBefore, notAfter time.Time) ([]byte, []byte, error) {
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

	template.IPAddresses = append(template.IPAddresses, getLocalIPs()...)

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

func saveCertTo(dir string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	certPath, keyPath := certPathsIn(dir)

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return err
	}
	return os.Chmod(keyPath, 0600)
}

func getLocalIPs() []net.IP {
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
