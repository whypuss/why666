package proto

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
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// GenerateSelfSignedCert generates an ECDSA P-256 self-signed TLS certificate
// suitable for both TLS 1.3 and QUIC, returning PEM cert, PEM key, and SHA256 pin.
func GenerateSelfSignedCert(host string, validDays int) (certPEM, keyPEM []byte, pinSHA256 string, err error) {
	if host == "" {
		host = "www.cloudflare.com"
	}
	if validDays <= 0 {
		validDays = 3650
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, "", err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, "", err
	}

	sum := sha256.Sum256(derBytes)
	pinSHA256 = hex.EncodeToString(sum[:])

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, "", err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, pinSHA256, nil
}

// CertPinSHA256File computes the lowercase hex SHA-256 fingerprint of a PEM certificate file.
func CertPinSHA256File(certPath string) (string, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("invalid PEM certificate")
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// BuildClientTLSConfig builds a TLS 1.3 client config supporting standard verification,
// insecure self-signed certs, and strict pinSHA256 pinning (like Hysteria 2).
func BuildClientTLSConfig(sni string, insecure bool, pinSHA256 string, nextProtos []string) *tls.Config {
	cleanPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pinSHA256), ":", ""))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: sni,
		NextProtos: nextProtos,
	}

	if cleanPin != "" {
		// Pinning verifies the exact leaf certificate SHA-256 digest even for self-signed certs.
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != cleanPin {
				return fmt.Errorf("certificate pinSHA256 mismatch: got %s, want %s", got, cleanPin)
			}
			return nil
		}
	} else if insecure {
		cfg.InsecureSkipVerify = true
	}

	return cfg
}

// GenerateToken generates a URL-safe hex random authentication token.
func GenerateToken(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 16
	}
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
