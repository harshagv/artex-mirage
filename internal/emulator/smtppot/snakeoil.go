package smtppot

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Snakeoil returns the TLS configuration a fresh Ubuntu Postfix uses: the
// ssl-cert package's self-signed "snakeoil" certificate, RSA 2048, its
// subject the host name, valid for ten years.
//
// With a path, the certificate and key are kept there (PEM, mode 0600) and
// reused, so the certificate a scanner records does not change at every
// restart, which a real host's would not. The file is created when absent.
// With no path the certificate lives only in memory.
//
// The key is the honeypot's own, made here; it protects nothing but the
// emulator's TLS sessions.
func Snakeoil(path, hostname string) (*tls.Config, error) {
	if path != "" {
		if pemBytes, err := os.ReadFile(path); err == nil {
			cert, err := tls.X509KeyPair(pemBytes, pemBytes)
			if err != nil {
				return nil, fmt.Errorf("smtppot: %s: %w", path, err)
			}
			return configFor(cert), nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	pemBytes, err := newSnakeoil(hostname)
	if err != nil {
		return nil, err
	}
	if path != "" {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".snakeoil-*")
		if err != nil {
			return nil, err
		}
		if _, err := tmp.Write(pemBytes); err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return nil, err
		}
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return nil, err
		}
		if err := tmp.Close(); err != nil {
			os.Remove(tmp.Name())
			return nil, err
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			os.Remove(tmp.Name())
			return nil, err
		}
	}
	cert, err := tls.X509KeyPair(pemBytes, pemBytes)
	if err != nil {
		return nil, err
	}
	return configFor(cert), nil
}

func configFor(cert tls.Certificate) *tls.Config {
	// OpenSSL 3 on Ubuntu 22.04 runs at security level 2: TLS 1.2 and up.
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func newSnakeoil(hostname string) ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, err
	}
	// Made when the package was installed, not when this process started.
	issued := time.Now().UTC().AddDate(0, 0, -97).Truncate(time.Second)
	name := pkix.Name{CommonName: hostname}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      name,
		Issuer:       name,
		NotBefore:    issued,
		NotAfter:     issued.AddDate(10, 0, 0),
		DNSNames:     []string{hostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	return out, nil
}
