package mysqlpot

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Keys are what a MySQL 8.0 install generates in its data directory on
// first start (auto_generate_certs, sha256_password_auto_generate_rsa_keys):
// a CA, a server certificate it signed, and the RSA key pair that
// caching_sha2_password hands to clients without TLS.
type Keys struct {
	TLS *tls.Config
	// RSA decrypts the password a client sends without TLS.
	RSA *rsa.PrivateKey
	// PublicPEM is what the server sends when a client asks for the key.
	PublicPEM []byte
}

// LoadOrCreateKeys loads the keys from path, a PEM file, or generates and
// writes them (mode 0600) if it does not exist. Kept across restarts, so
// the certificate a scanner recorded is the one it sees next time, as on a
// real server.
func LoadOrCreateKeys(path string) (*Keys, error) {
	if b, err := os.ReadFile(path); err == nil {
		return parseKeys(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b, err := generateKeys(time.Now())
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mysql-keys-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, err
	}
	return parseKeys(b)
}

// The PEM block types in the key file, in this order.
const (
	blockCAKey     = "MYSQL CA PRIVATE KEY"
	blockCACert    = "CERTIFICATE"
	blockServerKey = "RSA PRIVATE KEY"
	blockAuthKey   = "MYSQL AUTH PRIVATE KEY"
)

func generateKeys(now time.Time) ([]byte, error) {
	installed := now.Add(-97 * 24 * time.Hour).Truncate(time.Second)
	key := func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }
	caKey, err := key()
	if err != nil {
		return nil, err
	}
	srvKey, err := key()
	if err != nil {
		return nil, err
	}
	authKey, err := key()
	if err != nil {
		return nil, err
	}
	// MySQL's auto-generated certificates: serials 1 and 2, ten years.
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "MySQL_Server_" + baseVersion + "_Auto_Generated_CA_Certificate"},
		NotBefore:             installed,
		NotAfter:              installed.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	srv := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "MySQL_Server_" + baseVersion + "_Auto_Generated_Server_Certificate"},
		NotBefore:    installed,
		NotAfter:     installed.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srv, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, b := range []*pem.Block{
		{Type: blockCAKey, Bytes: x509.MarshalPKCS1PrivateKey(caKey)},
		{Type: blockCACert, Bytes: caDER},
		{Type: blockCACert, Bytes: srvDER},
		{Type: blockServerKey, Bytes: x509.MarshalPKCS1PrivateKey(srvKey)},
		{Type: blockAuthKey, Bytes: x509.MarshalPKCS1PrivateKey(authKey)},
	} {
		out = append(out, pem.EncodeToMemory(b)...)
	}
	return out, nil
}

func parseKeys(b []byte) (*Keys, error) {
	var certs [][]byte
	var srvKey, authKey *rsa.PrivateKey
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		var err error
		switch blk.Type {
		case blockCACert:
			certs = append(certs, blk.Bytes)
		case blockServerKey:
			srvKey, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		case blockAuthKey:
			authKey, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		}
		if err != nil {
			return nil, fmt.Errorf("mysqlpot keys: %s: %w", blk.Type, err)
		}
	}
	if len(certs) != 2 || srvKey == nil || authKey == nil {
		return nil, errors.New("mysqlpot keys: want a CA certificate, a server certificate, a server key and an auth key")
	}
	pub, err := x509.MarshalPKIXPublicKey(&authKey.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Keys{
		TLS: &tls.Config{
			// Server certificate first, then the CA, as MySQL sends them.
			Certificates: []tls.Certificate{{Certificate: [][]byte{certs[1], certs[0]}, PrivateKey: srvKey}},
			MinVersion:   tls.VersionTLS12,
		},
		RSA:       authKey,
		PublicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}),
	}, nil
}
