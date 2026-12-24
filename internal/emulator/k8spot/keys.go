package k8spot

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Identity is what makes one installation's cluster its own: the
// certificates kubeadm generates, the key that signs its service account
// tokens, and a seed from which every uid and every planted password comes.
//
// Nothing planted is in the source, so a credential seen in use can only have
// been read from this installation.
type Identity struct {
	// TLS serves the API server's certificate.
	TLS *tls.Config

	installed time.Time
	caPEM     []byte
	signer    *rsa.PrivateKey
	kid       string
	seed      []byte
}

// The PEM block types in the identity file, in this order.
const (
	blockCACert    = "CERTIFICATE" // the cluster's CA, the front proxy's, the API server's
	blockServerKey = "RSA PRIVATE KEY"
	blockSigner    = "SERVICE ACCOUNT PRIVATE KEY"
	blockSeed      = "MIRAGE SEED"
)

// clusterAge is how old the cluster is on the day it is first started.
const clusterAge = 97 * 24 * time.Hour

// LoadOrCreateIdentity loads the identity from path, or generates and writes
// it (mode 0600) if there is none. It is kept across restarts: the
// certificate a scanner recorded, and a token an attacker took, are the same
// the next time.
func LoadOrCreateIdentity(path, hostname string) (*Identity, error) {
	if b, err := os.ReadFile(path); err == nil {
		return parseIdentity(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b, err := generateIdentity(time.Now(), hostname)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".k8s-identity-*")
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
	return parseIdentity(b)
}

// generateIdentity makes the certificates as kubeadm 1.28 does: RSA 2048,
// ten years for a CA and one for the server, random 63-bit serials, and the
// server's name and addresses in its SANs. The CAs' private keys are dropped:
// the server signs nothing after this.
func generateIdentity(now time.Time, hostname string) ([]byte, error) {
	installed := now.Add(-clusterAge).UTC().Truncate(time.Second)
	serial := func() (*big.Int, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64-1))
		if err != nil {
			return nil, err
		}
		return n.Add(n, big.NewInt(1)), nil
	}
	issue := func(tmpl, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey, error) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		if tmpl.SerialNumber, err = serial(); err != nil {
			return nil, nil, err
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		tmpl.NotBefore = installed
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			return nil, nil, err
		}
		cert, err := x509.ParseCertificate(der)
		return cert, key, err
	}
	authority := func(name string) *x509.Certificate {
		return &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotAfter: installed.Add(10 * 365 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, IsCA: true,
		}
	}
	ca, caKey, err := issue(authority("kubernetes"), nil, nil)
	if err != nil {
		return nil, err
	}
	front, _, err := issue(authority("front-proxy-ca"), nil, nil)
	if err != nil {
		return nil, err
	}
	server, serverKey, err := issue(&x509.Certificate{
		Subject: pkix.Name{CommonName: "kube-apiserver"},
		DNSNames: []string{"kubernetes", "kubernetes.default", "kubernetes.default.svc",
			"kubernetes.default.svc.cluster.local", hostname},
		IPAddresses: []net.IP{net.ParseIP(serviceIP).To4(), net.ParseIP(nodeIP).To4()},
		NotAfter:    installed.Add(365 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	if err != nil {
		return nil, err
	}
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	var out []byte
	for _, b := range []*pem.Block{
		{Type: blockCACert, Bytes: ca.Raw},
		{Type: blockCACert, Bytes: front.Raw},
		{Type: blockCACert, Bytes: server.Raw},
		{Type: blockServerKey, Bytes: x509.MarshalPKCS1PrivateKey(serverKey)},
		{Type: blockSigner, Bytes: x509.MarshalPKCS1PrivateKey(signer)},
		{Type: blockSeed, Bytes: seed},
	} {
		out = append(out, pem.EncodeToMemory(b)...)
	}
	return out, nil
}

func parseIdentity(b []byte) (*Identity, error) {
	id := &Identity{}
	var certs []*x509.Certificate
	var serverKey *rsa.PrivateKey
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		var err error
		switch blk.Type {
		case blockCACert:
			var c *x509.Certificate
			if c, err = x509.ParseCertificate(blk.Bytes); err == nil {
				certs = append(certs, c)
			}
		case blockServerKey:
			serverKey, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		case blockSigner:
			id.signer, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		case blockSeed:
			id.seed = blk.Bytes
		}
		if err != nil {
			return nil, fmt.Errorf("kubernetes identity: %s: %w", blk.Type, err)
		}
	}
	if len(certs) != 3 || serverKey == nil || id.signer == nil || len(id.seed) != 32 {
		return nil, errors.New("kubernetes identity: want three certificates, a server key, a service account key and a seed")
	}
	id.installed = certs[0].NotBefore.UTC()
	id.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	pub, err := x509.MarshalPKIXPublicKey(&id.signer.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	id.kid = base64.RawURLEncoding.EncodeToString(sum[:])

	// The API server asks for a client certificate and names both CAs.
	pool := x509.NewCertPool()
	pool.AddCert(certs[0])
	pool.AddCert(certs[1])
	id.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certs[2].Raw}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequestClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	return id, nil
}

// derive is 32 bytes that only this installation has for a label.
func (id *Identity) derive(label string) []byte {
	m := hmac.New(sha256.New, id.seed)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// uid is a version 4 UUID, the same each time for a label.
func (id *Identity) uid(label string) string { return uuid(id.derive("uid/" + label)) }

func uuid(b []byte) string {
	u := append([]byte(nil), b[:16]...)
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}

// password is a planted password: 24 letters and digits.
func (id *Identity) password(label string) string {
	const letters = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := id.derive("password/" + label)
	out := make([]byte, 24)
	for i := range out {
		out[i] = letters[int(b[i])%len(letters)]
	}
	return string(out)
}

// Planted are the credentials in this cluster's secrets, by the name they are
// recorded under.
func (id *Identity) Planted() (map[string]string, error) {
	token, err := id.deployerToken()
	return map[string]string{
		"kubernetes/billing-db":        id.password("billing-db"),
		"kubernetes/registry":          id.password("registry"),
		"kubernetes/ci-deployer-token": token,
	}, err
}

// deployerToken is the planted service account token, the same each time.
func (id *Identity) deployerToken() (string, error) {
	return id.sign(claims{
		Issuer: "kubernetes/serviceaccount", Namespace: "prod", SecretName: deployerSecret, Account: deployer,
		AccountUID: id.uid("serviceaccounts/prod/" + deployer), Subject: deployerUser,
	})
}

// suffix is the random end of a generated name, in Kubernetes' alphabet.
func suffix(b []byte, n int) string {
	const letters = "bcdfghjklmnpqrstvwxz2456789"
	out := make([]byte, n)
	for i := range out {
		out[i] = letters[int(b[i])%len(letters)]
	}
	return string(out)
}

// claims are a service account token's.
type claims struct {
	Audience []string `json:"aud,omitempty"`
	Expiry   int64    `json:"exp,omitempty"`
	IssuedAt int64    `json:"iat,omitempty"`
	Issuer   string   `json:"iss"`

	Kubernetes *boundClaims `json:"kubernetes.io,omitempty"`

	Namespace  string `json:"kubernetes.io/serviceaccount/namespace,omitempty"`
	SecretName string `json:"kubernetes.io/serviceaccount/secret.name,omitempty"`
	Account    string `json:"kubernetes.io/serviceaccount/service-account.name,omitempty"`
	AccountUID string `json:"kubernetes.io/serviceaccount/service-account.uid,omitempty"`

	NotBefore int64  `json:"nbf,omitempty"`
	Subject   string `json:"sub"`
}

type boundClaims struct {
	Namespace      string `json:"namespace"`
	ServiceAccount struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"serviceaccount"`
}

// sign makes a token the way the API server's issuer does (RS256).
func (id *Identity) sign(c claims) (string, error) {
	head, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{"RS256", id.kid})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	text := enc.EncodeToString(head) + "." + enc.EncodeToString(body)
	sum := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, id.signer, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return text + "." + enc.EncodeToString(sig), nil
}

// keySet is the public half of the key tokens are signed with, as the API
// server publishes it.
func (id *Identity) keySet() string {
	enc := base64.RawURLEncoding
	pub := id.signer.PublicKey
	return `{"keys":[{"use":"sig","kty":"RSA","kid":"` + id.kid + `","alg":"RS256","n":"` + enc.EncodeToString(pub.N.Bytes()) +
		`","e":"` + enc.EncodeToString(big.NewInt(int64(pub.E)).Bytes()) + `"}]}`
}

// peek reads a token's claims without believing them.
func peek(token string) (c claims, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, false
	}
	return c, json.Unmarshal(b, &c) == nil && c.Subject != ""
}

// verify reports whether this installation signed the token and it has not
// expired.
func (id *Identity) verify(token string, now time.Time) (c claims, ok bool) {
	c, ok = peek(token)
	i := strings.LastIndexByte(token, '.')
	if !ok || i < 0 {
		return c, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	if err != nil {
		return c, false
	}
	sum := sha256.Sum256([]byte(token[:i]))
	if rsa.VerifyPKCS1v15(&id.signer.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return c, false
	}
	return c, c.Expiry == 0 || now.Unix() < c.Expiry
}
