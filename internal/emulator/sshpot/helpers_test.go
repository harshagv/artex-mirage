package sshpot

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// newTestKey returns an ed25519 keypair as an ssh.Signer.
func newTestKey(t *testing.T) (ed25519.PublicKey, ssh.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return pub, signer
}

// startWithLimits brings up an emulator with explicit input limits and
// credentials that are accepted.
func startWithLimits(t *testing.T, maxLine int, maxInput int64) (*recorder, string) {
	t.Helper()
	_, rec, addr := start(t, func(c *Config) {
		c.MaxLineBytes = maxLine
		c.MaxInputBytes = maxInput
		c.AcceptCredentials = map[string]string{"deploy": "deploy123"}
	})
	return rec, addr
}

// readBanner reads the server's identification string off a raw connection.
func readBanner(t *testing.T, addr string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

// writeGarbage opens a connection and sends bytes that are not SSH.
func writeGarbage(t *testing.T, addr string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
}
