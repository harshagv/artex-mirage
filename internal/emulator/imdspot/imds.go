// Package imdspot emulates a cloud's instance metadata service: Amazon EC2's,
// which attackers ask for a machine's temporary keys, directly or through a
// web application that fetches what it is told to (SSRF).
//
// It listens where it is told, never on the real service's address. That one
// is link-local: on a cloud machine, answering there would hand made-up keys
// to the machine's own software. New refuses it.
//
// Everything it says is made up for this installation. Nothing is fetched,
// no request is passed on, and no key works anywhere.
package imdspot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/cloudmeta"
	"github.com/harshagv/artex-mirage/internal/emulator/netweb"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/planted"
)

// Service is the name in every record.
const Service = "metadata"

const (
	maxBody    = 64 << 10
	recordBody = 1024
	recordLine = 512
	maxTTL     = 21600 // seconds, the service's own

	tokenHeader = "X-Aws-Ec2-Metadata-Token"
	ttlHeader   = "X-Aws-Ec2-Metadata-Token-Ttl-Seconds"
)

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string
	// Identity is this installation's seed. Required.
	Identity *Identity
	// RequireToken answers as an instance set to IMDSv2 only: every read
	// needs a session token, which a simple SSRF cannot get. The default is
	// the older setting, where none is needed.
	RequireToken bool

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole connection. Default 256KiB.
	MaxInputBytes int64
	MaxConcurrent int

	Sink   event.Sink
	Logger *slog.Logger
}

// Emulator is a running metadata honeypot.
type Emulator struct {
	cfg Config
	now func() time.Time
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	if cfg.Hostname == "" {
		cfg.Hostname = "srv-prod-01"
	}
	if cfg.MaxInputBytes == 0 {
		cfg.MaxInputBytes = 256 << 10
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Identity == nil {
		return nil, errors.New("imdspot: Config.Identity is required")
	}
	if err := checkAddr(cfg.Addr); err != nil {
		return nil, err
	}
	e := &Emulator{cfg: cfg, now: time.Now}
	var err error
	e.Server, err = potnet.New(potnet.Config{
		Service:            Service,
		Addr:               cfg.Addr,
		MaxSessionDuration: cfg.MaxSessionDuration,
		MaxInputBytes:      cfg.MaxInputBytes,
		MaxConcurrent:      cfg.MaxConcurrent,
		Sink:               cfg.Sink,
		Logger:             cfg.Logger,
	}, e.handle)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// real are the addresses of metadata services that are not link-local:
// EC2's and Google's over IPv6, Alibaba's, and Azure's host.
var real = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"),
	netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16"),
}

// checkAddr refuses the addresses real metadata services have. A name is
// refused too: what it stands for could change.
func checkAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("imdspot: %w", err)
	}
	if host == "" || host == "localhost" {
		return nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("imdspot: %q must be an IP address, not a name", host)
	}
	if a = a.Unmap().WithZone(""); a.IsLinkLocalUnicast() || slices.Contains(real, a) {
		return fmt.Errorf("imdspot: %s is where a real metadata service would be; listen on another address", a)
	}
	return nil
}

func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := netweb.New(s, netweb.Config{
		ReadHeaderTimeout: 20 * time.Second,
		MaxHeaderBytes:    16 << 10,
		MaxRequests:       1, // the service closes after each answer
		Refusal:           func(status int) string { return answer{status: status}.wire("GET", e.now(), time.Time{}) },
		Logger:            e.cfg.Logger,
	})
	c.Serve(func(w http.ResponseWriter, r *http.Request, _ int) { e.serve(c, w, r) })
}

// Read is what a plain GET of a path is answered, for a decoy that shows it to
// an attacker who got there by way of another service: the status, the body,
// and what was asked for, as a record says it. No session token is sent, since
// what such a decoy stands for cannot send one.
func (e *Emulator) Read(path string) (status int, body string, about map[string]string) {
	d := map[string]string{}
	a := e.answer(&http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}}, e.now(), d)
	if a.status != 200 {
		return a.status, errorPage(a.status), d
	}
	return a.status, a.body, d
}

// answer is what a request gets.
type answer struct {
	status int
	body   string
	ttl    int // of a session token, in its header
	allow  string
	// denied is why a request.denied record goes with it, if one does.
	denied string
}

func (e *Emulator) serve(c *netweb.Conn, w http.ResponseWriter, r *http.Request) {
	now := e.now()
	sum := sha256.New()
	body, _ := io.ReadAll(io.TeeReader(io.LimitReader(r.Body, maxBody), sum))

	d := netweb.Describe(r)
	a := e.answer(r, now, d)
	d["status"] = strconv.Itoa(a.status)
	if len(body) > 0 {
		d["body_bytes"], d["body_sha256"] = strconv.Itoa(len(body)), hex.EncodeToString(sum.Sum(nil))
		d["body"] = netweb.Clip(string(body), recordBody)
		if len(body) == maxBody {
			d["body_truncated"] = "true"
		}
	}
	c.S.Record(event.KindSessionInput, d)
	deny := func(reason string) {
		c.S.Record(event.KindRequestDenied, map[string]string{"reason": reason, "line": netweb.Clip(netweb.Line(r), recordLine)})
	}
	if a.denied != "" {
		deny(a.denied)
	}
	if r.URL.Host != "" || r.Method == http.MethodConnect {
		// They take this for a proxy to somewhere else, likely to the real
		// service. It is answered from here, and nothing is dialled.
		deny("metadata_proxy_request")
	}

	// Written by hand: the service's headers have an order, and it closes.
	conn, _, err := c.Hijack(w)
	c.CloseReason("server_close")
	if err != nil {
		return
	}
	_, _ = io.WriteString(conn, a.wire(r.Method, now, e.cfg.Identity.launched()))
}

// answer decides, and notes in d what the request amounts to.
func (e *Emulator) answer(r *http.Request, now time.Time, d map[string]string) answer {
	p := strings.TrimRight(path.Clean("/"+r.URL.Path), "/")
	token := "none"
	if v := r.Header.Values(tokenHeader); len(v) > 0 {
		token = e.cfg.Identity.checkToken(v[0], now)
	}
	d["session_token"] = token
	q := cloudmeta.Parse(r.Method, r.URL.Path)
	if q.Cloud != "" {
		d["cloud"] = q.Cloud
	}
	if q.What != "" {
		d["asks_for"] = q.What
	}

	if p == "/latest/api/token" {
		return e.issue(r, now)
	}
	switch {
	case token == "invalid" || token == "expired":
		return answer{status: 401, denied: "metadata_token_" + token}
	case token == "none" && e.cfg.RequireToken:
		return answer{status: 401, denied: "metadata_token_required"}
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		return answer{status: 405, allow: "GET, HEAD"}
	}
	text, ok := e.read(p, now)
	if !ok {
		return answer{status: 404}
	}
	switch _, rest, _ := strings.Cut(strings.Trim(p, "/"), "/"); rest {
	case credentialsPath:
		d["access_key_id"] = e.cfg.Identity.role(roleName, now).id
	case instanceCreds:
		d["access_key_id"] = e.cfg.Identity.role("instance", now).id
	}
	if gave := planted.Within(e.cfg.Identity.Planted(), []byte(text)); gave != "" && r.Method == http.MethodGet {
		d[planted.Gave] = gave
	}
	return answer{status: 200, body: text}
}

// issue gives a session token. It is not given through a proxy, which is
// what stops many SSRF: they add X-Forwarded-For.
func (e *Emulator) issue(r *http.Request, now time.Time) answer {
	if r.Method != http.MethodPut {
		return answer{status: 405, allow: "OPTIONS, PUT"}
	}
	if len(r.Header.Values("X-Forwarded-For")) > 0 {
		return answer{status: 403, denied: "metadata_token_via_proxy"}
	}
	ttl, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(ttlHeader)))
	if err != nil || ttl < 1 || ttl > maxTTL {
		return answer{status: 400}
	}
	return answer{status: 200, ttl: ttl, body: e.cfg.Identity.sessionToken(now.Add(time.Duration(ttl) * time.Second))}
}

// wire is the answer in the service's own form.
func (a answer) wire(method string, now, modified time.Time) string {
	body, kind := a.body, "text/plain"
	if a.status != 200 {
		kind, body = "text/html", errorPage(a.status)
	}
	var h strings.Builder
	fmt.Fprintf(&h, "HTTP/1.1 %d %s\r\n", a.status, http.StatusText(a.status))
	if a.ttl > 0 {
		h.WriteString(ttlHeader + ": " + strconv.Itoa(a.ttl) + "\r\n")
	}
	if a.allow != "" {
		h.WriteString("Allow: " + a.allow + "\r\n")
	}
	h.WriteString("Content-Type: " + kind + "\r\n")
	if a.status == 200 && a.ttl == 0 {
		h.WriteString("Accept-Ranges: none\r\nLast-Modified: " + modified.UTC().Format(http.TimeFormat) + "\r\n")
	}
	fmt.Fprintf(&h, "Content-Length: %d\r\nDate: %s\r\nServer: EC2ws\r\nConnection: close\r\n\r\n", len(body), now.UTC().Format(http.TimeFormat))
	if method != http.MethodHead {
		h.WriteString(body)
	}
	return h.String()
}

func errorPage(status int) string {
	title := strconv.Itoa(status) + " - " + http.StatusText(status)
	return `<?xml version="1.0" encoding="iso-8859-1"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
	"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
 <head>
  <title>` + title + `</title>
 </head>
 <body>
  <h1>` + title + `</h1>
 </body>
</html>
`
}
