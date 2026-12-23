// Package httppot emulates Apache 2.4.52 as Ubuntu 22.04 ships it: a
// default site, Apache's error pages, its strict request parsing and its
// keep-alive limits, on the shared persona's host.
//
// The parser is this package's own, on potnet, rather than net/http. Go's
// server answers malformed requests the Go way, which is a fingerprint, and
// reads past what an emulator should bound. Here every byte is counted, and
// what a malformed request gets back is a decision.
//
// It records each request -- the line, the headers, a hash and a bounded
// prefix of the body -- and obeys none of it. Basic-auth credentials are
// recorded as login attempts. A request for another host (an absolute URI,
// CONNECT) is recorded as a proxy attempt and answered locally: nothing is
// ever forwarded, and nothing is ever dialled.
package httppot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "http"

// ServerHeader is Apache's Server header with Ubuntu's ServerTokens OS.
const ServerHeader = "Apache/2.4.52 (Ubuntu)"

// Apache's limits (LimitRequestLine, LimitRequestFields,
// LimitRequestFieldSize), and what of a request is kept in its record.
const (
	maxRequestLine = 8190
	maxFields      = 100
	maxFieldSize   = 8190
	recordHeaders  = 32
	recordValue    = 1024
	recordBody     = 1024
	maxBlankLines  = 4
)

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string

	// MaxBodyBytes is how much of a request body is read and hashed. A
	// larger body gets 413 and the connection is closed. Default 64KiB.
	MaxBodyBytes int64
	// FirstRequestTimeout bounds the wait for the first request, as
	// mod_reqtimeout's header timeout does. Default 20s.
	FirstRequestTimeout time.Duration
	// KeepAliveTimeout and MaxKeepAliveRequests are Apache's KeepAlive
	// settings. Defaults 5s and 100.
	KeepAliveTimeout     time.Duration
	MaxKeepAliveRequests int

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole connection. Default 256KiB.
	MaxInputBytes int64
	MaxConcurrent int

	// Site, if set, is served in place of Ubuntu's default page.
	Site Site

	Sink   event.Sink
	Logger *slog.Logger
}

// Site is a web site's content. The parsing, the limits, the records and
// Apache's own answers stay this package's.
type Site interface {
	// Answer returns the page for a request, or nil if the site has none.
	Answer(Visit) *Page
}

// Visit is what a site is told of a request.
type Visit struct {
	Method string
	Path   string // decoded and cleaned, from "/", with no slash at its end
	Dir    bool   // the request had one
	Cookie string
	// ContentType and Body are of what was sent; Body is its first KiB.
	ContentType, Body string
	// Host is as the client gave it, HostName is without its port, and Port
	// is the one it reached.
	Host, HostName, Port string
}

// Page is a site's answer.
type Page struct {
	Status   int
	Header   []string // whole lines, after Server
	Location string   // for Apache's own redirect
	Type     string   // of Body; none is sent if it is empty
	Body     string
	// Own is false for an error or a redirect whose page Apache writes.
	Own          bool
	Compressible bool   // Apache then varies on Accept-Encoding
	Gave         string // the planted credentials in it, for the record
	Records      []Record
}

// Record is one more thing to note of a request, after the request itself.
type Record struct {
	Kind   event.Kind
	Detail map[string]string
}

func (c Config) withDefaults() Config {
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.FirstRequestTimeout == 0 {
		c.FirstRequestTimeout = 20 * time.Second
	}
	if c.KeepAliveTimeout == 0 {
		c.KeepAliveTimeout = 5 * time.Second
	}
	if c.MaxKeepAliveRequests == 0 {
		c.MaxKeepAliveRequests = 100
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 256 << 10
	}
	return c
}

// Emulator is a running HTTP honeypot.
type Emulator struct {
	cfg Config
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.MaxBodyBytes < 0 || cfg.MaxKeepAliveRequests < 0 {
		return nil, errors.New("httppot: limits must not be negative")
	}
	e := &Emulator{cfg: cfg}
	srv, err := potnet.New(potnet.Config{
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
	e.Server = srv
	return e, nil
}

// --- the request ------------------------------------------------------------

type header struct{ name, value string }

type request struct {
	line    string
	method  string
	target  string
	version string // "" for HTTP/0.9
	headers []header

	bodyLen       int64
	bodySum       string
	bodyPrefix    []byte
	bodyTruncated bool
}

func (r *request) get(name string) (string, int) {
	var v string
	n := 0
	for _, h := range r.headers {
		if strings.EqualFold(h.name, name) {
			if n == 0 {
				v = h.value
			}
			n++
		}
	}
	return v, n
}

// badRequest is a request the server answers with an error and a close.
type badRequest struct {
	status int
	reason string // for the record: which rule it broke
	line   string // what was read of the request line, if anything
}

func (b *badRequest) Error() string { return b.reason }

func bad(status int, reason string) *badRequest { return &badRequest{status: status, reason: reason} }

// readLine reads one CRLF-terminated line. Strict parsing (Apache's default
// HttpProtocolOptions) refuses a bare LF.
func readLine(r *bufio.Reader, max, tooLong int, what string) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			if len(b) > 0 && errors.Is(err, io.EOF) {
				return "", bad(400, what+"_incomplete")
			}
			return "", err
		}
		if c == '\n' {
			if len(b) == 0 || b[len(b)-1] != '\r' {
				return "", bad(400, what+"_bare_lf")
			}
			return string(b[:len(b)-1]), nil
		}
		if len(b) >= max+1 { // +1 for the CR
			return "", bad(tooLong, what+"_too_long")
		}
		b = append(b, c)
	}
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// readRequest reads one request. An io error before any byte means the
// client went away (or went idle); a *badRequest means it sent something an
// Apache with strict parsing would refuse.
func readRequest(r *bufio.Reader, maxBody int64) (*request, error) {
	var line string
	for blanks := 0; ; blanks++ {
		l, err := readLine(r, maxRequestLine, 414, "request_line")
		if err != nil {
			return nil, err
		}
		if l != "" {
			line = l
			break
		}
		if blanks >= maxBlankLines {
			return nil, bad(400, "blank_lines")
		}
	}
	req := &request{line: line}
	parts := strings.Split(line, " ")
	switch len(parts) {
	case 3:
		req.method, req.target, req.version = parts[0], parts[1], parts[2]
		if req.version == "" { // "GET / ": a trailing space, not HTTP/0.9
			return nil, &badRequest{status: 400, reason: "request_line_malformed", line: line}
		}
	case 2:
		// HTTP/0.9, which Apache still allows by default: GET only.
		req.method, req.target = parts[0], parts[1]
		if req.method != "GET" {
			return nil, &badRequest{status: 400, reason: "request_line_malformed", line: line}
		}
	default:
		return nil, &badRequest{status: 400, reason: "request_line_malformed", line: line}
	}
	if !isToken(req.method) || req.target == "" || strings.ContainsFunc(req.target, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, &badRequest{status: 400, reason: "request_line_malformed", line: line}
	}
	if req.version != "" {
		v := req.version
		if len(v) != 8 || !strings.HasPrefix(v, "HTTP/") || v[6] != '.' || v[5] < '0' || v[5] > '9' || v[7] < '0' || v[7] > '9' {
			return nil, &badRequest{status: 400, reason: "version_malformed", line: line}
		}
		if v[5] != '1' {
			return nil, &badRequest{status: 505, reason: "version_unsupported", line: line}
		}
	}
	if req.version == "" {
		return req, nil // 0.9 has no headers
	}

	for {
		l, err := readLine(r, maxFieldSize, 400, "header")
		if err != nil {
			var b *badRequest
			if errors.As(err, &b) {
				b.line = line
				return nil, b
			}
			if errors.Is(err, io.EOF) {
				return nil, &badRequest{status: 400, reason: "headers_incomplete", line: line}
			}
			return nil, err
		}
		if l == "" {
			break
		}
		if len(req.headers) >= maxFields {
			return nil, &badRequest{status: 400, reason: "too_many_headers", line: line}
		}
		if l[0] == ' ' || l[0] == '\t' {
			return nil, &badRequest{status: 400, reason: "obsolete_line_folding", line: line}
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || !isToken(name) {
			return nil, &badRequest{status: 400, reason: "header_malformed", line: line}
		}
		req.headers = append(req.headers, header{name, strings.Trim(value, " \t")})
	}

	if host, n := req.get("Host"); n > 1 || (req.version == "HTTP/1.1" && n == 0) || strings.ContainsAny(host, " /\\") {
		return nil, &badRequest{status: 400, reason: "host_missing_or_invalid", line: line}
	}
	if err := readBody(r, req, maxBody); err != nil {
		if b, ok := err.(*badRequest); ok {
			b.line = line
		}
		return req, err
	}
	return req, nil
}

func readBody(r *bufio.Reader, req *request, maxBody int64) error {
	te, nte := req.get("Transfer-Encoding")
	cl, ncl := req.get("Content-Length")
	h := sha256.New()
	var prefix bytes.Buffer
	sink := io.MultiWriter(h, &prefixWriter{&prefix, recordBody})
	defer func() {
		req.bodySum = hex.EncodeToString(h.Sum(nil))
		req.bodyPrefix = prefix.Bytes()
	}()

	switch {
	case nte > 0 && ncl > 0:
		// Both: the shape of a request-smuggling attempt. Refused.
		return bad(400, "transfer_encoding_and_content_length")
	case nte > 0:
		if !strings.EqualFold(strings.TrimSpace(te), "chunked") || nte > 1 {
			return bad(501, "transfer_encoding_unsupported")
		}
		return readChunked(r, req, sink, maxBody)
	case ncl > 0:
		if ncl > 1 {
			for _, h := range req.headers {
				if strings.EqualFold(h.name, "Content-Length") && h.value != cl {
					return bad(400, "content_length_conflict")
				}
			}
		}
		n, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || n < 0 || strings.TrimLeft(cl, "0123456789") != "" {
			return bad(400, "content_length_invalid")
		}
		take := n
		if take > maxBody {
			take = maxBody
		}
		got, err := io.CopyN(sink, r, take)
		req.bodyLen = got
		if n > maxBody {
			req.bodyTruncated = true
			return bad(413, "body_too_large")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func readChunked(r *bufio.Reader, req *request, sink io.Writer, maxBody int64) error {
	for {
		l, err := readLine(r, 1024, 400, "chunk_size")
		if err != nil {
			return chunkErr(err)
		}
		size, _, _ := strings.Cut(l, ";") // extensions are ignored
		size = strings.TrimSpace(size)
		if size == "" || len(size) > 16 {
			return bad(400, "chunk_size_invalid")
		}
		n, err := strconv.ParseUint(size, 16, 64)
		if err != nil {
			return bad(400, "chunk_size_invalid")
		}
		if n == 0 {
			break
		}
		if n > uint64(maxBody-req.bodyLen) {
			req.bodyTruncated = true
			got, _ := io.CopyN(sink, r, maxBody-req.bodyLen)
			req.bodyLen += got
			return bad(413, "body_too_large")
		}
		got, err := io.CopyN(sink, r, int64(n))
		req.bodyLen += got
		if err != nil {
			return chunkErr(err)
		}
		if crlf, err := readLine(r, 0, 400, "chunk"); err != nil || crlf != "" {
			if err != nil {
				return chunkErr(err)
			}
			return bad(400, "chunk_malformed")
		}
	}
	// Trailers, bounded like headers, and discarded.
	for i := 0; ; i++ {
		l, err := readLine(r, maxFieldSize, 400, "trailer")
		if err != nil {
			return chunkErr(err)
		}
		if l == "" {
			return nil
		}
		if i >= maxFields {
			return bad(400, "too_many_trailers")
		}
	}
}

func chunkErr(err error) error {
	if errors.Is(err, io.EOF) {
		return bad(400, "chunked_body_incomplete")
	}
	return err
}

type prefixWriter struct {
	b   *bytes.Buffer
	max int
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	if room := p.max - p.b.Len(); room > 0 {
		if len(b) < room {
			room = len(b)
		}
		p.b.Write(b[:room])
	}
	return len(b), nil
}

// --- serving ----------------------------------------------------------------

func (e *Emulator) handle(ctx context.Context, s *potnet.Session) {
	r := bufio.NewReaderSize(s, 4096)
	port := "80"
	if ta, ok := s.LocalAddr().(*net.TCPAddr); ok {
		port = strconv.Itoa(ta.Port)
	}
	for n := 0; ; n++ {
		if n == 0 {
			s.ReadWithin(e.cfg.FirstRequestTimeout)
		} else {
			s.ReadWithin(e.cfg.KeepAliveTimeout)
		}
		req, err := readRequest(r, e.cfg.MaxBodyBytes)
		var b *badRequest
		switch {
		case errors.As(err, &b):
			e.refuse(s, req, b, port)
			s.CloseReason("bad_request")
			return
		case err != nil:
			reason := potnet.ReasonFor(err)
			if n > 0 && reason == "deadline" && time.Until(s.Deadline()) > 0 {
				reason = "keepalive_timeout"
			}
			s.CloseReason(reason)
			return
		}
		last := n+1 >= e.cfg.MaxKeepAliveRequests
		keep, werr := e.serve(s, req, port, n, last)
		if werr != nil {
			s.CloseReason(potnet.ReasonFor(werr))
			return
		}
		if !keep {
			s.CloseReason("server_close")
			return
		}
	}
}

// serve answers one well-formed request and records it.
func (e *Emulator) serve(s *potnet.Session, req *request, port string, n int, last bool) (bool, error) {
	a := e.route(req, port)
	status, body := a.Status, a.Body
	proxy := req.method == "CONNECT" || hasScheme(req.target)
	e.record(s, req, a, proxy)

	if req.version == "" { // HTTP/0.9: the body, nothing else, then close
		_, err := io.WriteString(s, body)
		return false, err
	}
	conn, _ := req.get("Connection")
	keep := !last && !strings.EqualFold(conn, "close") &&
		(req.version == "HTTP/1.1" || strings.EqualFold(conn, "keep-alive"))
	var h strings.Builder
	fmt.Fprintf(&h, "HTTP/1.1 %d %s\r\n", status, statusText(status))
	fmt.Fprintf(&h, "Date: %s\r\n", time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	fmt.Fprintf(&h, "Server: %s\r\n", ServerHeader)
	for _, x := range a.Header {
		h.WriteString(x + "\r\n")
	}
	fmt.Fprintf(&h, "Content-Length: %d\r\n", len(body))
	if a.Compressible {
		h.WriteString("Vary: Accept-Encoding\r\n")
	}
	if keep {
		fmt.Fprintf(&h, "Keep-Alive: timeout=%d, max=%d\r\nConnection: Keep-Alive\r\n",
			int(e.cfg.KeepAliveTimeout.Seconds()), e.cfg.MaxKeepAliveRequests-n)
	} else {
		h.WriteString("Connection: close\r\n")
	}
	if a.Type != "" {
		h.WriteString("Content-Type: " + a.Type + "\r\n")
	}
	h.WriteString("\r\n")
	if req.method != "HEAD" {
		h.WriteString(body)
	}
	_, err := io.WriteString(s, h.String())
	return keep, err
}

// refuse answers a request Apache would reject, records it, and closes.
func (e *Emulator) refuse(s *potnet.Session, req *request, b *badRequest, port string) {
	detail := map[string]string{"phase": "request", "error": b.reason, "status": strconv.Itoa(b.status)}
	if b.line != "" {
		detail["line"] = clip(b.line, recordValue)
	}
	if req != nil && req.bodyLen > 0 {
		detail["body_bytes"] = strconv.FormatInt(req.bodyLen, 10)
		detail["body_sha256"] = req.bodySum
		detail["body"] = string(req.bodyPrefix)
		if req.bodyTruncated {
			detail["body_truncated"] = "true"
		}
	}
	s.Record(event.KindProtocolError, detail)
	method := ""
	if req != nil {
		method = req.method
	}
	body := errorPage(b.status, method, e.cfg.Hostname, port)
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nDate: %s\r\nServer: %s\r\nContent-Length: %d\r\nConnection: close\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n%s",
		b.status, statusText(b.status), time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"), ServerHeader, len(body), body)
	_, _ = io.WriteString(s, resp)
}

func (e *Emulator) record(s *potnet.Session, req *request, a *Page, proxy bool) {
	detail := map[string]string{
		"line": req.line, "method": req.method, "target": req.target,
		"status": strconv.Itoa(a.Status),
	}
	if a.Gave != "" {
		detail["gave"] = a.Gave
	}
	if req.version != "" {
		detail["version"] = req.version
	} else {
		detail["version"] = "HTTP/0.9"
	}
	for i, h := range req.headers {
		if i >= recordHeaders {
			detail["headers_truncated"] = "true"
			break
		}
		key := "header." + strings.ToLower(h.name)
		if prev, dup := detail[key]; dup {
			detail[key] = clip(prev+", "+h.value, recordValue)
		} else {
			detail[key] = clip(h.value, recordValue)
		}
	}
	if req.bodyLen > 0 {
		detail["body_bytes"] = strconv.FormatInt(req.bodyLen, 10)
		detail["body_sha256"] = req.bodySum
		detail["body"] = string(req.bodyPrefix)
	}
	s.Record(event.KindSessionInput, detail)

	if auth, _ := req.get("Authorization"); auth != "" {
		scheme, cred, _ := strings.Cut(auth, " ")
		if strings.EqualFold(scheme, "Basic") {
			d := map[string]string{"method": "password", "scheme": "http-basic", "accepted": "false"}
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred)); err == nil {
				user, pass, _ := strings.Cut(string(raw), ":")
				d["user"], d["password"] = user, pass
			} else {
				d["malformed"] = "true"
				d["credentials_raw"] = clip(cred, recordValue)
			}
			s.Record(event.KindAuthAttempt, d)
		}
	}
	for _, r := range a.Records {
		for k, v := range r.Detail {
			r.Detail[k] = clip(v, recordValue)
		}
		s.Record(r.Kind, r.Detail)
	}
	if proxy {
		s.Record(event.KindRequestDenied, map[string]string{
			"reason": "http_proxy_request", "method": req.method, "target": clip(req.target, recordValue),
		})
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func hasScheme(target string) bool {
	t := strings.ToLower(target)
	return strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://")
}

// knownMethods are the methods Apache registers; any other token is 501.
var knownMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "CONNECT": true,
	"OPTIONS": true, "TRACE": true, "PATCH": true, "PROPFIND": true, "PROPPATCH": true,
	"MKCOL": true, "COPY": true, "MOVE": true, "LOCK": true, "UNLOCK": true,
}

const allow = "Allow: GET,POST,OPTIONS,HEAD"

// route decides the answer to a well-formed request: the configured site or
// the default one, and nothing else. Nothing a request says reaches a file or
// a host.
func (e *Emulator) route(req *request, port string) *Page {
	host := e.hostFor(req)
	page := func(status int, header ...string) *Page {
		return &Page{Status: status, Header: header, Type: errorType, Body: errorPage(status, req.method, host, port)}
	}
	empty := &Page{Status: 200, Header: []string{allow}, Type: "text/html", Compressible: true}
	if !knownMethods[req.method] {
		return page(501)
	}
	if req.method == "CONNECT" {
		return page(405, allow)
	}
	target := req.target
	if hasScheme(target) {
		// An absolute URI is served locally, as Apache without mod_proxy
		// does: only its path is used.
		rest := target[strings.Index(target, "://")+3:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			target = rest[i:]
		} else {
			target = "/"
		}
	}
	if target == "*" {
		if req.method == "OPTIONS" {
			return empty
		}
		return page(400)
	}
	if !strings.HasPrefix(target, "/") {
		return page(400)
	}
	p, status := normalise(target)
	if status != 0 {
		return page(status)
	}
	if e.cfg.Site != nil {
		v := Visit{Method: req.method, Path: p, Dir: strings.HasSuffix(pathOf(target), "/"), Body: string(req.bodyPrefix), HostName: host, Port: port}
		v.Cookie, _ = req.get("Cookie")
		v.ContentType, _ = req.get("Content-Type")
		if v.Host, _ = req.get("Host"); v.Host == "" {
			v.Host = host
		}
		a := e.cfg.Site.Answer(v)
		switch {
		case a == nil:
			if p == "/" || p == "/index.html" {
				return page(404)
			}
		case a.Location != "":
			a.Header = append(a.Header, "Location: "+a.Location)
			a.Type, a.Body = errorType, movedPage(a.Location, host, port)
			return a
		case a.Status >= 400 && !a.Own:
			if a.Status == 405 {
				a.Header = append(a.Header, allow)
			}
			a.Type, a.Body = errorType, errorPage(a.Status, req.method, host, port)
			return a
		default:
			return a
		}
	}
	switch p {
	case "/", "/index.html":
		switch req.method {
		case "GET", "HEAD":
			return &Page{Status: 200, Body: defaultPage, Type: "text/html", Compressible: true, Header: []string{
				"Last-Modified: " + pageModTime.Format("Mon, 02 Jan 2006 15:04:05 GMT"),
				`ETag: "` + strconv.FormatInt(int64(len(defaultPage)), 16) + "-" + strconv.FormatInt(pageModTime.UnixMicro(), 16) + `"`,
				"Accept-Ranges: bytes",
			}}
		case "OPTIONS":
			return empty
		}
		return page(405, allow)
	case "/server-status", "/server-info":
		return page(403)
	}
	return page(404)
}

// pathOf is a target without its query.
func pathOf(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		return target[:i]
	}
	return target
}

// normalise percent-decodes and cleans a path as Apache would: a bad
// escape is 400, an encoded slash or NUL is 404 (AllowEncodedSlashes Off),
// and a path that climbs above the root is 400.
func normalise(target string) (string, int) {
	target = pathOf(target)
	var b strings.Builder
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(target) {
			return "", 400
		}
		v, err := strconv.ParseUint(target[i+1:i+3], 16, 8)
		if err != nil {
			return "", 400
		}
		if v == '/' || v == 0 {
			return "", 404
		}
		b.WriteByte(byte(v))
		i += 2
	}
	var out []string
	for _, seg := range strings.Split(b.String(), "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(out) == 0 {
				return "", 400
			}
			out = out[:len(out)-1]
		default:
			out = append(out, seg)
		}
	}
	p := "/" + strings.Join(out, "/")
	return p, 0
}

func (e *Emulator) hostFor(req *request) string {
	h, _ := req.get("Host")
	if h == "" {
		return e.cfg.Hostname
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func statusText(code int) string {
	switch code {
	case 200:
		return "OK"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 400:
		return "Bad Request"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 413:
		return "Request Entity Too Large"
	case 414:
		return "Request-URI Too Long"
	case 501:
		return "Not Implemented"
	case 505:
		return "HTTP Version Not Supported"
	}
	return "Internal Server Error"
}

const errorType = "text/html; charset=iso-8859-1"

// movedPage is Apache's document for a redirect of its own.
func movedPage(to, host, port string) string {
	return strings.Replace(errorPage(301, "", host, port), "</h1>\n", "</h1>\n<p>The document has moved <a href=\""+html.EscapeString(to)+"\">here</a>.</p>\n", 1)
}

// errorPage is Apache's error document. Everything taken from the request
// is escaped: the method and the Host header are the attacker's.
func errorPage(status int, method, host, port string) string {
	var msg string
	switch status {
	case 400:
		msg = "<p>Your browser sent a request that this server could not understand.<br />\n</p>\n"
	case 403:
		msg = "<p>You don't have permission to access this resource.</p>\n"
	case 404:
		msg = "<p>The requested URL was not found on this server.</p>\n"
	case 405:
		msg = "<p>The requested method " + html.EscapeString(method) + " is not allowed for this URL.</p>\n"
	case 413:
		msg = "The requested resource does not allow request data with " + html.EscapeString(method) +
			" requests, or the amount of data provided in\nthe request exceeds the capacity limit.\n"
	case 414:
		msg = "<p>The requested URL's length exceeds the capacity\nlimit for this server.<br />\n</p>\n"
	case 501:
		msg = "<p>" + html.EscapeString(method) + " not supported for current URL.<br />\n</p>\n"
	case 505:
		msg = "<p>The server does not support the HTTP protocol version used in the request.</p>\n"
	}
	title := fmt.Sprintf("%d %s", status, statusText(status))
	return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>" + title +
		"</title>\n</head><body>\n<h1>" + statusText(status) + "</h1>\n" + msg +
		"<hr>\n<address>" + ServerHeader + " Server at " + html.EscapeString(host) + " Port " + port +
		"</address>\n</body></html>\n"
}

var pageModTime = time.Date(2026, 10, 14, 9, 31, 52, 0, time.UTC)

// defaultPage is the site a fresh Ubuntu Apache serves: written for this
// emulator, in the same shape, not copied. Its size differs from Ubuntu's
// file, which is a known realism gap (docs/P7-SERVICES.md).
const defaultPage = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <title>Apache2 Ubuntu Default Page: It works</title>
  </head>
  <body>
    <div class="main_page">
      <div class="page_header floating_element">
        <span class="floating_element">Apache2 Default Page</span>
      </div>
      <div class="content_section floating_element">
        <div class="section_header section_header_red">
          <div id="about"></div>
          It works!
        </div>
        <div class="content_section_text">
          <p>
            This is the default welcome page, served at /var/www/html/index.html
            after installing the Apache server on Ubuntu. Replace this file
            before continuing to operate the server.
          </p>
          <p>
            Configuration lives under /etc/apache2/. See
            /usr/share/doc/apache2/README.Debian.gz for how it is organised.
          </p>
        </div>
      </div>
    </div>
  </body>
</html>
`
