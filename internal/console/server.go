package console

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/finding"
)

//go:embed templates/*.html static/console.css
var assets embed.FS

// CSP allows the console's own stylesheet and nothing else: no script, no
// inline style, no frames, no forms, no other origin.
const CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// View is one page of the console.
type View struct {
	Path, Title, Template string
}

// Views are the console's pages, in the order the navigation shows them.
var Views = []View{
	{"/", "Overview", "overview.html"},
	{"/honeypot", "Honeypot intelligence", "honeypot.html"},
	{"/artex", "ARTEX security testing", "artex.html"},
	{"/teams", "Three-team management", "teams.html"},
	{"/investigation", "Cross-system investigation", "investigation.html"},
}

// CheckListen refuses any address but a loopback IP and port: the console
// shows what attackers sent and what the teams found, to whoever can reach
// it, and it has no login.
func CheckListen(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("listen address %q is not IP:port", addr)
	}
	if !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("listen address %s is not loopback: the console has no login, so it serves this machine only", ap)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("listen address %s has no port", ap)
	}
	return ap, nil
}

// Server serves the console.
type Server struct {
	cache *cache
	tmpl  map[string]*template.Template
	css   []byte
	hosts map[string]bool
}

// New builds the server for listen, which CheckListen has accepted.
func New(cfg Config, listen netip.AddrPort, now func() time.Time) (*Server, error) {
	if cfg.Evidence == "" {
		return nil, fmt.Errorf("an evidence log is required")
	}
	if now == nil {
		now = time.Now
	}
	css, err := assets.ReadFile("static/console.css")
	if err != nil {
		return nil, err
	}
	s := &Server{cache: &cache{cfg: cfg, now: now}, tmpl: map[string]*template.Template{}, css: css, hosts: map[string]bool{}}
	// DNS rebinding: a page elsewhere can point its own name at 127.0.0.1.
	// The browser then sends that name as Host; only loopback names pass.
	port := fmt.Sprint(listen.Port())
	for _, h := range []string{listen.Addr().String(), "localhost", "127.0.0.1", "::1"} {
		s.hosts[net.JoinHostPort(h, port)] = true
	}
	funcs := template.FuncMap{
		"ts": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04:05Z")
		},
		"short": func(h string) string {
			if len(h) > 16 {
				return h[:16]
			}
			return h
		},
		"serious": func(sev finding.Severity) bool {
			return sev == finding.SeverityCritical || sev == finding.SeverityHigh
		},
		// spread: a planted token got past the task that was given it.
		"spread": func(verdict string) bool {
			return verdict == correlate.CanaryAllowed || verdict == correlate.CanaryDelivered
		},
		"views": func() []View { return Views },
		"teams": Teams,
	}
	for _, v := range Views {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+v.Template)
		if err != nil {
			return nil, err
		}
		s.tmpl[v.Path] = t
	}
	t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/error.html")
	if err != nil {
		return nil, err
	}
	s.tmpl["error"] = t
	return s, nil
}

func (s *Server) headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// ServeHTTP answers GET and HEAD for the views and the stylesheet, to a
// loopback Host only.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.headers(w)
	if !s.hosts[strings.ToLower(r.Host)] {
		http.Error(w, "misdirected request: this console answers to its loopback address only", http.StatusMisdirectedRequest)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "the console only reads", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "the console takes no query", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/static/console.css" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		if r.Method != http.MethodHead {
			w.Write(s.css)
		}
		return
	}
	t, ok := s.tmpl[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	snap, err := s.cache.get()
	status, body, err := s.render(t, r.URL.Path, snap, err)
	if err != nil {
		http.Error(w, "the page could not be rendered", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

// render executes a view's template over a snapshot, or the error page if
// the snapshot could not be built.
func (s *Server) render(t *template.Template, path string, snap *Snapshot, built error) (int, []byte, error) {
	page := struct {
		Path  string
		Title string
		S     *Snapshot
		Err   string
	}{Path: path, S: snap}
	for _, v := range Views {
		if v.Path == path {
			page.Title = v.Title
		}
	}
	status := http.StatusOK
	if built != nil {
		// A log that does not verify is the most important thing to show.
		t, status, page.Err, page.S = s.tmpl["error"], http.StatusInternalServerError, built.Error(), nil
	}
	var b bytes.Buffer
	if err := t.Execute(&b, page); err != nil {
		return 0, nil, err
	}
	return status, b.Bytes(), nil
}
