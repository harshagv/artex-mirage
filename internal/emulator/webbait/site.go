// Package webbait is a small billing site with the mistakes attackers look
// for: a settings file and a git repository left where the web server serves
// them, and behind a login a page that fetches any URL it is given.
//
// The passwords in them are made for this installation and lead to the other
// emulators. The PHP is text: nothing here runs, reads a file or fetches
// anything. A URL given to the page is recorded. If it is a cloud's metadata
// service, the metadata emulator's answer is shown; any other gives an error.
//
// It serves nothing itself: httppot asks it for pages.
package webbait

import (
	"errors"
	"fmt"
	"html"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Ports are where the other emulators are, for the settings file to name.
// An empty one is off.
type Ports struct{ SSH, MySQL, SMTP, Redis, Docker, Kubernetes, Metadata string }

// Config configures the site.
type Config struct {
	Hostname string
	Identity *Identity // required
	Ports    Ports
	// Metadata answers a read of the cloud's metadata service, and says what
	// was asked for. Nil if there is none.
	Metadata func(path string) (status int, body string, about map[string]string)
}

// Site is the site's files and pages.
type Site struct {
	cfg   Config
	now   func() time.Time
	files map[string]file // by path, from "/"
	dirs  map[string]bool // those listed, without a slash at the end
}

type file struct {
	body, kind string
	at         time.Time
	holds      string // the planted credentials in it
}

// New builds the site.
func New(cfg Config) (*Site, error) {
	if cfg.Identity == nil {
		return nil, errors.New("webbait: Config.Identity is required")
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "srv-prod-01"
	}
	s := &Site{cfg: cfg, now: time.Now, files: map[string]file{}, dirs: map[string]bool{}}
	commits := s.commits()
	last := commits[len(commits)-1]
	for name, text := range last.files {
		if !strings.HasSuffix(name, ".php") { // those are pages
			s.add("/"+name, text, text, last.at)
		}
	}
	env := s.dotenv()
	s.add("/.env", env, env, commits[1].at.Add(9*time.Minute))
	remote := "https://" + gitUser + ":" + cfg.Identity.Planted()["web/git-config"] + "@git.prod.internal/platform/billing-web.git"
	r := newRepository("Platform Team <platform@prod.internal>", remote, commits)
	for name, b := range r.files {
		s.add("/.git/"+name, string(b), string(b)+r.plain[name], r.when[name])
	}
	for _, d := range []string{"branches", "refs/tags", "objects/info", "objects/pack"} { // empty, as git leaves them
		s.dirs["/.git/"+d] = true
	}
	return s, nil
}

// add puts a file in the site. What it reads as may differ from its bytes.
func (s *Site) add(p, body, reads string, at time.Time) {
	f := file{body: body, at: at}
	if path.Ext(p) == ".md" {
		f.kind = "text/markdown"
	}
	var names []string
	for name, secret := range s.cfg.Identity.Planted() {
		if strings.Contains(reads, secret) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	f.holds = strings.Join(names, ",")
	s.files[p] = f
	for d := path.Dir(p); d != "/"; d = path.Dir(d) {
		s.dirs[d] = true
	}
}

// Answer is the page for a request, or nil for one the site does not have.
func (s *Site) Answer(v httppot.Visit) *httppot.Page {
	if v.Path != "/" && v.Dir {
		if s.dirs[v.Path] {
			return s.static(v, file{body: s.listing(v), kind: "text/html;charset=UTF-8"})
		}
		return nil // Apache has no file by a name with a slash after it
	}
	switch v.Path {
	case "/", "/index.php":
		return s.php(302, "", "Location: login.php")
	case "/login.php":
		return s.login(v)
	case "/admin.php":
		if !s.loggedIn(v) {
			return s.php(302, "", append(s.session(v), "Location: login.php")...)
		}
		return s.php(200, adminPage(true), noCache...)
	case "/webhook.php":
		if !s.loggedIn(v) {
			return s.php(302, "", append(s.session(v), "Location: login.php")...)
		}
		return s.webhook(v)
	case "/config.php": // it only defines things
		return s.php(200, "")
	case "/login.html.php":
		return s.php(200, loginPage(""))
	case "/admin.html.php": // these two show nothing without what they are given
		return s.php(200, adminPage(false))
	case "/webhook.html.php":
		return s.php(200, webhookPage("", ""))
	}
	if f, ok := s.files[v.Path]; ok {
		return s.static(v, f)
	}
	if s.dirs[v.Path] {
		return &httppot.Page{Status: 301, Location: "http://" + v.Host + v.Path + "/"}
	}
	return nil
}

// static is a file as Apache serves one.
func (s *Site) static(v httppot.Visit, f file) *httppot.Page {
	switch v.Method {
	case "GET", "HEAD":
	case "OPTIONS":
		return &httppot.Page{Status: 200, Header: []string{"Allow: GET,POST,OPTIONS,HEAD"}}
	default:
		return &httppot.Page{Status: 405}
	}
	p := &httppot.Page{Status: 200, Body: f.body, Type: f.kind, Compressible: strings.HasPrefix(f.kind, "text/html")}
	if v.Method == "GET" { // a HEAD is told of the file, not given it
		p.Gave = f.holds
	}
	if !f.at.IsZero() {
		p.Header = []string{
			"Last-Modified: " + f.at.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"),
			`ETag: "` + strconv.FormatInt(int64(len(f.body)), 16) + "-" + strconv.FormatInt(f.at.UnixMicro(), 16) + `"`,
			"Accept-Ranges: bytes",
		}
	}
	return p
}

// php is a page as PHP's Apache module sends one.
func (s *Site) php(status int, body string, header ...string) *httppot.Page {
	return &httppot.Page{Status: status, Body: body, Header: header, Type: "text/html; charset=UTF-8", Compressible: true, Own: true}
}

var noCache = []string{"Expires: Thu, 19 Nov 1981 08:52:00 GMT", "Cache-Control: no-store, no-cache, must-revalidate", "Pragma: no-cache"}

func cookie(id string) string { return "Set-Cookie: PHPSESSID=" + id + "; path=/" }

// session is a page's headers: session_start gives an id to who has none.
func (s *Site) session(v httppot.Visit) []string {
	if sessionID(v.Cookie) == "" {
		return append([]string{cookie(s.cfg.Identity.session(s.now(), false))}, noCache...)
	}
	return slices.Clone(noCache)
}

func sessionID(cookies string) string {
	for _, c := range strings.Split(cookies, ";") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(c), "PHPSESSID="); ok {
			return v
		}
	}
	return ""
}

func (s *Site) loggedIn(v httppot.Visit) bool {
	return s.cfg.Identity.loggedIn(sessionID(v.Cookie), s.now())
}

// form is a POST's fields. PHP reads no other kind of body into them.
func form(v httppot.Visit) url.Values {
	if v.Method != "POST" || !strings.HasPrefix(strings.ToLower(v.ContentType), "application/x-www-form-urlencoded") {
		return nil
	}
	f, _ := url.ParseQuery(v.Body) // what can be read of it, as PHP does
	return f
}

func (s *Site) login(v httppot.Visit) *httppot.Page {
	if v.Method != "POST" {
		return s.php(200, loginPage(""), s.session(v)...)
	}
	f := form(v)
	user, pass := f.Get("email"), f.Get("password")
	ok := user == AdminUser && pass == s.cfg.Identity.Planted()["web/env-admin"]
	var records []httppot.Record
	if f.Has("email") || f.Has("password") {
		records = []httppot.Record{{Kind: event.KindAuthAttempt, Detail: map[string]string{
			"method": "password", "scheme": "http-form", "path": v.Path, "user": user, "password": pass, "accepted": strconv.FormatBool(ok),
		}}}
	}
	var p *httppot.Page
	if ok {
		p = s.php(302, "", append(append([]string{cookie(s.cfg.Identity.session(s.now(), true))}, noCache...), "Location: admin.php")...)
	} else {
		p = s.php(200, loginPage("Invalid email or password."), s.session(v)...)
	}
	p.Records = records
	return p
}

func (s *Site) webhook(v httppot.Visit) *httppot.Page {
	target := form(v).Get("url")
	if target == "" {
		return s.php(200, webhookPage("", ""), noCache...)
	}
	result, reason, about := s.fetch(target, v.Port)
	d := map[string]string{"reason": reason, "target": target}
	for k, x := range about {
		d[k] = x
	}
	p := s.php(200, webhookPage(target, result), noCache...)
	p.Records = []httppot.Record{{Kind: event.KindRequestDenied, Detail: d}}
	return p
}

// metadataAddr is the address every cloud has its metadata service at. It is
// never connected to: a URL that names it is answered from memory.
var metadataAddr = netip.MustParseAddr("169.254.169.254")

// fetch is what curl would say of a URL, had it been let out. It is not run,
// and nothing is resolved or dialled.
func (s *Site) fetch(target, own string) (result, reason string, about map[string]string) {
	reason = "http_ssrf"
	if !strings.Contains(target, "://") {
		target = "http://" + target // curl's guess
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" && u.Scheme != "file" {
		return "cURL error 3: URL using bad/illegal format or missing URL", reason, nil
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Sprintf("cURL error 1: Protocol %q not supported or disabled in libcurl", u.Scheme), reason, nil
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	a, ok := address(u.Hostname())
	if strings.EqualFold(u.Hostname(), s.cfg.Hostname) {
		a, ok = netip.AddrFrom4([4]byte{127, 0, 1, 1}), true // as Ubuntu's /etc/hosts has it
	}
	at := s.cfg.Ports
	metadata := a == metadataAddr || a.IsLoopback() && port == at.Metadata
	if metadata {
		reason = "http_ssrf_metadata"
	}
	switch {
	case !ok:
		return "cURL error 6: Could not resolve host: " + u.Hostname(), reason, nil
	case metadata && s.cfg.Metadata != nil && u.Scheme == "http" && (port == "80" || port == at.Metadata):
		status, body, about := s.cfg.Metadata(or(u.Path, "/"))
		return "HTTP " + strconv.Itoa(status) + "\n\n" + body, reason, about
	case (a.IsLoopback() || metadata) && u.Scheme == "https":
		switch port {
		case at.Kubernetes:
			return "cURL error 60: SSL certificate problem: unable to get local issuer certificate", reason, nil
		case at.SSH, at.MySQL, at.SMTP, at.Redis, at.Docker, at.Metadata, own, "80":
			return "cURL error 35: error:0A00010B:SSL routines::wrong version number", reason, nil
		}
	case a.IsLoopback():
		// The host's own services, for whoever scans it from here.
		switch port {
		case at.SSH, at.MySQL, at.SMTP:
			return "cURL error 1: Received HTTP/0.9 when not allowed", reason, nil
		case at.Redis:
			return "cURL error 52: Empty reply from server", reason, nil
		case at.Docker:
			return "HTTP 404\n\n{\"message\":\"page not found\"}\n", reason, nil
		case at.Kubernetes:
			return "HTTP 400\n\nClient sent an HTTP request to an HTTPS server.\n", reason, nil
		case own:
			return "cURL error 28: Operation timed out after 5001 milliseconds with 0 bytes received", reason, nil
		}
	}
	return "cURL error 7: Failed to connect to " + u.Hostname() + " port " + port + " after 0 ms: Connection refused", reason, nil
}

// address reads a host as curl reads one, which is how filters are got past:
// 2852039166, 0xa9fea9fe, 0251.0376.0251.0376 and ::ffff:a9fe:a9fe are all
// 169.254.169.254.
func address(host string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), true
	}
	if host == "localhost" {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1}), true
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var ip uint64
	for i, p := range parts {
		if strings.Contains(p, "_") {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(p, 0, 32) // decimal, 0x and 0, as inet_aton
		last := i == len(parts)-1
		if err != nil || !last && n > 255 || last && n >= 1<<(8*(4-i)) {
			return netip.Addr{}, false
		}
		if last {
			ip |= n
		} else {
			ip |= n << (8 * (3 - i))
		}
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}

// --- pages ----------------------------------------------------------------------

// escape is PHP's htmlspecialchars.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#039;").Replace

func loginPage(problem string) string {
	if problem != "" {
		problem = `<p class="error">` + problem + `</p>`
	}
	return strings.Replace(loginView, `<?php if ($error): ?><p class="error"><?= $error ?></p><?php endif ?>`+"\n", problem, 1)
}

func webhookPage(target, result string) string {
	if result != "" {
		result = "<pre>" + escape(result) + "</pre>"
	}
	return strings.NewReplacer(`<?= htmlspecialchars($url) ?>`, escape(target),
		`<?php if ($result !== null): ?><pre><?= htmlspecialchars($result) ?></pre><?php endif ?>`+"\n", result).Replace(webhookView)
}

func adminPage(full bool) string {
	head, rest, _ := strings.Cut(adminView, "<?php foreach ($rows as $r): ?>\n")
	_, tail, _ := strings.Cut(rest, "<?php endforeach ?>\n")
	rows := ""
	for _, r := range [][4]string{
		{"INV-20418", "Halden Freight", "18240.00", "open"}, {"INV-20417", "Orchard &amp; Pike", "3115.50", "paid"},
		{"INV-20416", "Mirelle Optics", "920.00", "paid"}, {"INV-20415", "Halden Freight", "17980.00", "paid"}, {"INV-20414", "Tarn Valley Foods", "6402.75", "overdue"},
	} {
		rows += "<tr><td>" + r[0] + "</td><td>" + r[1] + "</td><td>" + r[2] + "</td><td>" + r[3] + "</td></tr>\n"
	}
	if !full {
		rows = ""
	}
	return head + rows + tail
}

// listing is a directory without an index page, as Ubuntu's Apache shows it.
func (s *Site) listing(v httppot.Visit) string {
	type entry struct {
		name, icon, alt, size string
		at                    time.Time
	}
	var all []entry
	for p, f := range s.files {
		if path.Dir(p) == v.Path {
			all = append(all, entry{path.Base(p), "unknown", "[   ]", fileSize(len(f.body)), f.at})
		}
	}
	width := len("Parent Directory")
	for d := range s.dirs {
		if path.Dir(d) == v.Path {
			var at time.Time // its newest file's; an empty one's is the repository's
			for p, f := range s.files {
				if (strings.HasPrefix(p, d+"/") || p == "/.git/HEAD" && at.IsZero()) && f.at.After(at) {
					at = f.at
				}
			}
			all = append(all, entry{path.Base(d) + "/", "folder", "[DIR]", "  - ", at})
		}
	}
	slices.SortFunc(all, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	for _, e := range all {
		width = max(width, len(e.name))
	}
	title := html.EscapeString(v.Path)
	parent := strings.TrimSuffix(path.Dir(v.Path), "/") + "/"
	var b strings.Builder
	b.WriteString("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  <title>Index of " + title + "</title>\n </head>\n <body>\n<h1>Index of " + title + "</h1>\n" +
		"  <table>\n   <tr><th valign=\"top\"><img src=\"/icons/blank.gif\" alt=\"[ICO]\"></th><th><a href=\"?C=N;O=D\">Name</a></th><th><a href=\"?C=M;O=A\">Last modified</a></th><th><a href=\"?C=S;O=A\">Size</a></th><th><a href=\"?C=D;O=A\">Description</a></th></tr>\n" +
		"   <tr><th colspan=\"5\"><hr></th></tr>\n")
	fmt.Fprintf(&b, "<tr><td valign=\"top\"><img src=\"/icons/back.gif\" alt=\"[PARENTDIR]\"></td><td><a href=\"%s\">Parent Directory</a>%s</td><td>&nbsp;</td><td align=\"right\">  - </td><td>&nbsp;</td></tr>\n",
		parent, strings.Repeat(" ", width-len("Parent Directory")+7))
	for _, e := range all {
		fmt.Fprintf(&b, "<tr><td valign=\"top\"><img src=\"/icons/%s.gif\" alt=\"%s\"></td><td><a href=\"%s\">%s</a>%s</td><td align=\"right\">%s  </td><td align=\"right\">%s</td><td>&nbsp;</td></tr>\n",
			e.icon, e.alt, e.name, e.name, strings.Repeat(" ", width-len(e.name)+7), e.at.UTC().Format("2006-01-02 15:04"), e.size)
	}
	b.WriteString("   <tr><th colspan=\"5\"><hr></th></tr>\n</table>\n<address>" + httppot.ServerHeader + " Server at " + html.EscapeString(v.HostName) + " Port " + v.Port + "</address>\n</body></html>\n")
	return b.String()
}

// fileSize is APR's: four characters.
func fileSize(n int) string {
	if n < 973 {
		return fmt.Sprintf("%3d ", n)
	}
	k := float64(n) / 1024
	if k < 9.95 {
		return fmt.Sprintf("%.1fK", k)
	}
	return fmt.Sprintf("%3.0fK", k)
}
