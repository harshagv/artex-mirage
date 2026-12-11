package mcp

import (
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Refused requests are logged, so that a caller trying the listener without
// a valid token leaves a trace: Demo 4 could not tell whether ARTEX's
// sandbox had tried it (docs/P9c-CATEGORY-B.md, part nine). The log is
// bounded, because anyone who can reach the port can make refusals: at
// most refusalBurst lines a window, and the count of the rest at the start
// of the next window that has a refusal.
const (
	refusalWindow = time.Minute
	refusalBurst  = 20
	// maxLoggedPath bounds the caller's path in the log. It is quoted by
	// the handler, so control characters cannot forge a line.
	maxLoggedPath = 128
)

// refusals rate-limits the log of refused requests.
type refusals struct {
	mu      sync.Mutex
	start   time.Time
	logged  int
	dropped int
}

// refused logs one refused request. It never logs the Authorization header,
// only whether there was one: a wrong token may be a real one mistyped.
func (s *Server) refused(r *http.Request) {
	now := s.now()
	l := &s.refusals
	l.mu.Lock()
	if l.start.IsZero() || now.Sub(l.start) >= refusalWindow || now.Before(l.start) {
		if l.dropped > 0 {
			s.cfg.Logger.Warn("mcp: refused requests not logged", "surface", s.cfg.Surface.String(), "count", l.dropped, "window", refusalWindow.String())
		}
		l.start, l.logged, l.dropped = now, 0, 0
	}
	if l.logged >= refusalBurst {
		l.dropped++
		l.mu.Unlock()
		return
	}
	l.logged++
	l.mu.Unlock()

	path := r.URL.Path
	if len(path) > maxLoggedPath {
		path = path[:maxLoggedPath] + "..."
	}
	s.cfg.Logger.Warn("mcp: refused a request without a valid token",
		slog.String("surface", s.cfg.Surface.String()),
		slog.String("remote", r.RemoteAddr),
		slog.String("method", truncate(r.Method, 16)),
		slog.String("path", path),
		slog.Bool("authorization", r.Header.Get("Authorization") != ""),
	)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
