package dockerpot

import (
	"fmt"
	"regexp"
	"strings"
)

// ref is an image reference, normalised as the engine does it.
type ref struct{ domain, path, tag, digest string }

const hub = "docker.io"

var (
	component = `[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*`
	refPath   = regexp.MustCompile(`^` + component + `(?:/` + component + `)*$`)
	refDomain = regexp.MustCompile(`^(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])(?:\.(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]))*(?::[0-9]+)?$`)
	refTag    = regexp.MustCompile(`^\w[\w.-]{0,127}$`)
	refDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	hexID     = regexp.MustCompile(`^[a-f0-9]{1,64}$`)
)

func parseRef(s string) (ref, error) {
	bad := errorf(400, "invalid reference format")
	if len(s) == 64 && hexID.MatchString(s) {
		return ref{}, errorf(400, "invalid repository name (%s), cannot specify 64-byte hexadecimal strings", s)
	}
	r := ref{domain: hub, path: s}
	if name, d, ok := strings.Cut(r.path, "@"); ok {
		if !refDigest.MatchString(d) {
			return ref{}, bad
		}
		r.path, r.digest = name, d
	}
	if i := strings.LastIndexByte(r.path, ':'); i >= 0 && !strings.Contains(r.path[i:], "/") {
		r.path, r.tag = r.path[:i], r.path[i+1:]
		if !refTag.MatchString(r.tag) {
			return ref{}, bad
		}
	}
	if d, rest, ok := strings.Cut(r.path, "/"); ok && (strings.ContainsAny(d, ".:") || d == "localhost" || strings.ToLower(d) != d) {
		if !refDomain.MatchString(d) {
			return ref{}, bad
		}
		r.domain, r.path = d, rest
	}
	if r.domain == "index."+hub {
		r.domain = hub
	}
	if r.domain == hub && !strings.Contains(r.path, "/") && r.path != "" {
		r.path = "library/" + r.path
	}
	if strings.ToLower(r.path) != r.path {
		return ref{}, errorf(400, "invalid reference format: repository name must be lowercase")
	}
	if !refPath.MatchString(r.path) || len(r.domain)+len(r.path) > 254 {
		return ref{}, bad
	}
	if r.tag == "" && r.digest == "" {
		r.tag = "latest"
	}
	return r, nil
}

// name is the repository as the engine shows it.
func (r ref) name() string {
	if r.domain != hub {
		return r.domain + "/" + r.path
	}
	return strings.TrimPrefix(r.path, "library/")
}

func (r ref) String() string {
	s := r.name()
	if r.tag != "" {
		s += ":" + r.tag
	}
	if r.digest != "" {
		s += "@" + r.digest
	}
	return s
}

// apiError is an error with the status the engine gives it.
type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return e.message }

func errorf(status int, format string, a ...any) *apiError {
	return &apiError{status, fmt.Sprintf(format, a...)}
}
