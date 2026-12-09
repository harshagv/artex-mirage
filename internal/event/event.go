// Package event defines the observation model shared by every emulator.
//
// An emulator never interprets what it sees. It records what an interacting
// party sent and what the emulator chose to answer, and nothing else. Keeping
// the model free of verdicts is deliberate: classification belongs to the
// research team reading the evidence, and a field named "malicious" would
// invite an emulator to start deciding.
package event

import "time"

// Kind identifies what was observed. Values are stable strings because they
// are written to the evidence log and read back by other tools.
type Kind string

const (
	KindSessionOpen   Kind = "session.open"
	KindAuthAttempt   Kind = "auth.attempt"
	KindSessionShell  Kind = "session.shell"
	KindSessionExec   Kind = "session.exec"
	KindSessionInput  Kind = "session.input"
	KindSessionClose  Kind = "session.close"
	KindProtocolError Kind = "protocol.error"
	KindRequestDenied Kind = "request.denied"
	// KindFileUpload is a file a client sent: its name, size and hash. The
	// content itself is never kept.
	KindFileUpload Kind = "file.upload"

	// KindMailMessage is a mail message a client delivered (SMTP DATA or
	// BDAT): its envelope, a few headers, and its hash. It is never relayed.
	KindMailMessage Kind = "mail.message"
)

// Event is one observation. Detail carries protocol-specific fields; it is
// map[string]string rather than map[string]any so that the JSON encoding is
// deterministic, which the evidence hash chain depends on.
type Event struct {
	At         time.Time         `json:"at"`
	Kind       Kind              `json:"kind"`
	Service    string            `json:"service"`
	SessionID  string            `json:"session_id"`
	RemoteAddr string            `json:"remote_addr"`
	Detail     map[string]string `json:"detail,omitempty"`
}

// Sink receives events. Append must be safe for concurrent use: one emulator
// serves many connections at once.
//
// An error from Append is a recording failure, not a protocol failure. The
// caller decides what to do about it, but losing evidence silently is never
// an option: a honeypot that cannot record is not serving any purpose.
type Sink interface {
	Append(Event) error
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(Event) error

func (f SinkFunc) Append(e Event) error { return f(e) }
