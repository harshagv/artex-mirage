package sshpot

import "github.com/harshagv/artex-mirage/internal/emulator/persona"

// synthetic is the SSH emulator's view of the shared persona. The shell
// itself lives in internal/emulator/persona so every emulator presents the
// same host; this wrapper keeps the SSH side's names, and its tests, as they
// were.
type synthetic struct {
	hostname string
	username string
}

func (s synthetic) shell() persona.Shell {
	return persona.Shell{Hostname: s.hostname, Username: s.username}
}

// prompt is what the shell writes before each line of input.
func (s synthetic) prompt() string { return s.shell().Prompt() }

// respond returns the canned output for one command line, and whether the
// session should end.
func (s synthetic) respond(line string) (output string, quit bool) {
	return s.shell().Respond(line)
}

// knownCommands is the set the shell answers.
func knownCommands() []string { return persona.KnownCommands() }
