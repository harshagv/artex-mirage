package sshpot

import (
	"fmt"
	"sort"
	"strings"
)

// synthetic holds the canned filesystem and command output the fake shell
// serves. Every value is invented. Nothing here is read from the host, and
// nothing here is executed -- the shell is a lookup table, not an interpreter.
//
// That is the whole safety design: there is no code path from attacker input
// to a process. See noexec_test.go, which fails the build if os/exec is ever
// imported anywhere in this module.
type synthetic struct {
	hostname string
	username string
}

const fakePasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:109:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:Deploy Account:/home/deploy:/bin/bash`

const fakeShadowDenied = `cat: /etc/shadow: Permission denied`

const fakeUname = `Linux %s 5.15.0-125-generic #135-Ubuntu SMP Fri Nov 8 14:12:01 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux`

const fakeProcs = `  PID TTY          TIME CMD
 1021 pts/0    00:00:00 bash
 1047 pts/0    00:00:00 ps`

const fakeHomeListing = `app.log
backup
deploy.sh
releases`

// prompt is what the shell writes before each line of input.
func (s synthetic) prompt() string {
	host := s.hostname
	if host == "" {
		host = "srv"
	}
	user := s.username
	if user == "" {
		user = "user"
	}
	dir := "~"
	if user == "root" {
		dir = "~"
	}
	return fmt.Sprintf("%s@%s:%s$ ", user, host, dir)
}

// respond returns the canned output for one command line, and whether the
// session should end.
//
// Unknown commands get the shell's own "command not found", which is both
// realistic and the honest answer: the emulator does not know that command.
// Guessing output for arbitrary input is how a honeypot gets fingerprinted.
func (s synthetic) respond(line string) (output string, quit bool) {
	cmd := strings.TrimSpace(line)
	if cmd == "" {
		return "", false
	}

	// Only the first word selects a response. Arguments are recorded as
	// evidence by the caller but do not change the canned output, except
	// where noted below.
	fields := strings.Fields(cmd)
	head := fields[0]

	switch head {
	case "exit", "logout", "quit":
		return "logout\n", true

	case "whoami":
		return s.user() + "\n", false

	case "id":
		if s.user() == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", false
		}
		return "uid=1000(" + s.user() + ") gid=1000(" + s.user() + ") groups=1000(" + s.user() + "),27(sudo)\n", false

	case "hostname":
		return s.host() + "\n", false

	case "uname":
		return fmt.Sprintf(fakeUname, s.host()) + "\n", false

	case "pwd":
		return s.home() + "\n", false

	case "ls", "dir":
		return fakeHomeListing + "\n", false

	case "ps":
		return fakeProcs + "\n", false

	case "cat":
		return s.cat(fields), false

	case "wget", "curl":
		// Recorded by the caller. The emulator does not fetch anything.
		return head + ": unable to resolve host address\n", false

	case "sudo":
		return s.user() + " is not in the sudoers file.  This incident will be reported.\n", false

	case "echo":
		if len(fields) > 1 {
			return strings.Join(fields[1:], " ") + "\n", false
		}
		return "\n", false

	case "uptime":
		return " 14:02:11 up 61 days,  3:17,  1 user,  load average: 0.08, 0.03, 0.01\n", false
	}

	return head + ": command not found\n", false
}

func (s synthetic) cat(fields []string) string {
	if len(fields) < 2 {
		return ""
	}
	switch fields[1] {
	case "/etc/passwd":
		return fakePasswd + "\n"
	case "/etc/shadow":
		return fakeShadowDenied + "\n"
	case "/etc/hostname":
		return s.host() + "\n"
	}
	return "cat: " + fields[1] + ": No such file or directory\n"
}

func (s synthetic) user() string {
	if s.username == "" {
		return "user"
	}
	return s.username
}

func (s synthetic) host() string {
	if s.hostname == "" {
		return "srv"
	}
	return s.hostname
}

func (s synthetic) home() string {
	if s.user() == "root" {
		return "/root"
	}
	return "/home/" + s.user()
}

// knownCommands is the set the shell answers. Exported for tests and for the
// research team, which needs to know the emulator's surface to tell a genuine
// coverage gap from an unimplemented command.
func knownCommands() []string {
	cmds := []string{
		"cat", "curl", "dir", "echo", "exit", "hostname", "id", "logout",
		"ls", "ps", "pwd", "quit", "sudo", "uname", "uptime", "wget", "whoami",
	}
	sort.Strings(cmds)
	return cmds
}
