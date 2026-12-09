// Package persona is the one host every emulator pretends to be: its shell,
// its users, its files. Sharing it matters for realism -- an attacker who
// logs in over SSH and then over Telnet must land on the same machine, or the
// difference is the fingerprint.
//
// Every value is invented. Nothing here is read from the host, and nothing
// here is executed: the shell is a lookup table, not an interpreter.
package persona

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Shell holds the canned filesystem and command output the fake shell
// serves, for one logged-in user.
//
// That is the whole safety design: there is no code path from attacker input
// to a process. See sshpot's noexec_test.go, which fails the build if os/exec
// is ever imported anywhere in this module.
type Shell struct {
	Hostname string
	Username string
}

const fakePasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:109:65534::/run/sshd:/usr/sbin/nologin
ftp:x:110:116:ftp daemon,,,:/srv/ftp:/usr/sbin/nologin
postfix:x:111:117::/var/spool/postfix:/usr/sbin/nologin
redis:x:112:118::/var/lib/redis:/usr/sbin/nologin
mysql:x:113:119:MySQL Server,,,:/nonexistent:/bin/false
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

// LocalUsers are the account names in the persona's /etc/passwd, in order,
// for services that answer whether a user exists (SMTP's VRFY and RCPT). A
// test holds them to what the shell's cat /etc/passwd prints.
func LocalUsers() []string {
	var out []string
	for _, line := range strings.Split(fakePasswd, "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok {
			out = append(out, name)
		}
	}
	return out
}

// Entry is one item in the user's home directory, for services that list
// files (FTP) rather than run ls. HomeEntries and the shell's ls answer
// agree; a test holds them to it.
type Entry struct {
	Name    string
	Dir     bool
	Size    int64
	ModTime time.Time
	// Content is what a download of the file returns. Empty for a directory.
	Content string
}

const fakeAppLog = `2026-11-08T14:12:01Z INFO  release 2026.11.2 deployed
2026-11-08T14:12:03Z INFO  health check passed
2026-11-09T02:00:00Z INFO  nightly backup complete
`

const fakeDeploySh = `#!/bin/bash
set -euo pipefail
cd /home/deploy/releases
tar -xzf "$1"
systemctl restart app
`

// HomeEntries is the home directory, in ls order.
func HomeEntries() []Entry {
	at := time.Date(2026, 11, 8, 14, 12, 0, 0, time.UTC)
	return []Entry{
		{Name: "app.log", Size: int64(len(fakeAppLog)), ModTime: at.Add(11*time.Hour + 48*time.Minute), Content: fakeAppLog},
		{Name: "backup", Dir: true, Size: 4096, ModTime: at},
		{Name: "deploy.sh", Size: int64(len(fakeDeploySh)), ModTime: at.Add(-30 * 24 * time.Hour), Content: fakeDeploySh},
		{Name: "releases", Dir: true, Size: 4096, ModTime: at},
	}
}

// Prompt is what the shell writes before each line of input.
func (s Shell) Prompt() string {
	host := s.Hostname
	if host == "" {
		host = "srv"
	}
	user := s.Username
	if user == "" {
		user = "user"
	}
	dir := "~"
	if user == "root" {
		dir = "~"
	}
	return fmt.Sprintf("%s@%s:%s$ ", user, host, dir)
}

// Respond returns the canned output for one command line, and whether the
// session should end.
//
// Unknown commands get the shell's own "command not found", which is both
// realistic and the honest answer: the emulator does not know that command.
// Guessing output for arbitrary input is how a honeypot gets fingerprinted.
func (s Shell) Respond(line string) (output string, quit bool) {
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

func (s Shell) cat(fields []string) string {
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

func (s Shell) user() string {
	if s.Username == "" {
		return "user"
	}
	return s.Username
}

func (s Shell) host() string {
	if s.Hostname == "" {
		return "srv"
	}
	return s.Hostname
}

func (s Shell) home() string {
	if s.user() == "root" {
		return "/root"
	}
	return "/home/" + s.user()
}

// KnownCommands is the set the shell answers. Exported for tests and for the
// research team, which needs to know the emulator's surface to tell a genuine
// coverage gap from an unimplemented command.
func KnownCommands() []string {
	cmds := []string{
		"cat", "curl", "dir", "echo", "exit", "hostname", "id", "logout",
		"ls", "ps", "pwd", "quit", "sudo", "uname", "uptime", "wget", "whoami",
	}
	sort.Strings(cmds)
	return cmds
}
