package dockerpot

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/harshagv/artex-mirage/internal/emulator/persona"
)

// box answers commands as if they ran in a container. It is a fixed table:
// nothing is executed, and no file is read.
type box struct {
	h    *host
	c    *container
	kind string // the image's shell: ash, bash or dash
	cwd  string
	// root is where the host's disk is mounted, "" if it is not.
	root string
	// onDisk: after chroot into that mount, paths are the host's. onHost:
	// after nsenter, its name is too.
	onDisk, onHost bool
}

// box is a copy of what commands need of a container, so that what goes on
// for long holds no lock. The world's mu is held.
func (c *container) box(h *host) box {
	now := *c
	b := box{h: h, c: &now, kind: c.image.shell, cwd: c.config.WorkingDir}
	if b.cwd == "" {
		b.cwd = "/"
	}
	for _, m := range c.mounts {
		if m.Type == "bind" && m.Source == "/" {
			b.root = m.Destination
		}
	}
	return b
}

var shells = []string{"sh", "ash", "bash", "dash", "zsh"}

// into follows chroot and nsenter, which only change where a command runs.
func (b box) into(argv []string) (box, []string) {
	for range 4 {
		if len(argv) == 0 {
			return b, argv
		}
		switch path.Base(argv[0]) {
		case "chroot":
			rest := argv[1:]
			for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
				rest = rest[1:]
			}
			if len(rest) == 0 {
				return b, argv
			}
			if dir := path.Join(b.cwd, rest[0]); path.IsAbs(rest[0]) && path.Clean(rest[0]) == b.root || dir == b.root {
				b.onDisk, b.kind, b.cwd = true, "bash", "/"
			}
			if argv = rest[1:]; len(argv) == 0 {
				argv = []string{"/bin/sh"}
			}
		case "nsenter":
			if b.c.host.PidMode != "host" {
				return b, argv
			}
			b.onDisk, b.onHost, b.kind, b.cwd = true, true, "bash", "/"
			rest := argv[1:]
			for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
				if o := rest[0]; (o == "-t" || o == "--target") && len(rest) > 1 {
					rest = rest[1:]
				} else if o == "--" {
					rest = rest[1:]
					break
				}
				rest = rest[1:]
			}
			if argv = rest; len(argv) == 0 {
				argv = []string{"/bin/sh"}
			}
		default:
			return b, argv
		}
	}
	return b, argv
}

// isShell reports whether argv is a shell that reads commands.
func isShell(argv []string) bool {
	_, argv = box{c: &container{host: &hostConfig{PidMode: "host"}}}.into(argv)
	if len(argv) == 0 || !slices.Contains(shells, path.Base(argv[0])) {
		return false
	}
	for _, a := range argv[1:] {
		if a != "-i" && a != "-l" && a != "-il" && a != "--login" && a != "-" && a != "--norc" {
			return false
		}
	}
	return true
}

// run answers one command. known is false for one with no answer in the
// table: a program that would still be running, or that said nothing.
func (b box) run(argv []string) (out string, code int, known bool) {
	b, argv = b.into(argv)
	if len(argv) > 2 && slices.Contains(shells, path.Base(argv[0])) && strings.HasPrefix(argv[1], "-") && strings.HasSuffix(argv[1], "c") {
		line := argv[2]
		if compound(line) {
			return "", 0, ends(line)
		}
		b, argv = b.into(strings.Fields(line))
	}
	if len(argv) == 0 {
		return "", 0, true
	}
	if slices.ContainsFunc(argv, compound) && path.Base(argv[0]) != "echo" {
		return "", 0, false
	}
	return b.command(argv)
}

var inQuotes = regexp.MustCompile(`"[^"]*"|'[^']*'`)

// ends reports whether a line of several commands would come to its end by
// itself: each is one that does. A loop, a miner, a server would not.
func ends(line string) bool {
	line = inQuotes.ReplaceAllString(line, "")
	for _, part := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(";|&\n", r) }) {
		f := strings.Fields(part)
		if len(f) == 0 {
			continue
		}
		if name := path.Base(f[0]); !slices.Contains(quiet, name) && !slices.Contains(answered, name) && !slices.Contains(shells, name) {
			return false
		}
	}
	return true
}

func compound(s string) bool { return strings.ContainsAny(s, "|&;<>$`(){}*\\\"'\n") }

func (b box) name() string {
	if b.onHost {
		return b.h.hostname
	}
	return b.c.config.Hostname
}

func (b box) user() string {
	if u, _, _ := strings.Cut(b.c.config.User, ":"); u != "" && u != "0" && !b.onHost {
		return u
	}
	return "root"
}

func (b box) command(argv []string) (out string, code int, known bool) {
	p := persona.Shell{Username: b.user(), Hostname: b.name()}
	arg := ""
	for _, a := range argv[1:] {
		if !strings.HasPrefix(a, "-") {
			arg = a
			break
		}
	}
	name := path.Base(argv[0])
	switch name {
	case "id":
		if b.user() == "root" && b.kind == "ash" && !b.onDisk {
			return "uid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)\n", 0, true
		}
		out, _ = p.Respond("id")
		return out, 0, true
	case "whoami", "hostname", "uptime":
		out, _ = p.Respond(name)
		return out, 0, true
	case "exit":
		code, _ = strconv.Atoi(arg)
		return "", code & 0xff, true
	case "false":
		return "", 1, true
	case "uname":
		if len(argv) == 1 {
			return "Linux\n", 0, true
		}
		out, _ = p.Respond("uname")
		return out, 0, true
	case "echo":
		return strings.Trim(strings.Join(argv[1:], " "), `"'`) + "\n", 0, true
	case "pwd":
		return b.cwd + "\n", 0, true
	case "env", "printenv":
		return strings.Join(append(slices.Clone(b.c.config.Env), "HOSTNAME="+b.c.config.Hostname, "HOME=/root"), "\n") + "\n", 0, true
	case "ps":
		if b.c.host.PidMode == "host" {
			return "PID   USER     TIME  COMMAND\n    1 root      1:52 /sbin/init\n  643 root      0:09 /lib/systemd/systemd-journald\n 1012 root     14:20 /usr/bin/containerd\n 1187 root     21:43 /usr/bin/dockerd -H fd:// -H tcp://" + b.h.listen + "\n", 0, true
		}
		return "PID   USER     TIME  COMMAND\n    1 root      0:00 " + strings.TrimSpace(b.c.path+" "+strings.Join(b.c.args, " ")) + "\n", 0, true
	case "ls", "dir":
		names, ok := b.list(arg)
		if !ok {
			return "ls: " + arg + ": No such file or directory\n", 1, true
		}
		if len(names) == 0 {
			return "", 0, true
		}
		return strings.Join(names, "\n") + "\n", 0, true
	case "cat":
		if arg == "" {
			return "", 0, true
		}
		for _, name := range argv[1:] {
			if strings.HasPrefix(name, "-") {
				continue
			}
			text, problem := b.file(name)
			if problem != "" {
				text, code = "cat: can't open '"+name+"': "+problem+"\n", 1
			}
			if out += text; len(out) > maxLogBytes {
				break
			}
		}
		return out, code, true
	case "wget":
		if b.kind != "ash" && !b.onDisk || arg == "" {
			break
		}
		host := strings.TrimPrefix(strings.TrimPrefix(arg, "http://"), "https://")
		host, _, _ = strings.Cut(host, "/")
		host, _, _ = strings.Cut(host, ":")
		if b.onDisk {
			return "wget: unable to resolve host address '" + host + "'\n", 4, true
		}
		return "wget: bad address '" + host + "'\n", 1, true
	}
	if slices.Contains(quiet, name) {
		return "", 0, true
	}
	return "", 0, false
}

// answered are commands that end, besides the quiet ones.
var answered = strings.Fields("id whoami hostname uptime uname echo pwd env printenv ps ls dir cat wget curl exit false chroot nsenter cd printf base64 head")

// quiet are commands that say nothing when they work.
var quiet = strings.Fields("apk apt apt-get yum dnf mount umount mkdir touch chmod chown rm cp mv ln export set unset kill crontab useradd usermod passwd sync clear alias source . true systemctl service iptables sysctl modprobe insmod tar gzip unzip dd sed grep find test")

// missing is what a shell says of a command it does not have, or nothing.
func (b box) missing(argv0 string) (string, int) {
	if slices.Contains(quiet, path.Base(argv0)) {
		return "", 0
	}
	switch b.kind {
	case "bash":
		return "bash: " + argv0 + ": command not found\n", 127
	case "dash":
		return "sh: 1: " + argv0 + ": not found\n", 127
	}
	return "/bin/sh: " + argv0 + ": not found\n", 127
}

func (b box) prompt() string {
	if b.kind == "ash" {
		return b.cwd + " # "
	}
	return "root@" + b.name() + ":" + b.cwd + "# "
}

// where resolves a path to one in the container or one on the host's disk.
func (b box) where(p string) (full string, onHost bool) {
	if !path.IsAbs(p) {
		p = path.Join(b.cwd, p)
	}
	p = path.Clean(p)
	if b.onDisk {
		return p, true
	}
	if b.root != "" && (p == b.root || strings.HasPrefix(p, b.root+"/")) {
		return path.Clean("/" + strings.TrimPrefix(p, b.root)), true
	}
	return p, false
}

// file is the content of one of the few files there are.
func (b box) file(name string) (text, problem string) {
	p, onHost := b.where(name)
	if onHost {
		host := persona.Shell{Username: "root", Hostname: b.h.hostname}
		switch p {
		case "/etc/passwd", "/etc/hostname":
			text, _ = host.Respond("cat " + p)
			return text, ""
		case "/etc/shadow":
			return "", "Permission denied"
		}
		if _, ok := hostDirs[p]; ok {
			return "", "Is a directory"
		}
		return "", "No such file or directory"
	}
	switch p {
	case "/etc/hostname":
		return b.c.config.Hostname + "\n", ""
	case "/etc/passwd":
		sh := "/bin/bash"
		if b.kind == "ash" {
			sh = "/bin/ash"
		}
		return "root:x:0:0:root:/root:" + sh + "\nbin:x:1:1:bin:/bin:/sbin/nologin\ndaemon:x:2:2:daemon:/sbin:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n", ""
	case "/etc/shadow":
		return "root:*::0:::::\nbin:!::0:::::\ndaemon:!::0:::::\nnobody:!::0:::::\n", ""
	case "/proc/1/cgroup", "/proc/self/cgroup":
		return "0::/\n", ""
	case "/.dockerenv":
		return "", ""
	case "/etc/os-release":
		if b.kind == "ash" {
			return "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME=\"Alpine Linux v3.19\"\nHOME_URL=\"https://alpinelinux.org/\"\nBUG_REPORT_URL=\"https://gitlab.alpinelinux.org/alpine/aports/-/issues\"\n", ""
		}
	}
	if _, ok := b.list(p); ok {
		return "", "Is a directory"
	}
	return "", "No such file or directory"
}

var (
	hostDirs = map[string][]string{
		"/":     strings.Fields("bin boot dev etc home lib lib32 lib64 libx32 lost+found media mnt opt proc root run sbin snap srv sys tmp usr var"),
		"/root": nil, "/tmp": nil, "/home": {"deploy"}, "/opt": {"containerd"}, "/srv": {"gitlab-runner"}, "/mnt": nil, "/etc": strings.Fields("cron.d crontab docker hostname hosts kubernetes passwd resolv.conf shadow ssh sudoers systemd"),
		"/root/.ssh": nil, "/etc/cron.d": {"e2scrub_all"}, "/var": strings.Fields("backups cache lib local lock log mail opt run snap spool tmp"), "/var/spool/cron": {"crontabs"}, "/var/spool/cron/crontabs": nil, "/usr": strings.Fields("bin games include lib local sbin share src"),
	}
	boxDirs = map[string][]string{
		"/":     strings.Fields("bin dev etc home lib media mnt opt proc root run sbin srv sys tmp usr var"),
		"/root": nil, "/tmp": nil, "/home": nil, "/opt": nil, "/srv": nil, "/mnt": nil, "/media": nil, "/run": nil, "/etc": strings.Fields("group hostname hosts os-release passwd resolv.conf shadow"),
		"/var": strings.Fields("cache lib local log mail opt run spool tmp"), "/usr": strings.Fields("bin lib local sbin share"), "/bin": {"sh"}, "/usr/bin": {"env"}, "/usr/local": strings.Fields("bin lib share"), "/usr/local/bin": nil, "/dev": strings.Fields("fd full null ptmx pts random shm stderr stdin stdout tty urandom zero"),
	}
)

func (b box) list(name string) ([]string, bool) {
	p, onHost := b.where(name)
	if onHost {
		names, ok := hostDirs[p]
		return names, ok
	}
	names, ok := boxDirs[p]
	if p == "/" {
		names = slices.Clone(names)
		for _, m := range b.c.mounts {
			if top := strings.Split(m.Destination, "/")[1]; !slices.Contains(names, top) {
				names = append(names, top)
			}
		}
		slices.Sort(names)
	}
	if !ok {
		for _, m := range b.c.mounts {
			if p == m.Destination || strings.HasPrefix(m.Destination, p+"/") {
				return nil, true
			}
		}
	}
	return names, ok
}

// cd changes directory, or says why not.
func (b *box) cd(dir string) (string, int) {
	if dir == "" || dir == "~" {
		dir = "/root"
	}
	if _, ok := b.list(dir); !ok {
		if b.kind == "bash" {
			return fmt.Sprintf("bash: cd: %s: No such file or directory\n", dir), 1
		}
		return fmt.Sprintf("/bin/sh: cd: can't cd to %s: No such file or directory\n", dir), 2
	}
	if !path.IsAbs(dir) {
		dir = path.Join(b.cwd, dir)
	}
	b.cwd = path.Clean(dir)
	return "", 0
}
