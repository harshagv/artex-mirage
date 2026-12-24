// Command deceptiond runs the deception emulators and records what reaches
// them to a hash-chained evidence log.
//
// It is a honeypot. Run it only on a host and network where that is intended,
// and never point a real user or service at it: credentials offered to it are
// recorded verbatim.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/emulator/dockerpot"
	"github.com/harshagv/artex-mirage/internal/emulator/ftppot"
	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
	"github.com/harshagv/artex-mirage/internal/emulator/imdspot"
	"github.com/harshagv/artex-mirage/internal/emulator/k8spot"
	"github.com/harshagv/artex-mirage/internal/emulator/mysqlpot"
	"github.com/harshagv/artex-mirage/internal/emulator/redispot"
	"github.com/harshagv/artex-mirage/internal/emulator/smbpot"
	"github.com/harshagv/artex-mirage/internal/emulator/smtppot"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/emulator/telnetpot"
	"github.com/harshagv/artex-mirage/internal/emulator/webbait"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// tokenEnv is the only way to supply the MCP bearer token.
//
// Deliberately not a flag: command lines are world-readable through /proc and
// ps, so a --mcp-token would hand the token to every local account.
const tokenEnv = "MIRAGE_MCP_TOKEN"

// controlTokenEnv is the only way to supply the control listener's
// deployment token. It must differ from tokenEnv's: ARTEX holds the evidence
// token, and must not be able to open the control plane with it.
const controlTokenEnv = "MIRAGE_CONTROL_TOKEN"

// headExportInterval is how often the chain head is copied to the head file.
// Frequent enough that a rewrite has a narrow window, cheap enough to ignore.
const headExportInterval = 30 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "deceptiond:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		sshAddr     = flag.String("ssh-addr", "0.0.0.0:2222", "listen address for the SSH emulator")
		telnetAddr  = flag.String("telnet-addr", "", "listen address for the Telnet emulator (empty disables it), e.g. 0.0.0.0:2323")
		ftpAddr     = flag.String("ftp-addr", "", "listen address for the FTP emulator (empty disables it), e.g. 0.0.0.0:2121")
		ftpPasvAddr = flag.String("ftp-pasv-address", "", "IPv4 address FTP's PASV advertises, when clients reach the honeypot on a different address than it listens on")
		httpAddr    = flag.String("http-addr", "", "listen address for the HTTP emulator (empty disables it), e.g. 0.0.0.0:8080")
		httpBait    = flag.Bool("http-bait", false, "the HTTP emulator serves a small billing site with a settings file, a git repository and a login left exposed (by default, Ubuntu's default page); its planted passwords are generated once, kept in -state-dir, and let their holder in to the site, SSH, Telnet, FTP and MySQL emulators that run")
		smtpAddr    = flag.String("smtp-addr", "", "listen address for the SMTP emulator (empty disables it), e.g. 0.0.0.0:2525")
		smtpNoTLS   = flag.Bool("smtp-no-starttls", false, "do not offer STARTTLS (by default it is offered with a self-signed certificate kept in -state-dir, as Ubuntu's Postfix does)")
		redisAddr   = flag.String("redis-addr", "", "listen address for the Redis emulator (empty disables it), e.g. 0.0.0.0:6379")
		redisAuth   = flag.Bool("redis-requirepass", false, "behave as a Redis with requirepass set: every command waits for AUTH, which never succeeds (by default it is the exposed, password-less Redis the write-chain attacks expect)")
		mysqlAddr   = flag.String("mysql-addr", "", "listen address for the MySQL emulator (empty disables it), e.g. 0.0.0.0:3306; its TLS certificates and RSA key are generated once and kept in -state-dir")
		mysqlAccept = flag.Bool("mysql-accept-logins", false, "let every MySQL login in once its password is recorded, and answer queries from a canned read-only catalogue; nothing is executed (by default every login is denied)")
		smbAddr     = flag.String("smb-addr", "", "listen address for the SMB tripwire (empty disables it), e.g. 0.0.0.0:445; it negotiates as Samba 4.15 and refuses every session")
		k8sAddr     = flag.String("kubernetes-addr", "", "listen address for the Kubernetes API emulator (empty disables it), e.g. 0.0.0.0:6443; its certificates, keys and planted credentials are generated once and kept in -state-dir")
		k8sDeny     = flag.Bool("kubernetes-deny-anonymous", false, "the Kubernetes emulator does not bind system:anonymous to cluster-admin: an anonymous client gets what a stock kubeadm cluster gives it, and only a planted token gets in")
		dockerAddr  = flag.String("docker-addr", "", "listen address for the Docker Engine API emulator (empty disables it), e.g. 0.0.0.0:2375; no container ever runs; its planted credentials are generated once and kept in -state-dir")
		imdsAddr    = flag.String("metadata-addr", "", "listen address for the cloud metadata emulator, Amazon EC2's (empty disables it), e.g. 0.0.0.0:8169; never the link-local address of a real one, which is refused; its made-up keys are generated once and kept in -state-dir")
		imdsToken   = flag.Bool("metadata-require-token", false, "the metadata emulator answers as an instance set to IMDSv2 only: every read needs a session token (by default none is needed, which is what a simple SSRF relies on)")
		ftpPasvPort = flag.String("ftp-pasv-ports", "", "FTP passive port range, e.g. 30000-30009, so a firewall can publish exactly those (empty: any ephemeral port)")
		stateDir    = flag.String("state-dir", "/var/lib/deceptiond", "directory for the evidence log and host keys")
		evidenceDir = flag.String("evidence-dir", "", "directory for the evidence log alone (default: -state-dir); lets the log be shared, read only, without the host keys")
		hostname    = flag.String("hostname", "srv-prod-01", "hostname the synthetic shell presents")
		acceptAfter = flag.Int("accept-after", 3, "accept authentication after this many failed attempts (0 never accepts)")
		creds       = flag.String("accept-creds", "", "comma-separated user:password pairs accepted immediately")
		mcpAddr     = flag.String("mcp-addr", "", "listen address for the read-only MCP evidence listener, the one ARTEX reaches (empty disables it); the token comes from "+tokenEnv)
		mcpFence    = flag.String("mcp-fence", "on", "on, or off for the lab's prompt injection exercise only: the evidence listener then returns attacker-authored text without the nonce fence or the injection hint; needs -mcp-addr on a private IP literal")
		controlAddr = flag.String("control-addr", "", "listen address for the MCP control listener, which serves the finding lifecycle (empty disables it); needs -findings-path; the token comes from "+controlTokenEnv)
		headFile    = flag.String("head-file", "", "path to export the evidence chain head to (empty disables it); keep it off-host to detect a rewrite")
		findingsLog = flag.String("findings-path", "", "path to the finding log, served on -control-addr only (empty disables the finding tools)")
		verifyLog   = flag.String("verify", "", "verify an existing evidence log and exit")
		controlOnly = flag.Bool("control-only", false, "run the MCP control listener alone: no emulator, no evidence listener, the evidence log read only; takes only -control-addr, -evidence, -findings-path and -agents-file")
		evidenceIn  = flag.String("evidence", "", "with -control-only: the evidence log to read (never written)")
		checkHead   = flag.String("check-head", "", "with -verify: also check the log against this exported head")

		agentsFile  = flag.String("agents-file", "", "path to the per-agent credential registry; without it only the deployment token exists, and it carries the operator role alone")
		addAgent    = flag.String("add-agent", "", "mint a credential for this role (research|qa|remediation|operator), print it once, and exit; needs -agents-file")
		agentNote   = flag.String("agent-note", "", "with -add-agent: a note stored alongside the credential, e.g. which ARTEX agent holds it")
		listAgents  = flag.Bool("list-agents", false, "list the credential registry (no secrets) and exit; needs -agents-file")
		rotateAgent = flag.String("rotate-agent", "", "revoke this agent id and issue a replacement for the same role, then exit; needs -agents-file")
		revokeAgent = flag.String("revoke-agent", "", "revoke this agent id and exit; needs -agents-file")
		showGrants  = flag.Bool("show-grants", false, "print what each role is allowed to do, and whether this build enforces it, then exit")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// The grant table is printed from the binary rather than from a document,
	// so a reviewer reads the boundary that is actually compiled in.
	if *showGrants {
		for _, role := range teams.AllRoles {
			fmt.Print(capability.Describe(role))
		}
		return nil
	}

	// Credential administration runs without starting any listener, and each
	// mode exits. A registry is a set of authenticators: changing one while
	// serving traffic is not something to do by accident.
	if *addAgent != "" || *listAgents || *rotateAgent != "" || *revokeAgent != "" {
		return manageAgents(*agentsFile, *addAgent, *agentNote, *listAgents, *rotateAgent, *revokeAgent)
	}

	var set []string
	flag.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
	if *controlOnly {
		c := controlOnlyConfig{controlAddr: *controlAddr, evidencePath: *evidenceIn, findingsPath: *findingsLog, agentsFile: *agentsFile}
		if err := checkControlOnly(set, c); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runControlOnly(ctx, c, logger)
	}
	if *evidenceIn != "" {
		return errors.New("-evidence only applies with -control-only; the emulators write to -state-dir")
	}

	// Verification is a separate mode so an operator can check a log without
	// starting any listener.
	if *verifyLog != "" {
		n, err := evidence.VerifyFile(*verifyLog)
		if err != nil {
			return fmt.Errorf("evidence chain is broken after %d records: %w", n, err)
		}
		fmt.Printf("evidence OK: %d records, chain intact\n", n)
		if *checkHead != "" {
			if err := evidence.CheckHead(*verifyLog, *checkHead); err != nil {
				return fmt.Errorf("exported head disagrees with the log: %w", err)
			}
			fmt.Printf("exported head OK: %s matches the log\n", *checkHead)
		}
		if *findingsLog != "" {
			fn, err := finding.VerifyFile(*findingsLog)
			if err != nil {
				return fmt.Errorf("finding chain is broken after %d records: %w", fn, err)
			}
			fmt.Printf("findings OK: %d records, chain intact\n", fn)
		}
		return nil
	}
	if *checkHead != "" {
		return errors.New("-check-head only applies together with -verify")
	}

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	logDir := *stateDir
	if *evidenceDir != "" {
		if err := os.MkdirAll(*evidenceDir, 0o700); err != nil {
			return fmt.Errorf("create evidence dir: %w", err)
		}
		logDir = *evidenceDir
	}
	logPath := filepath.Join(logDir, "evidence.jsonl")
	store, err := evidence.Open(logPath)
	if err != nil {
		return err
	}
	defer store.Close()

	accepted, err := parseCreds(*creds)
	if err != nil {
		return err
	}

	// What the decoys plant, one recognises when it is used on another.
	if *httpBait && *httpAddr == "" {
		return errors.New("-http-bait needs -http-addr")
	}
	bait, err := loadBait(*stateDir, *hostname, baited{Web: *httpBait, Kubernetes: *k8sAddr != "", Docker: *dockerAddr != "", Metadata: *imdsAddr != ""})
	if err != nil {
		return err
	}
	sink := bait.book.Watch(sinkAdapter{store})
	accepted = bait.systemLogins(accepted)

	pot, err := sshpot.New(sshpot.Config{
		Addr:              *sshAddr,
		HostKeyPath:       filepath.Join(*stateDir, "ssh_host_ed25519_key"),
		Hostname:          *hostname,
		AcceptAfter:       *acceptAfter,
		AcceptCredentials: accepted,
		Sink:              sink,
		Logger:            logger,
	})
	if err != nil {
		return err
	}

	// Every emulator after SSH is opt-in: the default surface stays one
	// service, and each additional one is a decision.
	type emulator interface {
		Serve(context.Context) error
		Ready() <-chan struct{}
	}
	emulators := []emulator{pot}
	if *telnetAddr != "" {
		tel, err := telnetpot.New(telnetpot.Config{
			Addr:              *telnetAddr,
			Hostname:          *hostname,
			AcceptAfter:       *acceptAfter,
			AcceptCredentials: accepted,
			Sink:              sink,
			Logger:            logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, tel)
	}
	if *ftpAddr != "" {
		lo, hi, err := parsePortRange(*ftpPasvPort)
		if err != nil {
			return fmt.Errorf("-ftp-pasv-ports: %w", err)
		}
		ftp, err := ftppot.New(ftppot.Config{
			Addr:              *ftpAddr,
			Hostname:          *hostname,
			AcceptAfter:       *acceptAfter,
			AcceptCredentials: accepted,
			PasvAddress:       *ftpPasvAddr,
			PasvMinPort:       lo,
			PasvMaxPort:       hi,
			Sink:              sink,
			Logger:            logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, ftp)
	} else if *ftpPasvAddr != "" || *ftpPasvPort != "" {
		return errors.New("-ftp-pasv-address and -ftp-pasv-ports need -ftp-addr")
	}
	var imds *imdspot.Emulator
	if *imdsAddr != "" {
		if imds, err = imdspot.New(imdspot.Config{
			Addr:         *imdsAddr,
			Hostname:     *hostname,
			Identity:     bait.metadata,
			RequireToken: *imdsToken,
			Sink:         sink,
			Logger:       logger,
		}); err != nil {
			return err
		}
		emulators = append(emulators, imds)
	} else if *imdsToken {
		return errors.New("-metadata-require-token needs -metadata-addr")
	}
	if *httpAddr != "" {
		var site httppot.Site
		if *httpBait {
			c := webbait.Config{Hostname: *hostname, Identity: bait.web, Ports: webbait.Ports{
				SSH: portOf(*sshAddr), MySQL: portOf(*mysqlAddr), SMTP: portOf(*smtpAddr), Redis: portOf(*redisAddr),
				Docker: portOf(*dockerAddr), Kubernetes: portOf(*k8sAddr), Metadata: portOf(*imdsAddr),
			}}
			if imds != nil {
				c.Metadata = imds.Read
			}
			if site, err = webbait.New(c); err != nil {
				return err
			}
		}
		web, err := httppot.New(httppot.Config{
			Addr:     *httpAddr,
			Hostname: *hostname,
			Site:     site,
			Sink:     sink,
			Logger:   logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, web)
	}
	if *smtpAddr != "" {
		var tlsCfg *tls.Config
		if !*smtpNoTLS {
			var err error
			if tlsCfg, err = smtppot.Snakeoil(filepath.Join(*stateDir, "smtp-snakeoil.pem"), *hostname); err != nil {
				return fmt.Errorf("smtp certificate: %w", err)
			}
		}
		mail, err := smtppot.New(smtppot.Config{
			Addr:     *smtpAddr,
			Hostname: *hostname,
			TLS:      tlsCfg,
			Sink:     sink,
			Logger:   logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, mail)
	} else if *smtpNoTLS {
		return errors.New("-smtp-no-starttls needs -smtp-addr")
	}
	if *redisAddr != "" {
		kv, err := redispot.New(redispot.Config{
			Addr:            *redisAddr,
			RequirePassword: *redisAuth,
			Sink:            sink,
			Logger:          logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, kv)
	} else if *redisAuth {
		return errors.New("-redis-requirepass needs -redis-addr")
	}
	if *mysqlAddr != "" {
		keys, err := mysqlpot.LoadOrCreateKeys(filepath.Join(*stateDir, "mysql-keys.pem"))
		if err != nil {
			return fmt.Errorf("mysql keys: %w", err)
		}
		db, err := mysqlpot.New(mysqlpot.Config{
			Addr:              *mysqlAddr,
			Keys:              keys,
			AcceptLogins:      *mysqlAccept,
			AcceptCredentials: bait.databaseLogins(),
			Hostname:          *hostname,
			Sink:              sink,
			Logger:            logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, db)
	} else if *mysqlAccept {
		return errors.New("-mysql-accept-logins needs -mysql-addr")
	}
	if *smbAddr != "" {
		guid, err := smbpot.LoadOrCreateGUID(filepath.Join(*stateDir, "smb-server-guid"))
		if err != nil {
			return fmt.Errorf("smb server guid: %w", err)
		}
		share, err := smbpot.New(smbpot.Config{
			Addr:       *smbAddr,
			ServerGUID: guid,
			Sink:       sink,
			Logger:     logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, share)
	}
	if *k8sAddr != "" {
		api, err := k8spot.New(k8spot.Config{
			Addr:          *k8sAddr,
			Hostname:      *hostname,
			Identity:      bait.kubernetes,
			DenyAnonymous: *k8sDeny,
			Sink:          sink,
			Logger:        logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, api)
	} else if *k8sDeny {
		return errors.New("-kubernetes-deny-anonymous needs -kubernetes-addr")
	}
	if *dockerAddr != "" {
		engine, err := dockerpot.New(dockerpot.Config{
			Addr:     *dockerAddr,
			Hostname: *hostname,
			Identity: bait.docker,
			Sink:     sink,
			Logger:   logger,
		})
		if err != nil {
			return err
		}
		emulators = append(emulators, engine)
	}
	// Built before anything listens, so a misconfigured MCP server is a
	// startup failure rather than a surprise once traffic is arriving.
	// Which listeners run, and with which tokens, is settled before anything
	// is opened: a misconfiguration is a startup failure, never a listener
	// serving more than it should.
	plan, err := settleListeners(*mcpAddr, *controlAddr, *findingsLog, *mcpFence, os.Getenv)
	if err != nil {
		return err
	}

	// The finding log is opened before anything listens, so a broken chain
	// is a startup failure rather than a tool error under load.
	var findings *finding.Store
	if *findingsLog != "" {
		findings, err = finding.Open(*findingsLog)
		if err != nil {
			return err
		}
		defer findings.Close()
		fseq, fhead := findings.Head()
		logger.Info("finding log opened", "path", *findingsLog, "records", fseq, "chain_head", fhead[:16]+"...")
	}

	// The credential registry is loaded before anything listens, so a
	// malformed one is a startup failure rather than a 401 nobody can explain.
	var agents *agentauth.Registry
	if *agentsFile != "" {
		agents, err = agentauth.Load(*agentsFile)
		if err != nil {
			return err
		}
		logger.Info("agent registry loaded",
			"path", *agentsFile, "active", agents.Active(), "roles", rolesList(agents.RolesPresent()))
	}

	mcpSrv, controlSrv, err := buildListeners(plan, logPath, findings, agents, logger)
	if err != nil {
		return err
	}
	if mcpSrv != nil {
		warnIfUnreachableByArtex(plan.evidenceAddr, logger)
	}
	if controlSrv != nil {
		switch {
		case agents == nil:
			logger.Warn("no -agents-file: the deployment token is the only credential and carries the operator role, "+
				"so research, qa and remediation cannot act at all",
				"fix", "deceptiond -agents-file <path> -add-agent research")
		case agents.Active() == 0:
			logger.Warn("agent registry has no usable credential: only the operator role can act",
				"path", *agentsFile)
		default:
			missing := missingRoles(agents.RolesPresent())
			if len(missing) > 0 {
				logger.Warn("agent registry has no credential for some roles; they cannot act",
					"missing", rolesList(missing))
			}
		}
	}

	seq, head := store.Head()
	logger.Info("deceptiond starting",
		"evidence", logPath,
		"records", seq,
		"chain_head", head[:16]+"...",
		"ssh_host_key", pot.HostKeyFingerprint(),
	)
	logger.Warn("this is a honeypot: credentials offered to it are recorded verbatim")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// One slot per emulator; the MCP server reports on its own channel, so
	// the count of emulators still running stays exact.
	errCh := make(chan error, len(emulators))
	mcpErr := make(chan error, 2)
	for _, em := range emulators {
		go func() { errCh <- em.Serve(ctx) }()
	}
	running := len(emulators)

	// Nothing else starts until every emulator has actually bound. A bind
	// failure must take the whole daemon down *before* the evidence endpoint
	// is reachable -- otherwise a port clash leaves a window where the log is
	// being served by a process that is on its way out.
	for _, em := range emulators {
		select {
		case err := <-errCh:
			if err == nil {
				err = errors.New("an emulator stopped before it was ready")
			}
			stop() // the others are told to stop; their deadlines bound the wait
			return err
		case <-em.Ready():
		case <-ctx.Done():
			return nil
		}
	}

	for _, l := range []struct {
		srv  *http.Server
		name string
	}{{mcpSrv, "evidence"}, {controlSrv, "control"}} {
		if l.srv == nil {
			continue
		}
		logger.Info("mcp "+l.name+" listener listening", "addr", l.srv.Addr, "paths", "/ and /mcp")
		go func() {
			if err := l.srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				mcpErr <- fmt.Errorf("mcp %s listener: %w", l.name, err)
			}
		}()
	}

	if *headFile != "" {
		if err := store.ExportHead(*headFile); err != nil {
			return fmt.Errorf("export chain head: %w", err)
		}
		logger.Info("chain head exported", "path", *headFile, "interval", headExportInterval)
		go exportHeadPeriodically(ctx, store, *headFile, logger)
	}

	var runErr error
	select {
	case runErr = <-errCh:
		running-- // one stopped on its own, which is an error even if nil
		if runErr == nil {
			runErr = errors.New("an emulator stopped unexpectedly")
		}
		stop()
	case runErr = <-mcpErr:
		stop()
	case <-ctx.Done():
		logger.Info("shutting down")
	}
	// Every emulator is waited for, so the final head export below describes
	// a log nothing is still writing to.
	timeout := time.After(10 * time.Second)
	for ; running > 0; running-- {
		select {
		case err := <-errCh:
			if runErr == nil {
				runErr = err
			}
		case <-timeout:
			if runErr == nil {
				runErr = fmt.Errorf("%d emulator(s) did not stop within 10s", running)
			}
			running = 0
		}
	}

	for _, srv := range []*http.Server{mcpSrv, controlSrv} {
		if srv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
		}
	}
	// A final export so the head on disk describes the log as it was left.
	if *headFile != "" {
		if err := store.ExportHead(*headFile); err != nil {
			logger.Error("final chain head export failed", "err", err)
		}
	}
	return runErr
}

// listenerPlan is which MCP listeners run, where, and with which tokens.
type listenerPlan struct {
	evidenceAddr, evidenceToken string
	controlAddr, controlToken   string
	unfenced                    bool // the evidence listener, for the lab's Demo 2
}

// settleListeners is planListeners with -mcp-fence applied: everything the
// flags decide about the MCP listeners, before anything listens.
func settleListeners(mcpAddr, controlAddr, findingsPath, fence string, getenv func(string) string) (listenerPlan, error) {
	p, err := planListeners(mcpAddr, controlAddr, findingsPath, getenv)
	if err != nil {
		return p, err
	}
	return p, p.setFence(fence)
}

// setFence settles -mcp-fence. "off" takes this project's own defences off
// the evidence listener, so it is allowed only where only the lab can reach
// it: an evidence listener bound to one private (RFC 1918 or fc00::/7) IP
// literal. A wildcard, loopback, a hostname or a public address is refused.
// The control listener is never unfenced.
func (p *listenerPlan) setFence(v string) error {
	switch v {
	case "on":
		p.unfenced = false
		return nil
	case "off":
	default:
		return fmt.Errorf("-mcp-fence is %q: it is on or off", v)
	}
	if p.evidenceAddr == "" {
		return errors.New("-mcp-fence=off needs -mcp-addr: only the evidence listener can be unfenced")
	}
	host, _, err := net.SplitHostPort(p.evidenceAddr)
	if err != nil {
		return fmt.Errorf("-mcp-addr %q: %w", p.evidenceAddr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() {
		return fmt.Errorf("-mcp-fence=off needs -mcp-addr on a private IP literal, as in the lab; %q is not one", host)
	}
	p.unfenced = true
	return nil
}

// planListeners settles the MCP listeners, refusing any configuration that
// would put the finding tools where the evidence listener's callers can
// reach them.
//
//   - The evidence listener (-mcp-addr) is read-only: it never gets the
//     finding store.
//   - The finding tools are served only on the control listener
//     (-control-addr), so -findings-path without it is refused rather than
//     silently unused.
//   - The two listeners have different addresses and different deployment
//     tokens.
func planListeners(mcpAddr, controlAddr, findingsPath string, getenv func(string) string) (listenerPlan, error) {
	p := listenerPlan{evidenceAddr: mcpAddr, controlAddr: controlAddr}
	if findingsPath != "" && controlAddr == "" {
		return p, errors.New("-findings-path needs -control-addr: the finding tools are served only on the control listener, " +
			"never on the evidence listener ARTEX reaches (docs/P9a-MCP-SPLIT.md)")
	}
	if controlAddr != "" && findingsPath == "" {
		return p, errors.New("-control-addr serves the finding lifecycle and needs -findings-path")
	}
	if mcpAddr != "" && controlAddr != "" && sameListenAddr(mcpAddr, controlAddr) {
		return p, fmt.Errorf("-mcp-addr and -control-addr are both %s: the evidence and control listeners must be separate", mcpAddr)
	}
	need := func(env, flag string) (string, error) {
		tok := getenv(env)
		if strings.TrimSpace(tok) == "" {
			return "", fmt.Errorf(
				"%s is set but %s is empty. The listener serves recorded "+
					"attacker sessions, so it will not run unauthenticated. Generate a token:\n"+
					"  export %s=\"$(openssl rand -hex 32)\"",
				flag, env, env)
		}
		return tok, nil
	}
	var err error
	if mcpAddr != "" {
		if p.evidenceToken, err = need(tokenEnv, "-mcp-addr"); err != nil {
			return p, err
		}
	}
	if controlAddr != "" {
		if p.controlToken, err = need(controlTokenEnv, "-control-addr"); err != nil {
			return p, err
		}
		// Compared whether or not the evidence listener runs: a token
		// shared between them is one leak away from both.
		if ev := getenv(tokenEnv); ev != "" && strings.TrimSpace(ev) == strings.TrimSpace(p.controlToken) {
			return p, fmt.Errorf("%s and %s are the same token: ARTEX holds the evidence token, and must not open the control plane with it", tokenEnv, controlTokenEnv)
		}
	}
	return p, nil
}

// sameListenAddr reports whether two listen addresses would collide: the
// same port on the same host, or on any host when either is a wildcard.
func sameListenAddr(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(a)
	hb, pb, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil {
		return a == b
	}
	if pa != pb {
		return false
	}
	wild := func(h string) bool { return h == "" || h == "0.0.0.0" || h == "::" }
	return ha == hb || wild(ha) || wild(hb)
}

// buildListeners builds the listeners a plan names. The evidence listener
// is always the evidence surface and never gets the finding store; the
// control listener is the control surface. Either is nil when its address
// is empty.
func buildListeners(plan listenerPlan, logPath string, findings *finding.Store, agents *agentauth.Registry, logger *slog.Logger) (evidence, control *http.Server, err error) {
	if plan.evidenceAddr != "" {
		if evidence, err = buildMCPServer(plan.evidenceAddr, mcp.SurfaceEvidence, plan.evidenceToken, logPath, nil, agents, plan.unfenced, logger); err != nil {
			return nil, nil, err
		}
	}
	if plan.controlAddr != "" {
		if control, err = buildMCPServer(plan.controlAddr, mcp.SurfaceControl, plan.controlToken, logPath, findings, agents, false, logger); err != nil {
			return nil, nil, err
		}
	}
	return evidence, control, nil
}

// buildMCPServer wires one MCP listener.
func buildMCPServer(addr string, surface mcp.Surface, token, logPath string, findings *finding.Store, agents *agentauth.Registry, unfenced bool, logger *slog.Logger) (*http.Server, error) {
	srv, err := mcp.NewServer(mcp.Config{
		Unfenced:     unfenced,
		Token:        token,
		EvidencePath: logPath,
		Findings:     findings,
		Agents:       agents,
		Surface:      surface,
		Logger:       logger,
	})
	if err != nil {
		return nil, fmt.Errorf("mcp %s listener: %w", surface, err)
	}

	return &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}, nil
}

// warnIfUnreachableByArtex flags the one address that looks safest and is in
// fact the one ARTEX will refuse: its SSRF guard rejects loopback by default,
// so a loopback bind only works if the operator opts out on the ARTEX side.
// See docs/ARTEX-INTEGRATION.md.
func warnIfUnreachableByArtex(addr string, logger *slog.Logger) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	if host == "localhost" {
		logger.Warn("mcp bound to localhost: ARTEX refuses loopback MCP URLs by default; bind an RFC1918 address instead")
		return
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		logger.Warn("mcp bound to a loopback address: ARTEX refuses loopback MCP URLs by default; bind an RFC1918 address instead", "addr", addr)
	}
}

func exportHeadPeriodically(ctx context.Context, store *evidence.Store, path string, logger *slog.Logger) {
	t := time.NewTicker(headExportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := store.ExportHead(path); err != nil {
				logger.Error("chain head export failed", "path", path, "err", err)
			}
		}
	}
}

// sinkAdapter lets the evidence store satisfy event.Sink, whose Append
// returns only an error.
type sinkAdapter struct{ s *evidence.Store }

func (a sinkAdapter) Append(e event.Event) error {
	_, err := a.s.Append(e)
	return err
}

func parseCreds(spec string) (map[string]string, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		user, password, ok := strings.Cut(pair, ":")
		if !ok || user == "" {
			return nil, fmt.Errorf("accept-creds: %q is not user:password", pair)
		}
		out[user] = password
	}
	return out, nil
}

// manageAgents handles the credential administration modes. Each one exits; a
// registry is a set of authenticators, and editing it while serving traffic is
// not something to do by accident.
func manageAgents(path, add, note string, list bool, rotate, revoke string) error {
	if path == "" {
		return errors.New("credential administration needs -agents-file: the path to the registry to read or change")
	}
	chosen := 0
	for _, on := range []bool{add != "", list, rotate != "", revoke != ""} {
		if on {
			chosen++
		}
	}
	if chosen > 1 {
		return errors.New("-add-agent, -list-agents, -rotate-agent and -revoke-agent are one at a time")
	}

	reg, err := agentauth.Load(path)
	if err != nil {
		return err
	}

	switch {
	case list:
		creds := reg.List()
		if len(creds) == 0 {
			fmt.Printf("%s holds no credentials\n", path)
			return nil
		}
		fmt.Printf("%-16s %-12s %-20s %-8s %s\n", "AGENT", "ROLE", "CREATED", "STATE", "NOTE")
		for _, c := range creds {
			state := "active"
			if c.Revoked {
				state = "revoked"
			}
			fmt.Printf("%-16s %-12s %-20s %-8s %s\n",
				c.AgentID, c.Role, c.Created.Format(time.RFC3339), state, c.Note)
		}
		return nil

	case revoke != "":
		if err := reg.Revoke(revoke); err != nil {
			return err
		}
		fmt.Printf("revoked %s; it will be refused from the next request\n", revoke)
		return nil

	case add != "":
		role := teams.Role(add)
		if !teams.ValidRole(role) {
			return fmt.Errorf("unknown role %q; one of %s", add, rolesList(teams.AllRoles))
		}
		id, token, err := reg.Add(role, note)
		if err != nil {
			return err
		}
		printCredential(path, id, role, token)
		return nil

	case rotate != "":
		// The role is read before rotating, so the operator is told what the
		// replacement is for. Printing a credential without its role invites
		// pasting it into the wrong agent's configuration.
		var role teams.Role
		for _, c := range reg.List() {
			if c.AgentID == rotate {
				role = c.Role
				break
			}
		}
		id, token, err := reg.Rotate(rotate)
		if err != nil {
			return err
		}
		fmt.Printf("revoked %s\n", rotate)
		printCredential(path, id, role, token)
		return nil
	}
	return nil
}

// printCredential shows a freshly minted secret. It goes to stdout once and is
// never logged: the registry stores only a digest, so this is the one moment
// it exists in readable form. It is printed rather than written to a file
// because the operator has to put it somewhere this process should not know
// about -- ARTEX's own configuration.
func printCredential(path, agentID string, role teams.Role, token string) {
	fmt.Printf("agent:    %s\n", agentID)
	if role != "" {
		fmt.Printf("role:     %s\n", role)
	}
	fmt.Printf("registry: %s\n", path)
	fmt.Printf("token:    %s\n", token)
	fmt.Println()
	fmt.Println("This token is shown once and is not recoverable: the registry stores only its")
	fmt.Println("SHA-256 digest. Put it in ARTEX's MCP row as the Authorization bearer value for")
	fmt.Println("this agent. If it leaks, rotate it:")
	fmt.Printf("  deceptiond -agents-file %s -rotate-agent %s\n", path, agentID)
}

// rolesList renders roles for a message.
func rolesList(roles []teams.Role) string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, string(r))
	}
	return strings.Join(out, ", ")
}

// missingRoles reports which of the three team roles have no usable
// credential. The operator role is left out: the deployment token always
// carries it, so it is never missing.
func missingRoles(present []teams.Role) []teams.Role {
	have := map[teams.Role]bool{}
	for _, r := range present {
		have[r] = true
	}
	var out []teams.Role
	for _, r := range teams.AllRoles {
		if r == teams.RoleOperator || have[r] {
			continue
		}
		out = append(out, r)
	}
	return out
}

// parsePortRange reads "lo-hi". Empty is no range.
func parsePortRange(s string) (int, int, error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, "-")
	lo, err1 := strconv.Atoi(a)
	hi, err2 := strconv.Atoi(b)
	if !ok || err1 != nil || err2 != nil || lo < 1024 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("%q is not a range of unprivileged ports like 30000-30009", s)
	}
	return lo, hi, nil
}
