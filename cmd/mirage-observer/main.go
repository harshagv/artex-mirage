// Command mirage-observer reads ARTEX's own records in the lab and keeps
// them in a hash-chained log that ARTEX cannot reach (internal/observer).
//
//	mirage-observer grants [-db NAME]
//	mirage-observer collect -lab-manifest M -db-host IP [-db-port N] [-db NAME] -spool DIR -state DIR [-interval D | -once]
//	mirage-observer chain -lab-manifest M -spool DIR -log FILE [-interval D | -once]
//	mirage-observer verify-log FILE
//
// grants prints the psql script that creates the observer's role in ARTEX's
// database with SELECT on the observed columns only; the lab pipes it to
// psql. collect runs in B: it connects as that role, at an address inside the
// lab manifest's networks, with the password in MIRAGE_OBSERVER_DB_PASSWORD,
// and stops if the role can do more than read its columns. chain runs in C,
// with no network: it reads the spool and appends to the observer log.
// verify-log verifies a log and summarises it.
//
// Both long-running modes stop on SIGINT (the lab sets it as their stop
// signal), finishing the record being written.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/observer"
)

const (
	exitOK       = 0
	exitNegative = 1
	exitError    = 2
)

// PasswordEnv holds the observer role's password.
const PasswordEnv = "MIRAGE_OBSERVER_DB_PASSWORD"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: mirage-observer grants|collect|chain|verify-log ...")
		return exitError
	}
	cmd, args := args[0], args[1:]
	fl := flag.NewFlagSet("mirage-observer "+cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-observer %s: %s\n", cmd, fmt.Sprintf(format, a...))
		return exitError
	}
	switch cmd {
	case "grants":
		db := fl.String("db", "artex", "ARTEX's database")
		if fl.Parse(args) != nil || fl.NArg() != 0 {
			return exitError
		}
		script, err := observer.GrantScript(*db)
		if err != nil {
			return fail("%v", err)
		}
		fmt.Fprint(stdout, script)
		return exitOK

	case "collect":
		manifest := fl.String("lab-manifest", "", "the lab manifest (required)")
		host := fl.String("db-host", "", "ARTEX's PostgreSQL: an IP address inside the manifest's lab networks (required)")
		port := fl.Uint("db-port", 5432, "its port")
		db := fl.String("db", "artex", "ARTEX's database")
		spool := fl.String("spool", "", "the spool directory the observer reads (required)")
		state := fl.String("state", "", "the collector's own state directory (required)")
		interval := fl.Duration("interval", 10*time.Second, "time between passes")
		once := fl.Bool("once", false, "one pass, then exit")
		if fl.Parse(args) != nil || fl.NArg() != 0 {
			return exitError
		}
		if *manifest == "" || *host == "" || *spool == "" || *state == "" {
			return fail("-lab-manifest, -db-host, -spool and -state are required")
		}
		cfg, err := dbConfig(*manifest, *host, *port, *db, os.Getenv(PasswordEnv))
		if err != nil {
			return fail("%v", err)
		}
		c := &observer.Collector{Spool: *spool, StateDir: *state}
		for {
			n, err := pass(ctx, cfg, c)
			switch {
			case err != nil && (*once || errors.Is(err, observer.ErrPosture)):
				return fail("%v", err)
			case err != nil:
				fmt.Fprintf(stderr, "mirage-observer collect: %v; retrying\n", err)
			case *once:
				fmt.Fprintf(stdout, "collect: %d batch(es) written\n", n)
				return exitOK
			}
			select {
			case <-ctx.Done():
				return exitOK
			case <-time.After(*interval):
			}
		}

	case "chain":
		manifest := fl.String("lab-manifest", "", "the lab manifest (required)")
		spool := fl.String("spool", "", "the spool directory, read-only (required)")
		logPath := fl.String("log", "", "the observer log (required)")
		interval := fl.Duration("interval", 5*time.Second, "time between reads of the spool")
		once := fl.Bool("once", false, "read the spool once, then exit")
		if fl.Parse(args) != nil || fl.NArg() != 0 {
			return exitError
		}
		if *manifest == "" || *spool == "" || *logPath == "" {
			return fail("-lab-manifest, -spool and -log are required")
		}
		m, err := labmanifest.Load(*manifest)
		if err != nil {
			return fail("%v", err)
		}
		o, err := observer.Open(*logPath, m.Digest(), m.ARTEXCommit)
		if err != nil {
			return fail("%v", err)
		}
		defer o.Close()
		for {
			n, err := o.Consume(*spool)
			if err != nil {
				return fail("%v", err)
			}
			if *once {
				seq, head := o.Head()
				fmt.Fprintf(stdout, "chain: %d record(s) appended; head %d %.16s\n", n, seq, head)
				return exitOK
			}
			select {
			case <-ctx.Done():
				return exitOK
			case <-time.After(*interval):
			}
		}

	case "verify-log":
		if fl.Parse(args) != nil || fl.NArg() != 1 {
			return fail("give one log file")
		}
		recs, err := observer.ReadLogFile(fl.Arg(0))
		if err != nil {
			fmt.Fprintf(stdout, "FAIL  %v\n", err)
			return exitNegative
		}
		summarise(stdout, recs)
		return exitOK
	}
	return fail("unknown command")
}

// dbConfig builds the collector's connection. The address is an IP literal
// inside the lab manifest's networks: the observer reads the lab's ARTEX and
// nothing else, and a hostname would be resolved by someone else.
func dbConfig(manifest, host string, port uint, db, password string) (*pgx.ConnConfig, error) {
	m, err := labmanifest.Load(manifest)
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return nil, fmt.Errorf("-db-host %q is not an IP address", host)
	}
	if !m.InLab(addr) {
		return nil, fmt.Errorf("-db-host %s is outside the lab manifest's networks", addr)
	}
	if port == 0 || port > 65535 {
		return nil, fmt.Errorf("-db-port %d", port)
	}
	if !observer.Ident.MatchString(db) {
		return nil, fmt.Errorf("-db %q is not a plain identifier", db)
	}
	if password == "" {
		return nil, fmt.Errorf("%s is not set", PasswordEnv)
	}
	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable connect_timeout=10 application_name=mirage-observer",
		addr, port, db, observer.Role))
	if err != nil {
		return nil, err
	}
	cfg.Password = password
	return cfg, nil
}

// pass connects, runs one collector pass and disconnects.
func pass(ctx context.Context, cfg *pgx.ConnConfig, c *observer.Collector) (int, error) {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return 0, err
	}
	defer conn.Close(context.Background())
	c.Conn = conn
	written, err := c.Pass(ctx)
	return len(written), err
}

func summarise(w io.Writer, recs []observer.Record) {
	kinds := map[string]int{}
	rows := map[string]int{}
	var last observer.Entry
	for _, r := range recs {
		kinds[r.Entry.Kind]++
		if r.Entry.Kind == observer.KindRow {
			rows[r.Entry.Source+" "+r.Entry.Op]++
		}
		if r.Entry.Kind == observer.KindStart {
			last = r.Entry
		}
	}
	head := recs[len(recs)-1]
	fmt.Fprintf(w, "OK  %d records, chain intact, head %d %.16s\n", len(recs), head.Seq, head.Hash)
	fmt.Fprintf(w, "    lab manifest %s, ARTEX %s, sources %.16s\n", last.LabManifestSHA256, last.LabCommit, last.SourcesSHA256)
	fmt.Fprintf(w, "    %d start(s), %d batch(es), %d row change(s), %d gap(s), %d refused batch(es)\n",
		kinds[observer.KindStart], kinds[observer.KindBatch], kinds[observer.KindRow], kinds[observer.KindGap], kinds[observer.KindRefused])
	var names []string
	for k := range rows {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(w, "    %-28s %d\n", k, rows[k])
	}
	for _, r := range recs {
		if r.Entry.Kind == observer.KindGap {
			fmt.Fprintf(w, "    gap: batches %d to %d were never read\n", r.Entry.GapFrom, r.Entry.GapTo)
		}
		if r.Entry.Kind == observer.KindRefused {
			fmt.Fprintf(w, "    refused: %s\n", strings.TrimSpace(r.Entry.Detail))
		}
	}
}
