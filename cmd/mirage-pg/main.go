// Command mirage-pg keeps a PostgreSQL replica of the evidence, finding and
// scenario run logs, and proves it matches them.
//
//	migrate [-writer ROLE] [-reader ROLE]   create the schema; grant least privilege
//	sync    [-evidence F] [-findings F] [RUNLOG...]
//	                                        copy records the database lacks
//	verify  [-evidence F] [-findings F] [RUNLOG...]
//	                                        recompute every chain from the database;
//	                                        with files, also prove the database is a
//	                                        prefix of each
//	status                                  every finding's status, from SQL
//	runs                                    every scenario run's verdict, from SQL
//
// The connection URL is read from $MIRAGE_PG_URL, never a flag: a URL can
// carry a password, and argv is visible to every user on the host. Its host
// must be a socket directory or a private IP address.
//
// Exit status: 0 ok; 1 the history does not verify or has diverged from the
// file; 2 any other error.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/pgstore"
)

const (
	exitOK        = 0
	exitIntegrity = 1
	exitError     = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fail := func(code int, format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-pg: "+format+"\n", a...)
		return code
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fail(exitError, "usage: mirage-pg migrate|sync|verify|status|runs [flags] [RUNLOG...]; the database is $%s", pgstore.URLEnv)
	}
	cmd := args[0]
	fl := flag.NewFlagSet("mirage-pg "+cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		evPath  = fl.String("evidence", "", "evidence log (evidence.jsonl in deceptiond's -state-dir)")
		fPath   = fl.String("findings", "", "finding log (deceptiond's -findings-path)")
		writer  = fl.String("writer", "", "migrate: role to grant SELECT and INSERT")
		reader  = fl.String("reader", "", "migrate: role to grant SELECT")
		timeout = fl.Duration("timeout", 5*time.Minute, "give up after this long")
	)
	if err := fl.Parse(args[1:]); err != nil {
		return exitError
	}
	runLogs := fl.Args()
	switch cmd {
	case "migrate", "status", "runs":
		if *evPath != "" || *fPath != "" || len(runLogs) > 0 {
			return fail(exitError, "%s takes no log files", cmd)
		}
	case "sync":
		if *evPath == "" && *fPath == "" && len(runLogs) == 0 {
			return fail(exitError, "sync needs -evidence, -findings, run logs, or any of them")
		}
	case "verify":
	default:
		return fail(exitError, "unknown command %q", cmd)
	}
	// Run logs are checked before connecting, so a mistyped path fails
	// here rather than after a connection, or as a run that is not there.
	for _, p := range runLogs {
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			return fail(exitError, "%q is not a run log file", p)
		}
	}
	if cmd != "migrate" && (*writer != "" || *reader != "") {
		return fail(exitError, "-writer and -reader belong to migrate")
	}
	url := getenv(pgstore.URLEnv)
	if url == "" {
		return fail(exitError, "$%s is not set", pgstore.URLEnv)
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	db, err := pgstore.Connect(ctx, url)
	if err != nil {
		// pgx's errors can quote the URL's password; say only what failed.
		return fail(exitError, "connect: %s", redact(err, url))
	}
	defer db.Close(context.Background())

	switch cmd {
	case "migrate":
		if err := pgstore.Migrate(ctx, db); err != nil {
			return fail(exitError, "%v", err)
		}
		if err := pgstore.Grant(ctx, db, *writer, *reader); err != nil {
			return fail(exitError, "%v", err)
		}
		fmt.Fprintf(stdout, "schema version %d\n", pgstore.SchemaVersion)
		if *writer != "" {
			fmt.Fprintf(stdout, "%s: SELECT, INSERT\n", *writer)
		}
		if *reader != "" {
			fmt.Fprintf(stdout, "%s: SELECT\n", *reader)
		}
		return exitOK
	case "sync":
		for _, l := range logs(*evPath, *fPath) {
			r, err := pgstore.Sync(ctx, db, l.kind, l.path)
			if err != nil {
				return fail(code(err), "sync %s: %v", l.kind, err)
			}
			fmt.Fprintf(stdout, "%s: %d records, %d new, head %s\n", l.kind, r.Before+r.Inserted, r.Inserted, short(r.Head))
		}
		if len(runLogs) > 0 {
			r, err := pgstore.SyncRuns(ctx, db, runLogs)
			if err != nil {
				return fail(code(err), "sync runs: %v", err)
			}
			fmt.Fprintf(stdout, "runs: %d run logs, %d new runs, %d new records\n", r.Runs, r.New, r.Inserted)
		}
		return exitOK
	case "verify":
		files := map[pgstore.Kind]string{pgstore.Evidence: *evPath, pgstore.Findings: *fPath}
		for _, k := range []pgstore.Kind{pgstore.Evidence, pgstore.Findings} {
			r, err := pgstore.Verify(ctx, db, k, files[k])
			if err != nil {
				return fail(code(err), "verify %s: %v", k, err)
			}
			line := fmt.Sprintf("%s OK: %d records, chain intact, head %s", k, r.Records, short(r.Head))
			if files[k] != "" {
				line += fmt.Sprintf("; the file has %d", r.FileRecords)
				if lag := r.FileRecords - r.Records; lag > 0 {
					line += fmt.Sprintf(" (%d not yet synced)", lag)
				}
			}
			fmt.Fprintln(stdout, line)
		}
		r, err := pgstore.VerifyRuns(ctx, db, runLogs)
		if err != nil {
			return fail(code(err), "verify runs: %v", err)
		}
		line := fmt.Sprintf("runs OK: %d runs, %d records, each run's chain verifies", r.Runs, r.Records)
		if r.Files > 0 {
			line += fmt.Sprintf("; %d run logs compared", r.Files)
			if r.Lagging > 0 {
				line += fmt.Sprintf(" (%d not yet fully synced)", r.Lagging)
			}
			if len(r.NoFile) > 0 {
				line += fmt.Sprintf("; %d runs in the database had no log given", len(r.NoFile))
			}
		}
		fmt.Fprintln(stdout, line)
		return exitOK
	case "runs":
		return runs(ctx, db, stdout, stderr)
	default: // status
		return status(ctx, db, stdout, stderr)
	}
}

type logFile struct {
	kind pgstore.Kind
	path string
}

func logs(ev, f string) []logFile {
	var out []logFile
	if ev != "" {
		out = append(out, logFile{pgstore.Evidence, ev})
	}
	if f != "" {
		out = append(out, logFile{pgstore.Findings, f})
	}
	return out
}

func code(err error) int {
	if errors.Is(err, pgstore.ErrBroken) || errors.Is(err, pgstore.ErrDiverged) {
		return exitIntegrity
	}
	return exitError
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16] + "..."
	}
	return h
}

// redact removes the URL and any password in it from an error message.
func redact(err error, url string) string {
	msg := strings.ReplaceAll(err.Error(), url, "$"+pgstore.URLEnv)
	if cfg, perr := pgx.ParseConfig(url); perr == nil && cfg.Password != "" {
		msg = strings.ReplaceAll(msg, cfg.Password, "REDACTED")
	}
	return msg
}

func status(ctx context.Context, db *pgx.Conn, stdout, stderr io.Writer) int {
	// Status is only as good as the history it folds, so check that first.
	if _, err := pgstore.Verify(ctx, db, pgstore.Findings, ""); err != nil {
		fmt.Fprintf(stderr, "mirage-pg: verify findings: %v\n", err)
		return code(err)
	}
	rows, err := db.Query(ctx, `SELECT finding_id, status, severity, submitted_by, title
		FROM finding_status ORDER BY opened_at, finding_id`)
	if err != nil {
		fmt.Fprintf(stderr, "mirage-pg: %v\n", err)
		return exitError
	}
	defer rows.Close()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING\tSTATUS\tSEVERITY\tBY\tTITLE")
	for rows.Next() {
		var id, st, sev, by, title string
		if err := rows.Scan(&id, &st, &sev, &by, &title); err != nil {
			fmt.Fprintf(stderr, "mirage-pg: %v\n", err)
			return exitError
		}
		// Titles were written by an agent: print them inert.
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", id, st, sev, by, printable(title))
	}
	if err := rows.Err(); err != nil {
		fmt.Fprintf(stderr, "mirage-pg: %v\n", err)
		return exitError
	}
	_ = tw.Flush()
	return exitOK
}

func runs(ctx context.Context, db *pgx.Conn, stdout, stderr io.Writer) int {
	// Runs verifies the run chains before it summarises them.
	sums, err := pgstore.Runs(ctx, db)
	if err != nil {
		fmt.Fprintf(stderr, "mirage-pg: runs: %v\n", err)
		return code(err)
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RUN\tSCENARIO\tRECORDS\tVERDICT")
	for _, s := range sums {
		verdict := "FAIL"
		switch {
		case !s.Finished:
			verdict = "DID NOT FINISH"
		case s.Passed:
			verdict = "PASS"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", printable(s.RunID), printable(s.ScenarioID), s.Records, verdict)
	}
	_ = tw.Flush()
	return exitOK
}

// printable keeps a terminal safe from what an agent wrote: control
// characters (escape sequences included) become '?'.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
