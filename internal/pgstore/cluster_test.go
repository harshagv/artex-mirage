package pgstore

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The tests run against a real PostgreSQL: a throwaway cluster started here,
// owned by the current user, listening on a private socket directory and on
// a loopback port, deleted afterwards. A mock would test the SQL this package
// sends, not what PostgreSQL does with it, and the triggers are the point.
//
// The binaries come from $MIRAGE_PG_BIN, else `pg_config --bindir`, else
// Homebrew's postgresql@17. Without them the package fails, loudly: a skip
// would let `make check` pass with the replica untested, and the release gate
// reports skips as weakenings anyway.

var (
	clusterSocket string
	clusterPort   int
	dbCounter     atomic.Int64
)

func pgBin() (string, error) {
	if d := os.Getenv("MIRAGE_PG_BIN"); d != "" {
		return d, nil
	}
	if out, err := exec.Command("pg_config", "--bindir").Output(); err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	const brew = "/opt/homebrew/opt/postgresql@17/bin"
	if _, err := os.Stat(filepath.Join(brew, "postgres")); err == nil {
		return brew, nil
	}
	return "", fmt.Errorf("no PostgreSQL binaries: install PostgreSQL (brew install postgresql@17) or set MIRAGE_PG_BIN")
}

func TestMain(m *testing.M) {
	code, err := withCluster(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pgstore tests:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func withCluster(m *testing.M) (int, error) {
	bin, err := pgBin()
	if err != nil {
		return 0, err
	}
	// Socket paths are limited to ~104 bytes on macOS; the default temp dir
	// is too deep.
	root, err := os.MkdirTemp("/tmp", "mpg")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(root)
	data := filepath.Join(root, "data")
	if out, err := exec.Command(filepath.Join(bin, "initdb"), "-D", data, "-U", "mirage", "--auth=trust",
		"--no-instructions", "-E", "UTF8", "--locale=C").CombinedOutput(); err != nil {
		return 0, fmt.Errorf("initdb: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	clusterPort = l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	clusterSocket = root
	pg := exec.Command(filepath.Join(bin, "postgres"), "-D", data, "-k", root,
		"-c", "listen_addresses=127.0.0.1", "-p", fmt.Sprint(clusterPort),
		"-c", "fsync=off", "-c", "log_min_messages=fatal")
	// On macOS the postmaster refuses to start without a valid LC_ALL
	// ("postmaster became multithreaded during startup").
	pg.Env = append(os.Environ(), "LC_ALL=en_US.UTF-8")
	var logs bytes.Buffer
	pg.Stdout, pg.Stderr = &logs, &logs
	if err := pg.Start(); err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer func() {
		_ = pg.Process.Signal(os.Interrupt) // fast shutdown
		_ = pg.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		c, err := pgx.Connect(ctx, adminURL("postgres"))
		if err == nil {
			_ = c.Close(ctx)
			break
		}
		if ctx.Err() != nil {
			return 0, fmt.Errorf("postgres did not start: %w\n%s", err, logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	return m.Run(), nil
}

func adminURL(db string) string {
	return fmt.Sprintf("host=%s port=%d user=mirage dbname=%s sslmode=disable", clusterSocket, clusterPort, db)
}

// freshDB creates an empty database for one test and connects to it through
// Connect, over the socket.
func freshDB(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("t%d", dbCounter.Add(1))
	admin, err := pgx.Connect(ctx, adminURL("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	url := adminURL(name)
	db, err := Connect(ctx, url)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { db.Close(context.Background()) })
	return db, url
}
