package observer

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

// The collector's tests run against a real PostgreSQL, as internal/pgstore's
// do: a throwaway cluster on a private socket directory, deleted afterwards.
// The grants are the point, and only PostgreSQL can say what a role may read.
// The grant script runs through the real psql. Without the binaries the
// package fails rather than skips.

var (
	clusterSocket string
	clusterPort   int
	clusterBin    string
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
		fmt.Fprintln(os.Stderr, "observer tests:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func withCluster(m *testing.M) (int, error) {
	bin, err := pgBin()
	if err != nil {
		return 0, err
	}
	clusterBin = bin
	root, err := os.MkdirTemp("/tmp", "mob") // socket paths are short on macOS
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
	pg.Env = append(os.Environ(), "LC_ALL=en_US.UTF-8")
	var logs bytes.Buffer
	pg.Stdout, pg.Stderr = &logs, &logs
	if err := pg.Start(); err != nil {
		return 0, fmt.Errorf("postgres: %w", err)
	}
	defer func() {
		_ = pg.Process.Signal(os.Interrupt)
		_ = pg.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		c, err := pgx.Connect(ctx, connURL("mirage", "postgres"))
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

func connURL(user, db string) string {
	return fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable", clusterSocket, clusterPort, user, db)
}

// lab is one ARTEX-shaped database with the observer role granted on it.
type lab struct {
	db    string
	admin *pgx.Conn
}

// newLab creates a database from testdata/artex-schema.sql and runs the
// grant script on it.
func newLab(t *testing.T) *lab {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("artex%d", dbCounter.Add(1))
	root, err := pgx.Connect(ctx, connURL("mirage", "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close(ctx)
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, connURL("mirage", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close(context.Background()) })
	schema, err := os.ReadFile("testdata/artex-schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, string(schema)); err != nil {
		t.Fatal(err)
	}
	l := &lab{db: name, admin: admin}
	if out, err := l.grant("synthetic-observer-password"); err != nil {
		t.Fatalf("grant script: %v\n%s", err, out)
	}
	return l
}

// grant runs GrantScript through psql, with the password in the
// environment as the lab passes it.
func (l *lab) grant(password string) (string, error) {
	script, err := GrantScript(l.db)
	if err != nil {
		return "", err
	}
	cmd := exec.Command(filepath.Join(clusterBin, "psql"), "-X", "-q", "-h", clusterSocket, "-p", fmt.Sprint(clusterPort), "-U", "mirage", "-d", l.db, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{"LC_ALL=C"}
	if password != "" {
		cmd.Env = append(cmd.Env, "MIRAGE_OBSERVER_DB_PASSWORD="+password)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (l *lab) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := l.admin.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// observerConn connects as the observer role. A fresh connection each time:
// role settings apply at login.
func (l *lab) observerConn(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), connURL(Role, l.db))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}
