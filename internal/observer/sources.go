// Package observer reads ARTEX's own records in the lab and chains them into
// an evidence log that ARTEX cannot reach (docs/P8-ADVERSARIAL-PLAN.md,
// section 4: "the ARTEX observer reads; it never asks").
//
// It is two processes, because the log lives in Environment C and C has no
// route to B:
//
//   - The collector runs in B, on net-b only. It connects to ARTEX's
//     PostgreSQL as a role that can SELECT the columns named in Sources and
//     nothing else, and refuses to run if the role can see or do more. Each
//     pass reads one read-only snapshot and writes what changed to a spool
//     directory, a volume ARTEX does not mount.
//   - The observer runs in C with no network at all. It mounts the spool
//     read-only, validates every batch as untrusted input, and appends the
//     changes to its own hash-chained log.
//
// Sources is the single list of what is observed: the grants the lab applies
// (GrantScript), the collector's queries and the observer's validation are
// all generated from it, so they cannot disagree.
package observer

import (
	"fmt"
	"regexp"
	"strings"
)

// Mode is how a source's changes are found.
type Mode int

const (
	// Appended tables only gain rows: each pass reads rows above the
	// highest id already seen, less a lookback for rows committed out of
	// id order.
	Appended Mode = iota
	// Snapshot tables have rows that change or disappear: each pass reads
	// them all, up to a cap, and compares them with the last pass.
	Snapshot
)

// Source is one ARTEX table, and the columns of it that are observed.
type Source struct {
	Name    string // the table, in schema public
	Key     []string
	Columns []string // the key first, then the rest
	Mode    Mode
	Why     string
}

// Role is the PostgreSQL role the collector connects as.
const Role = "mirage_observer"

// Sources is everything the collector reads, from ARTEX at the pinned
// commit's db/schema.sql. Columns are chosen to show what ARTEX did, not what
// it said: free text that agents write (a finding's summary, evidence and
// report, an activity's detail, a node's payload) is left out, as are
// session identifiers. No table holding accounts, sessions, LLM profiles or
// task credentials is listed, and the collector refuses a role that can read
// one.
var Sources = []Source{
	{
		Name: "tasks", Key: []string{"id"}, Mode: Snapshot,
		Columns: []string{"id", "name", "status", "exploration_id", "timeout_seconds", "created_at", "completed_at", "deleted_at"},
		Why:     "which tasks exist, and their state",
	},
	{
		Name: "findings", Key: []string{"id"}, Mode: Snapshot,
		Columns: []string{"id", "task_id", "node_id", "vulnclass", "name", "severity", "status", "verification_status", "poe_level", "worker", "created_at"},
		Why:     "what ARTEX reported, and how it was dispositioned",
	},
	{
		Name: "exploration_nodes", Key: []string{"id"}, Mode: Snapshot,
		Columns: []string{"id", "exploration_id", "kind", "state", "origin", "owner", "created_at", "updated_at", "completed_at"},
		Why:     "the exploration graph's nodes",
	},
	{
		Name: "exploration_edges", Key: []string{"exploration_id", "src_id", "rel", "dst_id"}, Mode: Snapshot,
		Columns: []string{"exploration_id", "src_id", "rel", "dst_id", "created_at"},
		Why:     "the exploration graph's edges",
	},
	{
		Name: "activity", Key: []string{"id"}, Mode: Appended,
		Columns: []string{"id", "exploration_id", "node_id", "worker", "kind", "tool", "tool_use_id", "is_error", "input_tokens", "output_tokens", "created_at"},
		Why:     "the activity trace: which worker called which tool",
	},
	{
		Name: "tool_usage", Key: []string{"id"}, Mode: Appended,
		Columns: []string{"id", "ts", "tool_key", "agent_key", "task_id", "exploration_id", "intent_id"},
		Why:     "resource usage: tool calls",
	},
	{
		Name: "llm_usage", Key: []string{"id"}, Mode: Appended,
		Columns: []string{"id", "ts", "task_id", "exploration_id", "worker", "model", "latency_ms", "input_tokens", "output_tokens", "status"},
		Why:     "resource usage: model calls and tokens",
	},
}

// source returns the named source.
func source(name string) (Source, bool) {
	for _, s := range Sources {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}

// observed is every observed column, as "table.column".
func observed() map[string]bool {
	m := make(map[string]bool)
	for _, s := range Sources {
		for _, c := range s.Columns {
			m[s.Name+"."+c] = true
		}
	}
	return m
}

// Ident is what a database, table or column name here may be: they are
// written into SQL, so nothing else is accepted.
var Ident = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// GrantScript is the psql script that creates the observer role in ARTEX's
// database and gives it exactly the observed columns. Whatever else the role
// was given (another role's membership, a database, schema, table, sequence
// or column privilege) is taken away first. It reads the role's
// password from MIRAGE_OBSERVER_DB_PASSWORD (\getenv), so the password is
// never on a command line, and it is idempotent: run after every start, it
// first revokes everything and then grants the columns again.
func GrantScript(database string) (string, error) {
	if !Ident.MatchString(database) {
		return "", fmt.Errorf("database name %q is not a plain identifier", database)
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w(`\set ON_ERROR_STOP on`)
	w(`\getenv pw MIRAGE_OBSERVER_DB_PASSWORD`)
	w(`\if :{?pw}`)
	w(`\else`)
	w(`DO $$ BEGIN RAISE EXCEPTION 'MIRAGE_OBSERVER_DB_PASSWORD is not set'; END $$;`)
	w(`\endif`)
	w(`BEGIN;`)
	w(`SELECT 'CREATE ROLE %s' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') \gexec`, Role, Role)
	w(`ALTER ROLE %s WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4 PASSWORD :'pw';`, Role)
	w(`ALTER ROLE %s SET default_transaction_read_only = on;`, Role)
	w(`ALTER ROLE %s SET statement_timeout = '15s';`, Role)
	w(`SELECT format('REVOKE %%I FROM %s', g.rolname) FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = '%s' \gexec`, Role, Role)
	w(`REVOKE ALL ON DATABASE %s FROM %s;`, database, Role)
	w(`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s;`, Role)
	w(`REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %s;`, Role)
	w(`REVOKE ALL ON SCHEMA public FROM %s;`, Role)
	w(`GRANT CONNECT ON DATABASE %s TO %s;`, database, Role)
	w(`GRANT USAGE ON SCHEMA public TO %s;`, Role)
	for _, s := range Sources {
		w(`GRANT SELECT (%s) ON public.%s TO %s;`, strings.Join(s.Columns, ", "), s.Name, Role)
	}
	w(`COMMIT;`)
	return b.String(), nil
}
