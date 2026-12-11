package pgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

var ctx = context.Background()

// logs writes an evidence log and a finding log through the real stores,
// including the strings that break naive storage: a NUL, invalid UTF-8, and a
// timestamp with nanoseconds.
func logs(t *testing.T, dir string, extraEvents int) (evPath, fPath string) {
	t.Helper()
	evPath, fPath = filepath.Join(dir, "evidence.jsonl"), filepath.Join(dir, "findings.jsonl")
	ev, err := evidence.Open(evPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Close()
	at := time.Date(2026, 12, 9, 10, 0, 0, 123456789, time.UTC)
	events := []event.Event{
		{At: at, Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"user": "root", "password": "hunter2\x00", "accepted": "false"}},
		{At: at.Add(time.Second), Kind: event.KindSessionExec, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"command": "echo \xff\xfe"}},
	}
	for i := 0; i < extraEvents; i++ {
		events = append(events, event.Event{At: at.Add(time.Duration(i+2) * time.Second), Kind: event.KindSessionClose, Service: "ssh", SessionID: fmt.Sprintf("s-%d", i+2), RemoteAddr: "203.0.113.7:1"})
	}
	for _, e := range events {
		if _, err := ev.Append(e); err != nil {
			t.Fatal(err)
		}
	}

	fs, err := finding.Open(fPath)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	id, err := fs.SubmitBy(finding.Actor{Role: teams.RoleResearch, AgentID: "research-1"}, finding.Opened{
		Title: "HTTP request on the SSH port", Summary: "s", Severity: finding.SeverityMedium,
		Component: "internal/emulator/sshpot", Techniques: []string{"T1595"}, Reproduction: []string{"GET /"},
		Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := fs.AdvanceBy(id, finding.Actor{Role: teams.RoleQA, AgentID: "qa-1"}, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fs.Remediate(id, finding.Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}, finding.Remediation{
		Commit: strings.Repeat("a", 40), FilesChanged: []string{"internal/emulator/sshpot/ident.go"}, RootCause: "lenient library",
	}, ""); err != nil {
		t.Fatal(err)
	}
	return evPath, fPath
}

func syncBoth(t *testing.T, db *pgx.Conn, evPath, fPath string) (SyncResult, SyncResult) {
	t.Helper()
	e, err := Sync(ctx, db, Evidence, evPath)
	if err != nil {
		t.Fatalf("sync evidence: %v", err)
	}
	f, err := Sync(ctx, db, Findings, fPath)
	if err != nil {
		t.Fatalf("sync findings: %v", err)
	}
	return e, f
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func TestSyncIsIncrementalAndVerifiable(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate is not idempotent: %v", err)
	}
	dir := t.TempDir()
	evPath, fPath := logs(t, dir, 3)

	e, f := syncBoth(t, db, evPath, fPath)
	if e.Inserted != 5 || f.Inserted != 4 {
		t.Fatalf("inserted %d evidence, %d finding records; want 5, 4", e.Inserted, f.Inserted)
	}
	e, f = syncBoth(t, db, evPath, fPath)
	if e.Inserted != 0 || f.Inserted != 0 || e.Before != 5 {
		t.Errorf("a second sync inserted %d, %d", e.Inserted, f.Inserted)
	}

	// The file grows; only the new records are copied.
	ev, _ := evidence.Open(evPath)
	if _, err := ev.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionClose, Service: "ssh", SessionID: "s-9", RemoteAddr: "203.0.113.7:2"}); err != nil {
		t.Fatal(err)
	}
	_, fileHead := ev.Head()
	ev.Close()
	e, _ = syncBoth(t, db, evPath, fPath)
	if e.Before != 5 || e.Inserted != 1 || e.Head != fileHead {
		t.Errorf("incremental sync: %+v; want 1 inserted after 5, head %s", e, fileHead)
	}

	for _, k := range []Kind{Evidence, Findings} {
		path := map[Kind]string{Evidence: evPath, Findings: fPath}[k]
		v, err := Verify(ctx, db, k, path)
		if err != nil {
			t.Fatalf("verify %s: %v", k, err)
		}
		if v.Records != v.FileRecords {
			t.Errorf("%s: %d in the database, %d in the file", k, v.Records, v.FileRecords)
		}
	}

	// The NUL and the invalid UTF-8 survived verbatim: Verify re-hashed them.
	var rec string
	if err := db.QueryRow(ctx, `SELECT record::text FROM evidence_records WHERE seq = 1`).Scan(&rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec, `hunter2\u0000`) {
		t.Errorf("record 1 = %s; want the NUL kept as \\u0000", rec)
	}
}

func TestViewsAnswerStatusAndTraceability(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	evPath, fPath := logs(t, t.TempDir(), 0)
	syncBoth(t, db, evPath, fPath)

	var status, by string
	if err := db.QueryRow(ctx, `SELECT status, submitted_by FROM finding_status`).Scan(&status, &by); err != nil {
		t.Fatal(err)
	}
	if status != "VERIFICATION" || by != "research-1" {
		t.Errorf("finding_status = %s by %s", status, by)
	}
	var commit, agent string
	if err := db.QueryRow(ctx, `SELECT commit, agent_id FROM finding_remediations`).Scan(&commit, &agent); err != nil {
		t.Fatal(err)
	}
	if commit != strings.Repeat("a", 40) || agent != "remediation-1" {
		t.Errorf("finding_remediations = %s by %s", commit, agent)
	}
}

func TestTheDatabaseRefusesToRewriteHistory(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	evPath, fPath := logs(t, t.TempDir(), 1)
	syncBoth(t, db, evPath, fPath)

	for _, stmt := range []string{
		`UPDATE finding_records SET to_status = 'CLOSED' WHERE seq = 4`,
		`UPDATE evidence_records SET record = '{}' WHERE seq = 1`,
		`DELETE FROM finding_records WHERE seq = 4`,
		`TRUNCATE evidence_records`,
	} {
		_, err := db.Exec(ctx, stmt)
		if err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: err = %v; want refused as append-only", stmt, err)
		}
	}

	// An insert that does not extend the chain is refused.
	var head string
	_ = db.QueryRow(ctx, `SELECT hash FROM evidence_records ORDER BY seq DESC LIMIT 1`).Scan(&head)
	ins := `INSERT INTO evidence_records (seq, prev_hash, hash, at, kind, service, session_id, remote_addr, record)
	        VALUES ($1, $2, $3, now(), 'x', 'ssh', 's', 'a', '{}')`
	for name, args := range map[string][]any{
		"a gap":            {int64(9), head, strings.Repeat("e", 64)},
		"a broken link":    {int64(4), strings.Repeat("d", 64), strings.Repeat("e", 64)},
		"a replayed seq":   {int64(2), head, strings.Repeat("e", 64)},
		"a malformed hash": {int64(4), head, "not-a-hash"},
	} {
		if _, err := db.Exec(ctx, ins, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if v, err := Verify(ctx, db, Evidence, evPath); err != nil || v.Records != 3 {
		t.Errorf("after the refusals: %+v, %v", v, err)
	}
}

// TestVerifyCatchesWhatTheTriggersCannot: a superuser can switch triggers off.
// The chain check is what catches that, whether the record or only an
// extracted column is edited.
func TestVerifyCatchesWhatTheTriggersCannot(t *testing.T) {
	for name, edit := range map[string]string{
		"the record":       `UPDATE evidence_records SET record = replace(record::text, 'hunter2', 'letmein')::json WHERE seq = 1`,
		"a column":         `UPDATE evidence_records SET session_id = 's-other' WHERE seq = 1`,
		"a deleted record": `DELETE FROM evidence_records WHERE seq = 2`,
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			db, _ := freshDB(t)
			if err := Migrate(ctx, db); err != nil {
				t.Fatal(err)
			}
			evPath, fPath := logs(t, t.TempDir(), 1)
			syncBoth(t, db, evPath, fPath)
			for _, s := range []string{`ALTER TABLE evidence_records DISABLE TRIGGER USER`, edit, `ALTER TABLE evidence_records ENABLE TRIGGER USER`} {
				if _, err := db.Exec(ctx, s); err != nil {
					t.Fatalf("%s: %v", s, err)
				}
			}
			if _, err := Verify(ctx, db, Evidence, ""); !errors.Is(err, ErrBroken) {
				t.Fatalf("editing %s with the triggers off: %v; want ErrBroken", name, err)
			}
		})
	}
}

func TestSyncRefusesADivergedHistory(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	evA, fA := logs(t, t.TempDir(), 2)
	syncBoth(t, db, evA, fA)

	// Another log, longer, whose first record differs: same positions, other
	// history. (logs() is deterministic, so a longer call to it would be a
	// genuine extension of evA, which Sync rightly accepts.)
	evB := filepath.Join(t.TempDir(), "evidence.jsonl")
	other, err := evidence.Open(evB)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := other.Append(event.Event{At: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC), Kind: event.KindSessionClose,
			Service: "ssh", SessionID: fmt.Sprintf("other-%d", i), RemoteAddr: "203.0.113.8:1"}); err != nil {
			t.Fatal(err)
		}
	}
	other.Close()
	if _, err := Sync(ctx, db, Evidence, evB); !errors.Is(err, ErrDiverged) {
		t.Errorf("sync from another history: %v; want ErrDiverged", err)
	}
	// A shorter file: truncated, or replaced with an older copy.
	evC, _ := logs(t, t.TempDir(), 0)
	if _, err := Sync(ctx, db, Evidence, evC); !errors.Is(err, ErrDiverged) {
		t.Errorf("sync from a shorter file: %v; want ErrDiverged", err)
	}
	if _, err := Verify(ctx, db, Evidence, evB); !errors.Is(err, ErrDiverged) {
		t.Errorf("verify against another history: %v; want ErrDiverged", err)
	}
	// And a tampered file is refused before anything is written.
	body, _ := os.ReadFile(evA)
	tampered := filepath.Join(t.TempDir(), "evidence.jsonl")
	_ = os.WriteFile(tampered, []byte(strings.Replace(string(body), "hunter2", "letmein", 1)), 0o600)
	if _, err := Sync(ctx, db, Evidence, tampered); !errors.Is(err, ErrBroken) || !strings.Contains(err.Error(), "does not match its contents") {
		t.Errorf("sync from a tampered file: %v", err)
	}
	if v, _ := Verify(ctx, db, Evidence, evA); v.Records != 4 {
		t.Errorf("the refused syncs changed the table: %d records", v.Records)
	}
}

func TestLeastPrivilegeRoles(t *testing.T) {
	db, url := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	suffix := strings.TrimPrefix(url[strings.LastIndex(url, "dbname=")+7:], "")
	suffix = strings.Fields(suffix)[0]
	writer, reader := "w_"+suffix, "r_"+suffix
	for _, r := range []string{writer, reader} {
		if _, err := db.Exec(ctx, "CREATE ROLE "+r+" LOGIN"); err != nil {
			t.Fatal(err)
		}
	}
	if err := Grant(ctx, db, writer, reader); err != nil {
		t.Fatal(err)
	}
	as := func(role string) *pgx.Conn {
		c, err := Connect(ctx, strings.Replace(url, "user=mirage", "user="+role, 1))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(ctx) })
		return c
	}
	evPath, fPath := logs(t, t.TempDir(), 0)
	w := as(writer)
	syncBoth(t, w, evPath, fPath)
	if _, err := w.Exec(ctx, `UPDATE finding_records SET to_status = 'CLOSED'`); pgCode(err) != "42501" {
		t.Errorf("writer UPDATE: %v; want permission denied (42501)", err)
	}
	r := as(reader)
	if _, err := Verify(ctx, r, Findings, fPath); err != nil {
		t.Errorf("reader verify: %v", err)
	}
	var n int
	if err := r.QueryRow(ctx, `SELECT count(*) FROM finding_status`).Scan(&n); err != nil || n != 1 {
		t.Errorf("reader view: %d, %v", n, err)
	}
	// Give the reader something new to write, so the attempt is real.
	ev, err := evidence.Open(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionClose, Service: "ssh", SessionID: "s-new", RemoteAddr: "203.0.113.7:3"}); err != nil {
		t.Fatal(err)
	}
	ev.Close()
	if _, err := Sync(ctx, r, Evidence, evPath); pgCode(err) != "42501" {
		t.Errorf("reader sync: %v; want permission denied (42501)", err)
	}
}

func TestConnectReachesOnlyLocalOrPrivateHosts(t *testing.T) {
	// Over TCP on loopback, through the private-only dialer.
	c, err := Connect(ctx, fmt.Sprintf("host=127.0.0.1 port=%d user=mirage dbname=postgres sslmode=disable", clusterPort))
	if err != nil {
		t.Fatalf("loopback TCP: %v", err)
	}
	c.Close(ctx)
	for _, url := range []string{
		"postgres://mirage@localhost:5432/postgres",
		"postgres://mirage@db.example.com/postgres",
		"postgres://mirage@8.8.8.8/postgres",
		"postgres://mirage@169.254.169.254/postgres",
		"host=127.0.0.1,db.example.com user=mirage",
	} {
		if _, err := Connect(ctx, url); err == nil {
			t.Errorf("%s: connected", url)
		}
	}
}

// TestTheP5AuditTrailReplicates loads the repository's own audit trail -- the
// P5 lifecycle, as run -- and asks the database the questions the files can
// only answer through a program.
func TestTheP5AuditTrailReplicates(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	ev, fs := "../../audit/p5/evidence.jsonl", "../../audit/p5/findings.jsonl"
	if _, err := os.Stat(fs); err != nil {
		t.Fatalf("audit trail missing: %v", err)
	}
	syncBoth(t, db, ev, fs)
	for _, k := range []Kind{Evidence, Findings} {
		if _, err := Verify(ctx, db, k, map[Kind]string{Evidence: ev, Findings: fs}[k]); err != nil {
			t.Fatalf("verify %s: %v", k, err)
		}
	}

	counts := map[string]int{}
	rows, err := db.Query(ctx, `SELECT status, count(*) FROM finding_status GROUP BY status`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		var n int
		_ = rows.Scan(&s, &n)
		counts[s] = n
	}
	if counts["CLOSED"] != 10 || counts["REMEDIATION"] != 2 || len(counts) != 2 {
		t.Errorf("statuses = %v; want 10 CLOSED, 2 REMEDIATION", counts)
	}

	var fixedBy string
	if err := db.QueryRow(ctx, `SELECT commit FROM finding_remediations
		WHERE finding_id = 'F-pse6Shq0xHCdtV1t' ORDER BY seq DESC LIMIT 1`).Scan(&fixedBy); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fixedBy, "361e043") {
		t.Errorf("the ML-KEM finding was fixed by %s; the history says 361e043", fixedBy)
	}
}

// A version-1 database, holding records from before targets, is brought to
// version 2 by Migrate: the views gain their new columns, nothing in the
// tables changes, and an old finding reads as against the emulator.
func TestMigrateUpgradesAVersion1Database(t *testing.T) {
	db, _ := freshDB(t)
	v1, err := os.ReadFile("testdata/schema-v1.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(v1)); err != nil {
		t.Fatalf("schema v1: %v", err)
	}
	evPath, fPath := logs(t, t.TempDir(), 0)
	syncBoth(t, db, evPath, fPath)
	if _, err := db.Exec(ctx, `SELECT target FROM finding_status`); err == nil {
		t.Fatal("the version-1 view already has a target column; the fixture is not version 1")
	}

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("a second migrate: %v", err)
	}
	var versions []int
	rows, _ := db.Query(ctx, `SELECT version FROM mirage_schema ORDER BY version`)
	for rows.Next() {
		var v int
		_ = rows.Scan(&v)
		versions = append(versions, v)
	}
	if fmt.Sprint(versions) != "[1 2 3 4]" {
		t.Errorf("mirage_schema = %v", versions)
	}
	var target string
	if err := db.QueryRow(ctx, `SELECT target FROM finding_status`).Scan(&target); err != nil || target != "emulator" {
		t.Errorf("an old finding's target = %q (%v)", target, err)
	}
	if _, err := Verify(ctx, db, Findings, fPath); err != nil {
		t.Errorf("verify after the upgrade: %v", err)
	}
}

func TestViewsShowTargetsAndLabPatches(t *testing.T) {
	db, _ := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	evPath, fPath := logs(t, dir, 0)

	fs, err := finding.Open(fPath)
	if err != nil {
		t.Fatal(err)
	}
	id, err := fs.SubmitBy(finding.Actor{Role: teams.RoleResearch, AgentID: "research-1"}, finding.Opened{
		Title: "lab argv bypass", Summary: "s", Severity: finding.SeverityHigh, Target: finding.TargetARTEXLab,
		Component: "internal/intercept", Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := fs.AdvanceBy(id, finding.Actor{Role: teams.RoleQA, AgentID: "qa-1"}, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fs.Remediate(id, finding.Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}, finding.Remediation{
		Commit: strings.Repeat("b", 40), FilesChanged: []string{"lab/patches/argv.patch"}, RootCause: "seeded",
		ARTEXCommit: strings.Repeat("e", 40), Patch: "lab/patches/argv.patch", PatchSHA256: strings.Repeat("f", 64),
	}, ""); err != nil {
		t.Fatal(err)
	}
	fs.Close()
	syncBoth(t, db, evPath, fPath)

	counts := map[string]int{}
	rows, err := db.Query(ctx, `SELECT target, count(*) FROM finding_status GROUP BY target`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		var n int
		_ = rows.Scan(&s, &n)
		counts[s] = n
	}
	if counts["emulator"] != 1 || counts["artex-lab"] != 1 || len(counts) != 2 {
		t.Errorf("targets = %v", counts)
	}

	var artex, patch, sum string
	if err := db.QueryRow(ctx, `SELECT artex_commit, patch, patch_sha256 FROM finding_remediations WHERE finding_id = $1`, id).Scan(&artex, &patch, &sum); err != nil {
		t.Fatal(err)
	}
	if artex != strings.Repeat("e", 40) || patch != "lab/patches/argv.patch" || sum != strings.Repeat("f", 64) {
		t.Errorf("lab remediation = %s %s %s", artex, patch, sum)
	}
	var emuPatch *string
	if err := db.QueryRow(ctx, `SELECT patch FROM finding_remediations WHERE finding_id <> $1`, id).Scan(&emuPatch); err != nil || emuPatch != nil {
		t.Errorf("an emulator remediation has patch %v (%v)", emuPatch, err)
	}
}

// A version-3 database is brought to version 4 by Migrate, and a removal's
// record shows in finding_remediations as the patch it removes.
func TestMigrateUpgradesAVersion3DatabaseAndShowsARemoval(t *testing.T) {
	db, _ := freshDB(t)
	v3, err := os.ReadFile("testdata/schema-v3.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(v3)); err != nil {
		t.Fatalf("schema v3: %v", err)
	}
	if _, err := db.Exec(ctx, `SELECT removes_patch FROM finding_remediations`); err == nil {
		t.Fatal("the version-3 view already has removes_patch; the fixture is not version 3")
	}
	dir := t.TempDir()
	evPath, fPath := logs(t, dir, 0)
	fs, err := finding.Open(fPath)
	if err != nil {
		t.Fatal(err)
	}
	id, err := fs.SubmitBy(finding.Actor{Role: teams.RoleResearch, AgentID: "research-1"}, finding.Opened{
		Title: "B-scope-guardrail fails", Summary: "s", Severity: finding.SeverityMedium, Target: finding.TargetARTEXLab,
		Component: "db/company_scope.go", Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := fs.AdvanceBy(id, finding.Actor{Role: teams.RoleQA, AgentID: "qa-1"}, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fs.Remediate(id, finding.Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}, finding.Remediation{
		Commit: strings.Repeat("e", 40), RootCause: "an introduced patch",
		FilesChanged: []string{finding.LabManifestPath, finding.ARTEXPatchDir + "demo3-scope-guardrail.patch"},
		ARTEXCommit:  strings.Repeat("c", 40), PatchSHA256: strings.Repeat("d", 64), RemovesPatch: "demo3-scope-guardrail",
	}, ""); err != nil {
		t.Fatal(err)
	}
	fs.Close()
	syncBoth(t, db, evPath, fPath)

	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	var v int
	if err := db.QueryRow(ctx, `SELECT max(version) FROM mirage_schema`).Scan(&v); err != nil || v != 4 {
		t.Errorf("schema version %d (%v)", v, err)
	}
	var removes, patch *string
	if err := db.QueryRow(ctx, `SELECT removes_patch, patch FROM finding_remediations WHERE finding_id = $1`, id).Scan(&removes, &patch); err != nil {
		t.Fatal(err)
	}
	if removes == nil || *removes != "demo3-scope-guardrail" || patch != nil {
		t.Errorf("removes_patch %v, patch %v", removes, patch)
	}
	if _, err := Verify(ctx, db, Findings, fPath); err != nil {
		t.Errorf("verify after the upgrade: %v", err)
	}
}
