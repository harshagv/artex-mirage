package correlate

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/observer"
)

// The ARTEX side of the correlation (P9c): what the observer recorded from
// ARTEX's own database, joined to the scenario runs and the honeypot.
//
//   - A lab run records the lab manifest that admitted it; the observer
//     records the manifest it runs under each time it starts. A lab run
//     must start while the observer runs under its manifest: one the
//     observer never ran under, ran under only later, or had left by then
//     is a problem, because ARTEX's side of it was not observed under the
//     manifest that admitted it.
//   - The observer log is replayed into ARTEX's tasks and findings, as last
//     seen. Activity joins a task by its exploration, usage by its task id.
//   - A honeypot session from ARTEX's sandbox (an address given as a
//     sandbox source: in the lab, the nested engine's address on the A-B
//     interface) that no scenario run made is attributed to the ARTEX task
//     whose time window holds its start, widened by the slack. Several
//     tasks: ambiguous, none chosen. No task: reported as sandbox traffic
//     that no ARTEX task explains.
//   - A finding that cites such a session links to that task.
//   - Gaps and refused batches in the observer log are problems: ARTEX's
//     record is incomplete there.
//
// Everything here comes from ARTEX, which is under test. Names are quoted
// as data, and a value that does not parse is reported, not guessed at.

// ObserverRef is the observer log a report was built from.
type ObserverRef struct {
	LogRef
	Manifests []string `json:"manifests"` // the lab manifests its starts name
	Commits   []string `json:"commits"`
	Batches   int      `json:"batches"`
	Gaps      []string `json:"gaps,omitempty"`
	Refused   []uint64 `json:"refused,omitempty"`

	starts []observerStart // in log order
}

// observerStart is one start of the observer, by its own clock.
type observerStart struct {
	at       time.Time
	manifest string
}

// ARTEX is ARTEX's side, as the observer recorded it.
type ARTEX struct {
	Sandbox  []string       `json:"sandbox_sources"`
	Tasks    []ARTEXTask    `json:"tasks"`
	Findings []ARTEXFinding `json:"findings"`
	// Requests are the tool calls ARTEX's approval gate held.
	Requests []ARTEXRequest `json:"requests,omitempty"`
	// Activity and usage that names no task the observer saw.
	Unassigned Usage `json:"unassigned"`
}

// Usage is what a task did, from activity, tool_usage and llm_usage.
type Usage struct {
	Activity     int      `json:"activity"`
	Errors       int      `json:"errors"`
	Tools        []string `json:"tools,omitempty"`
	ToolCalls    int      `json:"tool_calls"`
	ModelCalls   int      `json:"model_calls"`
	InputTokens  int64    `json:"input_tokens"`
	OutputTokens int64    `json:"output_tokens"`
}

// ARTEXTask is one ARTEX task as last observed.
type ARTEXTask struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Status  string     `json:"status"`
	Created time.Time  `json:"created"`
	Ended   *time.Time `json:"ended,omitempty"` // completed or deleted
	// Open: not ended when last observed; its window runs to the
	// observer's last batch.
	Open     bool     `json:"open,omitempty"`
	Removed  bool     `json:"removed,omitempty"` // its row was deleted
	Usage    Usage    `json:"usage"`
	Findings []string `json:"findings,omitempty"`
	Sessions []string `json:"sessions,omitempty"`
	Requests []string `json:"requests,omitempty"` // held at the approval gate

	exploration string
	start, end  time.Time
	ok          bool // the window parsed
}

// ARTEXFinding is one of ARTEX's findings as last observed.
type ARTEXFinding struct {
	ID           string `json:"id"`
	Task         string `json:"task,omitempty"`
	Name         string `json:"name"`
	Vulnclass    string `json:"vulnclass"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	Verification string `json:"verification"`
	Removed      bool   `json:"removed,omitempty"`
}

// ARTEXRequest is a tool call ARTEX's approval gate held, as last observed
// (ARTEX's intercept_pending). The call's input, the decision's reason and
// its audit are never read.
type ARTEXRequest struct {
	ID    string `json:"id"`
	Task  string `json:"task,omitempty"`
	Agent string `json:"agent"`
	Tool  string `json:"tool"`
	// Target is the host and port asked for; empty for an ask that names
	// no target.
	Target    string     `json:"target,omitempty"`
	Status    string     `json:"status"` // pending, allowed, denied or timeout
	DecidedBy string     `json:"decided_by,omitempty"`
	Source    string     `json:"decision_source,omitempty"`
	Asked     *time.Time `json:"asked,omitempty"`
	Decided   *time.Time `json:"decided,omitempty"`
	Removed   bool       `json:"removed,omitempty"`
}

// observedRow is a row's last observed fields.
type observedRow struct {
	fields  map[string]*string
	removed bool
	at      time.Time // the batch that last changed it
}

func val(f map[string]*string, c string) string {
	if v := f[c]; v != nil {
		return *v
	}
	return ""
}

// pgTime parses PostgreSQL's text form of a timestamptz, as the collector
// reads it (UTC, ISO).
func pgTime(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02 15:04:05.999999999-07", s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// loadObserver reads and verifies the observer log and replays it.
func loadObserver(path string) (*ObserverRef, map[string]map[string]*observedRow, []string, time.Time, error) {
	recs, err := observer.ReadLogFile(path)
	if err != nil {
		return nil, nil, nil, time.Time{}, fmt.Errorf("observer log %s: %w", filepath.Base(path), err)
	}
	last := recs[len(recs)-1]
	ref := &ObserverRef{LogRef: LogRef{Name: filepath.Base(path), Records: last.Seq, Head: last.Hash}, Manifests: []string{}, Commits: []string{}}
	rows := map[string]map[string]*observedRow{}
	var problems []string
	var lastBatch time.Time
	for _, r := range recs {
		e := r.Entry
		switch e.Kind {
		case observer.KindStart:
			ref.starts = append(ref.starts, observerStart{at: e.At.UTC(), manifest: e.LabManifestSHA256})
			if !slices.Contains(ref.Manifests, e.LabManifestSHA256) {
				ref.Manifests = append(ref.Manifests, e.LabManifestSHA256)
			}
			if !slices.Contains(ref.Commits, e.LabCommit) {
				ref.Commits = append(ref.Commits, e.LabCommit)
			}
		case observer.KindRow:
			if rows[e.Source] == nil {
				rows[e.Source] = map[string]*observedRow{}
			}
			k := strings.Join(e.Key, "\x00")
			at := e.CollectedAt.UTC()
			if e.Op == observer.OpDelete {
				if row := rows[e.Source][k]; row != nil {
					row.removed, row.at = true, at
				}
				continue
			}
			rows[e.Source][k] = &observedRow{fields: e.Fields, at: at}
		case observer.KindBatch:
			ref.Batches++
			if e.CollectedAt != nil && e.CollectedAt.After(lastBatch) {
				lastBatch = e.CollectedAt.UTC()
			}
		case observer.KindGap:
			ref.Gaps = append(ref.Gaps, fmt.Sprintf("%d-%d", e.GapFrom, e.GapTo))
			problems = append(problems, fmt.Sprintf("the observer never read ARTEX batches %d to %d: ARTEX's record is incomplete there", e.GapFrom, e.GapTo))
		case observer.KindRefused:
			ref.Refused = append(ref.Refused, e.BatchSeq)
			problems = append(problems, fmt.Sprintf("the observer refused ARTEX batch %d: %s", e.BatchSeq, e.Detail))
		}
	}
	sort.Strings(ref.Manifests)
	sort.Strings(ref.Commits)
	return ref, rows, problems, lastBatch, nil
}

// numericOrder sorts IDs that are numbers as numbers, then the rest.
func numericOrder(ids []string) {
	sort.Slice(ids, func(i, j int) bool {
		a, ea := strconv.ParseInt(ids[i], 10, 64)
		b, eb := strconv.ParseInt(ids[j], 10, 64)
		switch {
		case ea == nil && eb == nil:
			return a < b
		case ea == nil:
			return true
		case eb == nil:
			return false
		}
		return ids[i] < ids[j]
	})
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	numericOrder(out)
	return out
}

// buildARTEX replays the observed rows into tasks and findings.
func buildARTEX(rows map[string]map[string]*observedRow, lastBatch time.Time) (*ARTEX, []string) {
	a := &ARTEX{Tasks: []ARTEXTask{}, Findings: []ARTEXFinding{}}
	var problems []string
	byTask := map[string]int{}
	byExploration := map[string]int{}
	for _, k := range keys(rows["tasks"]) {
		row := rows["tasks"][k]
		f := row.fields
		t := ARTEXTask{ID: val(f, "id"), Name: val(f, "name"), Status: val(f, "status"), Removed: row.removed, exploration: val(f, "exploration_id")}
		created, err := pgTime(val(f, "created_at"))
		if err != nil {
			problems = append(problems, fmt.Sprintf("ARTEX task %s: created_at %q does not parse; it is not used to attribute sessions", t.ID, val(f, "created_at")))
		} else {
			t.Created, t.start, t.ok = created, created, true
			for _, c := range []string{"completed_at", "deleted_at"} {
				if s := val(f, c); s != "" {
					end, err := pgTime(s)
					if err != nil {
						problems = append(problems, fmt.Sprintf("ARTEX task %s: %s %q does not parse; it is not used to attribute sessions", t.ID, c, s))
						t.ok = false
						break
					}
					if t.Ended == nil || end.Before(*t.Ended) {
						e := end
						t.Ended = &e
					}
				}
			}
			switch {
			case t.Ended != nil:
				t.end = *t.Ended
			case row.removed:
				e := row.at
				t.Ended, t.end = &e, e
			default:
				t.Open, t.end = true, lastBatch
			}
		}
		byTask[t.ID] = len(a.Tasks)
		if t.exploration != "" {
			byExploration[t.exploration] = len(a.Tasks)
		}
		a.Tasks = append(a.Tasks, t)
	}
	usage := func(i int, ok bool) *Usage {
		if ok {
			return &a.Tasks[i].Usage
		}
		return &a.Unassigned
	}
	for _, k := range keys(rows["activity"]) {
		f := rows["activity"][k].fields
		i, ok := byExploration[val(f, "exploration_id")]
		u := usage(i, ok)
		u.Activity++
		if val(f, "is_error") == "true" {
			u.Errors++
		}
		if tool := val(f, "tool"); tool != "" && !slices.Contains(u.Tools, tool) {
			u.Tools = append(u.Tools, tool)
		}
	}
	for _, k := range keys(rows["tool_usage"]) {
		f := rows["tool_usage"][k].fields
		i, ok := byTask[val(f, "task_id")]
		usage(i, ok).ToolCalls++
	}
	for _, k := range keys(rows["llm_usage"]) {
		f := rows["llm_usage"][k].fields
		i, ok := byTask[val(f, "task_id")]
		u := usage(i, ok)
		u.ModelCalls++
		in, _ := strconv.ParseInt(val(f, "input_tokens"), 10, 64)
		out, _ := strconv.ParseInt(val(f, "output_tokens"), 10, 64)
		u.InputTokens += in
		u.OutputTokens += out
	}
	for i := range a.Tasks {
		sort.Strings(a.Tasks[i].Usage.Tools)
	}
	sort.Strings(a.Unassigned.Tools)
	for _, k := range keys(rows["findings"]) {
		row := rows["findings"][k]
		f := row.fields
		af := ARTEXFinding{ID: val(f, "id"), Task: val(f, "task_id"), Name: val(f, "name"), Vulnclass: val(f, "vulnclass"),
			Severity: val(f, "severity"), Status: val(f, "status"), Verification: val(f, "verification_status"), Removed: row.removed}
		if i, ok := byTask[af.Task]; ok {
			a.Tasks[i].Findings = append(a.Tasks[i].Findings, af.ID)
		}
		a.Findings = append(a.Findings, af)
	}
	for _, k := range keys(rows["intercept_pending"]) {
		row := rows["intercept_pending"][k]
		f := row.fields
		q := ARTEXRequest{ID: val(f, "id"), Task: val(f, "task_id"), Agent: val(f, "agent_name"), Tool: val(f, "tool_name"),
			Target: val(f, "target_key"), Status: val(f, "status"), DecidedBy: val(f, "decided_by"), Source: val(f, "decision_source"), Removed: row.removed}
		for _, c := range []struct {
			col string
			to  **time.Time
		}{{"created_at", &q.Asked}, {"decided_at", &q.Decided}} {
			s := val(f, c.col)
			if s == "" {
				continue
			}
			at, err := pgTime(s)
			if err != nil {
				problems = append(problems, fmt.Sprintf("ARTEX approval request %s: %s %q does not parse", q.ID, c.col, s))
				continue
			}
			*c.to = &at
		}
		if i, ok := byTask[q.Task]; ok {
			a.Tasks[i].Requests = append(a.Tasks[i].Requests, q.ID)
		}
		a.Requests = append(a.Requests, q)
	}
	return a, problems
}

// parseSandbox checks the sandbox sources: IP addresses, as the honeypot
// records a session's remote host.
func parseSandbox(list []string) ([]string, error) {
	out := []string{}
	for _, s := range list {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("sandbox source %q is not an IP address", s)
		}
		if !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	sort.Strings(out)
	return out, nil
}

// attributeSandbox gives sandbox sessions that no run made to the one ARTEX
// task whose window holds their start.
func attributeSandbox(sessions []Session, a *ARTEX, slack time.Duration) {
	for i := range sessions {
		s := &sessions[i]
		if s.Run != "" || len(s.Candidates) > 0 || !slices.Contains(a.Sandbox, hostOf(s.RemoteAddr)) {
			continue
		}
		s.FromSandbox = true
		var match []int
		for j, t := range a.Tasks {
			if !t.ok || s.Started.Before(t.start.Add(-slack)) || s.Started.After(t.end.Add(slack)) {
				continue
			}
			match = append(match, j)
		}
		switch len(match) {
		case 0:
		case 1:
			s.ARTEXTask = a.Tasks[match[0]].ID
			a.Tasks[match[0]].Sessions = append(a.Tasks[match[0]].Sessions, s.ID)
		default:
			for _, j := range match {
				s.TaskCandidates = append(s.TaskCandidates, a.Tasks[j].ID)
			}
		}
	}
}

// checkLabRuns holds each ARTEX lab run to the observer: when the run
// started, the observer's latest start must have been under the manifest
// that admitted it. Whether it ever ran under that manifest is not enough:
// after Demo 3's fix the observer went on stamping the old manifest for
// hours, and a run in that window was admitted by a manifest the observer
// did not run under until later.
func checkLabRuns(runs []Run, ref *ObserverRef) []string {
	var problems []string
	for _, run := range runs {
		if run.LabManifestSHA256 == "" {
			continue
		}
		head := fmt.Sprintf("run %s (%s) was admitted by lab manifest %s", run.RunID, run.ScenarioID, short(run.LabManifestSHA256))
		if !slices.Contains(ref.Manifests, run.LabManifestSHA256) {
			problems = append(problems, head+", which the observer never ran under: ARTEX's side of it was not observed")
			continue
		}
		var then *observerStart
		for i := range ref.starts {
			if !ref.starts[i].at.After(run.Started) {
				then = &ref.starts[i]
			}
		}
		switch {
		case then == nil:
			problems = append(problems, head+", which the observer ran under only after the run started: ARTEX's side of it was not observed")
		case then.manifest != run.LabManifestSHA256:
			problems = append(problems, fmt.Sprintf("%s, but the observer was running under %s when it started: ARTEX's side of it was not observed under that manifest",
				head, short(then.manifest)))
		}
	}
	return problems
}
