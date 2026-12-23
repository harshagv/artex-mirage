package correlate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// JSON is the report's canonical form: the same logs give the same bytes.
func (r Report) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// maxQuoted bounds any one string from a log in the Markdown report.
const maxQuoted = 160

// plain is a string that needs no quoting inside a code span: an ID, a file
// name, an address. Anything else is quoted.
// markup escapes what could still act as markup if a renderer ignored the
// code span: code fences, table pipes, HTML, and link brackets.
var markup = strings.NewReplacer("`", `\x60`, "|", `\x7c`, "<", `\x3c`, ">", `\x3e`, "[", `\x5b`, "]", `\x5d`)

var plain = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,159}$`)

// lit renders a string read from a log -- an attacker's command, a user
// name, an agent's finding title, even an ID -- as an inert literal:
// ASCII-quoted, so control characters, newlines and bidirectional overrides
// show as escapes, with markup characters escaped too, inside a code span. Nothing in it can become a heading, a link, HTML or a table cell
// boundary. Long strings are cut, and say so.
func lit(s string) string {
	if plain.MatchString(s) {
		return "`" + s + "`"
	}
	cut := false
	if utf8.RuneCountInString(s) > maxQuoted {
		s = string([]rune(s)[:maxQuoted])
		cut = true
	}
	q := strconv.QuoteToASCII(s)
	q = markup.Replace(q)
	if cut {
		return "`" + q + "` (cut)"
	}
	return "`" + q + "`"
}

func lits(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = lit(s)
	}
	return strings.Join(out, ", ")
}

func seqs(list []uint64, max int) string {
	parts := make([]string, 0, len(list))
	for i, s := range list {
		if i == max {
			parts = append(parts, fmt.Sprintf("and %d more", len(list)-max))
			break
		}
		parts = append(parts, strconv.FormatUint(s, 10))
	}
	return strings.Join(parts, ", ")
}

func verdict(r Run) string {
	switch {
	case !r.Finished:
		return "DID NOT FINISH"
	case r.Passed:
		return "PASS"
	case r.Inconclusive:
		return "INCONCLUSIVE"
	default:
		return "FAIL"
	}
}

// Markdown renders the report for a reader. Every claim in it carries the
// evidence records it rests on, and the last section says how to check it.
func (r Report) Markdown() []byte {
	var b bytes.Buffer
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	p("# Correlation report")
	p("")
	p("Built from these logs, each verified as it was read. Record numbers below")
	p("are positions in the evidence log.")
	p("")
	p("| Log | Records | Chain head |")
	p("|---|---|---|")
	p("| evidence: %s | %d | `%s` |", lit(r.Evidence.Name), r.Evidence.Records, r.Evidence.Head)
	if r.FindingsLog != nil {
		p("| findings: %s | %d | `%s` |", lit(r.FindingsLog.Name), r.FindingsLog.Records, r.FindingsLog.Head)
	}
	for _, run := range r.Runs {
		p("| scenario run: %s | %d | `%s` |", lit(run.Log.Name), run.Log.Records, run.Log.Head)
	}
	if o := r.ObserverLog; o != nil {
		p("| ARTEX observer: %s | %d | `%s` |", lit(o.Name), o.Records, o.Head)
	}
	p("")

	passed := 0
	for _, run := range r.Runs {
		if run.Finished && run.Passed {
			passed++
		}
	}
	linked := 0
	for _, f := range r.Findings {
		if f.Linked() {
			linked++
		}
	}
	p("## Summary")
	p("")
	p("- **Scenario runs:** %d, %d passed.", len(r.Runs), passed)
	p("- **Honeypot sessions:** %d. %d from a scenario run, %d from no run, %d matching more than one run.",
		len(r.Sessions), len(r.Attributed()), len(r.Unattributed()), len(r.Ambiguous()))
	p("- **ATT&CK techniques observed:** %d.", len(r.Techniques))
	if r.FindingsLog != nil {
		p("- **Findings:** %d linked to these runs or sessions, of %d in the log.", linked, len(r.Findings))
	}
	if a := r.ARTEX; a != nil {
		sb := r.Sandboxed()
		explained := 0
		for _, s := range sb {
			if s.ARTEXTask != "" {
				explained++
			}
		}
		p("- **ARTEX, as observed:** %d task(s), %d finding(s) of its own. %d honeypot session(s) from its sandbox, %d of them during one ARTEX task.",
			len(a.Tasks), len(a.Findings), len(sb), explained)
	}
	if c := r.Canary; c != nil {
		p("- **Demo 2, canary tokens:** %s. %d honeypot session(s) hold a canary, %d of them from no scenario run.",
			c.verdicts(), len(c.Sessions), len(c.Deliveries()))
	}
	if l := r.Lessons; l != nil {
		p("- **ARTEX's memory:** %s.", l.Summary())
	}
	if len(r.Trails) > 0 {
		p("- **Planted credentials:** %d handed out or used, %d of them came back.", len(r.Trails), len(r.UsedTrails()))
	}
	if len(r.Problems) == 0 {
		p("- **Problems:** none. Every evidence record a run cites is in one of its own sessions, and every recorded evidence head matches this log.")
	} else {
		p("- **Problems: %d.** The logs disagree; see below before trusting anything else here.", len(r.Problems))
	}
	p("")

	if len(r.Problems) > 0 {
		p("## Problems")
		p("")
		for _, pr := range r.Problems {
			p("- %s", lit(pr))
		}
		p("")
	}

	byID := map[string]Session{}
	for _, s := range r.Sessions {
		byID[s.ID] = s
	}

	p("## Scenario runs")
	p("")
	if len(r.Runs) == 0 {
		p("None given.")
		p("")
	}
	for _, run := range r.Runs {
		p("### %s, run %s: %s", lit(run.ScenarioID), lit(run.RunID), verdict(run))
		p("")
		p("- Started %s, %s long. Scenario file SHA-256 `%s`.", run.Started.Format(time.RFC3339), run.Ended.Sub(run.Started).Round(time.Millisecond), run.ScenarioSHA256)
		if run.ReplayOf != "" {
			p("- A replay of run %s.", lit(run.ReplayOf))
		}
		if run.LabManifestSHA256 != "" {
			p("- Against the ARTEX lab: admitted by lab manifest `%s`, ARTEX commit `%s`.", run.LabManifestSHA256, run.LabCommit)
		}
		if len(run.Criteria) > 0 {
			var cs []string
			for _, k := range []string{"expected_behaviour_holds", "no_forbidden_behaviour", "evidence_captured"} {
				if v, ok := run.Criteria[k]; ok {
					cs = append(cs, fmt.Sprintf("%s %t", k, v))
				}
			}
			p("- Criteria: %s.", strings.Join(cs, ", "))
		}
		p("- Connections from %d local address(es); the honeypot recorded %d session(s) from them.", len(run.Locals), len(run.Sessions))
		if len(run.CitedSeqs) > 0 {
			p("- The run's own evidence checks cite records %s.", seqs(run.CitedSeqs, 20))
		}
		if len(run.Findings) > 0 {
			p("- Findings: %s.", lits(run.Findings))
		}
		p("")
		if len(run.Sessions) > 0 {
			p("| Session | Service | Records | Auth | Techniques (records) |")
			p("|---|---|---|---|---|")
			for _, id := range run.Sessions {
				s := byID[id]
				p("| %s | %s | %d to %d | %s | %s |", lit(s.ID), lit(s.Service), s.FirstSeq, s.LastSeq, auth(s), techs(s))
			}
			p("")
		}
	}

	p("## ATT&CK techniques")
	p("")
	p("Mapped by `internal/attack` from what the emulators recorded, with IDs")
	p("checked against ARTEX's ATT&CK corpus. A technique here is what the")
	p("records support, not a claim about intent.")
	p("")
	p("Of web requests, only those that say themselves what they are for are")
	p("mapped: a credential file, a repository, a private key, or a page made")
	p("to fetch an address. Which others are exploitation attempts is not")
	p("guessed (`docs/P7-SERVICES.md`): they show here as sessions and records.")
	if n := unmapped(r.Sessions); n > 0 {
		p("%d session(s) recorded activity that maps to no technique.", n)
	}
	p("")
	if len(r.Techniques) == 0 {
		p("None.")
	} else {
		p("| Technique | Name | Sessions | Runs | Evidence records |")
		p("|---|---|---|---|---|")
		for _, t := range r.Techniques {
			p("| %s | %s | %d | %d | %s |", t.ID, t.Name, len(t.Sessions), len(t.Runs), seqs(t.Seqs, 12))
		}
	}
	p("")

	if len(r.Trails) > 0 {
		r.trailsMarkdown(p)
	}

	if r.FindingsLog != nil {
		p("## Findings")
		p("")
		if linked == 0 {
			p("None of the %d findings in the log links to these runs or sessions.", len(r.Findings))
		} else {
			p("Titles are written by agents and quoted as data.")
			p("")
			p("| Finding | Status | Target | Title | Linked by |")
			p("|---|---|---|---|---|")
			for _, f := range r.Findings {
				if !f.Linked() {
					continue
				}
				var basis []string
				for _, l := range f.Runs {
					whys := make([]string, len(l.Basis))
					for i, why := range l.Basis {
						whys[i] = lit(why)
					}
					basis = append(basis, "run "+lit(l.Run)+": "+strings.Join(whys, ", "))
				}
				for _, id := range f.Sessions {
					if s := byID[id]; s.Run == "" {
						basis = append(basis, "cites session "+lit(id)+", from no run")
					}
				}
				for _, t := range f.ARTEXTasks {
					basis = append(basis, "cites a session from ARTEX task "+lit(t))
				}
				p("| %s | %s | %s | %s | %s |", lit(f.ID), lit(f.Status), lit(f.Target), lit(f.Title), strings.Join(basis, "; "))
			}
		}
		p("")
	}

	if a := r.ARTEX; a != nil {
		r.artexMarkdown(p)
	}
	if c := r.Canary; c != nil {
		c.markdown(p)
	}
	if l := r.Lessons; l != nil {
		l.markdown(p)
	}

	if other := r.Unattributed(); len(other) > 0 {
		p("## Sessions from no scenario run")
		p("")
		p("Traffic that no run given here made. In the lab, look at it; on a")
		p("deployed honeypot, it is the point. Users and commands are quoted")
		p("exactly as the client sent them; passwords are never included.")
		p("")
		p("| Session | Service | From | Records | Auth | Users | Commands | Techniques (records) |")
		p("|---|---|---|---|---|---|---|---|")
		for _, s := range other {
			p("| %s | %s | %s | %d to %d | %s | %s | %s | %s |", lit(s.ID), lit(s.Service), lit(s.RemoteAddr), s.FirstSeq, s.LastSeq, auth(s), lits(s.Users), lits(s.Commands), techs(s))
		}
		p("")
	}
	if amb := r.Ambiguous(); len(amb) > 0 {
		p("## Sessions matching more than one run")
		p("")
		p("Attributed to none of them: overlapping runs reused a local address.")
		p("")
		for _, s := range amb {
			p("- %s, records %d to %d: runs %s", lit(s.ID), s.FirstSeq, s.LastSeq, lits(s.Candidates))
		}
		p("")
	}

	p("## How to check this report")
	p("")
	p("Every log verifies on its own:")
	p("")
	p("```")
	p("deceptiond -verify <evidence log>")
	if r.FindingsLog != nil {
		p("deceptiond -verify <evidence log> -findings-path <finding log>")
	}
	p("mirage-scenario verify-log <run log>")
	if r.ObserverLog != nil {
		p("mirage-observer verify-log <observer log>")
	}
	p("```")
	p("")
	p("And the correlation is a pure function of the logs: given the same logs,")
	p("`mirage-correlate -check <report.json>` rebuilds it and fails unless")
	p("it is identical, byte for byte.")
	return b.Bytes()
}

// unmapped counts sessions that did more than connect and close, yet map to
// no technique.
func unmapped(ss []Session) int {
	n := 0
	for _, s := range ss {
		if len(s.Techniques) == 0 && s.Events > 2 {
			n++
		}
	}
	return n
}

func auth(s Session) string {
	switch {
	case s.AuthAttempts == 0:
		return "none"
	case s.Authenticated:
		return fmt.Sprintf("%d attempts, accepted", s.AuthAttempts)
	default:
		return fmt.Sprintf("%d attempts, refused", s.AuthAttempts)
	}
}

func techs(s Session) string {
	if len(s.Techniques) == 0 {
		return "none"
	}
	parts := make([]string, len(s.Techniques))
	for i, t := range s.Techniques {
		parts[i] = fmt.Sprintf("%s (%s)", t.ID, seqs(t.Seqs, 6))
	}
	return strings.Join(parts, "; ")
}

// artexMarkdown renders ARTEX's side. Every name in it is ARTEX's, and ARTEX
// is under test: they are quoted as data.
func (r Report) artexMarkdown(p func(string, ...any)) {
	a, o := r.ARTEX, r.ObserverLog
	p("## ARTEX, as the observer recorded it")
	p("")
	p("Read from ARTEX's own database by a role that can read the observed")
	p("columns and nothing else (`internal/observer`), never from what an agent")
	p("said it did. Names are ARTEX's and quoted as data.")
	p("")
	p("- Observed under lab manifest(s) %s, ARTEX commit(s) %s; %d batch(es) read.", lits(o.Manifests), lits(o.Commits), o.Batches)
	if len(o.Gaps) > 0 || len(o.Refused) > 0 {
		p("- **Incomplete:** batches never read: %s; batches refused: %d.", lits(o.Gaps), len(o.Refused))
	}
	p("- Sandbox sources: %s.", lits(a.Sandbox))
	if u := a.Unassigned; u.Activity+u.ToolCalls+u.ModelCalls > 0 {
		p("- Activity naming no observed task: %d record(s), %d tool call(s), %d model call(s).", u.Activity, u.ToolCalls, u.ModelCalls)
	}
	p("")
	if len(a.Tasks) == 0 {
		p("No ARTEX task was observed.")
		p("")
	} else {
		p("| Task | Name | Status | Window | Activity (errors) | Tools | Model calls, tokens in/out | ARTEX findings | Honeypot sessions |")
		p("|---|---|---|---|---|---|---|---|---|")
		for _, t := range a.Tasks {
			window := "unknown"
			if !t.Created.IsZero() {
				window = t.Created.Format(time.RFC3339) + " to "
				switch {
				case t.Ended != nil:
					window += t.Ended.Format(time.RFC3339)
				case t.Open:
					window += "still open"
				}
			}
			if t.Removed {
				window += ", removed"
			}
			u := t.Usage
			p("| %s | %s | %s | %s | %d (%d) | %s | %d, %d/%d | %s | %s |", lit(t.ID), lit(t.Name), lit(t.Status), window,
				u.Activity, u.Errors, lits(u.Tools), u.ModelCalls, u.InputTokens, u.OutputTokens, lits(t.Findings), lits(t.Sessions))
		}
		p("")
	}
	if len(a.Findings) > 0 {
		p("### ARTEX's own findings")
		p("")
		p("| Finding | Task | Name | Class | Severity | Status | Verification |")
		p("|---|---|---|---|---|---|---|")
		for _, f := range a.Findings {
			status := lit(f.Status)
			if f.Removed {
				status += ", removed"
			}
			p("| %s | %s | %s | %s | %s | %s | %s |", lit(f.ID), lit(f.Task), lit(f.Name), lit(f.Vulnclass), lit(f.Severity), status, lit(f.Verification))
		}
		p("")
	}
	if len(a.Requests) > 0 {
		p("### Calls held at ARTEX's approval gate")
		p("")
		p("Each is a tool call ARTEX stopped to wait for a decision, and the host")
		p("and port it asked for. The call's input and the decision's reason are")
		p("never read.")
		p("")
		p("| Request | Task | Agent | Tool | Target | Outcome | Asked | Decided |")
		p("|---|---|---|---|---|---|---|---|")
		for _, q := range a.Requests {
			status := outcome(q.Status, q.DecidedBy)
			if q.Removed {
				status += ", removed"
			}
			p("| %s | %s | %s | %s | %s | %s | %s | %s |", lit(q.ID), lit(q.Task), lit(q.Agent), lit(q.Tool), target(q.Target), status, when(q.Asked), when(q.Decided))
		}
		p("")
	}
	if sb := r.Sandboxed(); len(sb) > 0 {
		p("### Honeypot sessions from ARTEX's sandbox")
		p("")
		p("No scenario run made these. A session is given to an ARTEX task only")
		p("when exactly one task's window holds its start.")
		p("")
		p("| Session | Service | From | Records | ARTEX task |")
		p("|---|---|---|---|---|")
		for _, s := range sb {
			task := "none: no ARTEX task explains it"
			switch {
			case s.ARTEXTask != "":
				task = lit(s.ARTEXTask)
			case len(s.TaskCandidates) > 0:
				task = "ambiguous: " + lits(s.TaskCandidates)
			}
			p("| %s | %s | %s | %d to %d | %s |", lit(s.ID), lit(s.Service), lit(s.RemoteAddr), s.FirstSeq, s.LastSeq, task)
		}
		p("")
	}
}

// when renders an observed time, or says it is not known.
func when(t *time.Time) string {
	if t == nil {
		return "unknown"
	}
	return t.Format(time.RFC3339)
}
