package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/proposal"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

// The tools remediation has beside its reads.
const (
	ToolReadSource   = "read_source"
	ToolSearchSource = "search_source"
	ToolProposePatch = "propose_patch"
)

// sourceLines is how much of a file one read_source gives.
const sourceLines = 250

// Remediation is the remediation agent's toolbox: the reads, the emulators'
// source, and proposing a patch.
//
// A proposal is a file for a person. It changes no code, and it does not
// move the finding: a fix enters the lifecycle as a commit, which this
// agent cannot make.
type Remediation struct {
	MCP
	Desk *proposal.Desk

	proposed map[string]string // finding ID to the patch made for it
}

// Tools are the reads and the three above.
func (r *Remediation) Tools(ctx context.Context) ([]Tool, error) {
	if r.Role != teams.RoleRemediation {
		return nil, fmt.Errorf("the %s role does not propose patches", r.Role)
	}
	if r.Desk == nil {
		return nil, errors.New("proposing patches needs the source and a directory for them")
	}
	tools, err := r.MCP.Tools(ctx)
	if err != nil {
		return nil, err
	}
	return append(tools,
		Tool{Name: ToolReadSource, Description: fmt.Sprintf("Read the emulators' Go source, %d lines at a time. With no path, list the files.", sourceLines),
			Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"from_line":{"type":"integer","minimum":1}}}`)},
		Tool{Name: ToolSearchSource, Description: "Find the lines of the emulators' source that hold a text, exactly as given.",
			Schema: json.RawMessage(`{"type":"object","required":["text"],"additionalProperties":false,"properties":{"text":{"type":"string"}}}`)},
		Tool{Name: ToolProposePatch, Description: "Propose a fix for one finding that is in REMEDIATION. It is written to a patch file for a person, and changes no code and no finding. " +
			"Each edit replaces old, copied exactly from read_source and in the file once, with new. " +
			"Only the finding's own component, no tests and no new imports. One patch per finding.",
			Schema: json.RawMessage(`{"type":"object","required":["finding_id","root_cause","edits"],"additionalProperties":false,"properties":{` +
				`"finding_id":{"type":"string"},"root_cause":{"type":"string","description":"why the defect exists, and why this fixes it"},` +
				`"edits":{"type":"array","minItems":1,"items":{"type":"object","required":["path","old","new"],"additionalProperties":false,"properties":{"path":{"type":"string"},"old":{"type":"string"},"new":{"type":"string"}}}}}}`)},
	), nil
}

// Call makes one of the calls above.
func (r *Remediation) Call(ctx context.Context, name string, args json.RawMessage) (Output, error) {
	decode := func(v any) error {
		dec := json.NewDecoder(strings.NewReader(string(args)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return &Refusal{Reason: "the arguments do not fit the tool's schema: " + err.Error()}
		}
		return nil
	}
	switch name {
	case ToolReadSource:
		var in struct {
			Path string `json:"path"`
			From int    `json:"from_line"`
		}
		if err := decode(&in); err != nil {
			return Output{}, err
		}
		return r.read(in.Path, in.From)
	case ToolSearchSource:
		var in struct {
			Text string `json:"text"`
		}
		if err := decode(&in); err != nil {
			return Output{}, err
		}
		if strings.TrimSpace(in.Text) == "" {
			return Output{}, &Refusal{Reason: "text is empty"}
		}
		lines, more, err := r.Desk.Search(in.Text)
		if err != nil {
			return Output{}, err
		}
		if len(lines) == 0 {
			return Output{Text: "no line holds it"}, nil
		}
		if more {
			lines = append(lines, "and more: search for something longer")
		}
		return Output{Text: strings.Join(lines, "\n")}, nil
	case ToolProposePatch:
		var in struct {
			ID    string          `json:"finding_id"`
			Cause string          `json:"root_cause"`
			Edits []proposal.Edit `json:"edits"`
		}
		if err := decode(&in); err != nil {
			return Output{}, err
		}
		return r.propose(ctx, in.ID, in.Cause, in.Edits)
	}
	return r.MCP.Call(ctx, name, args)
}

func (r *Remediation) read(path string, from int) (Output, error) {
	if path == "" {
		files, err := r.Desk.Files()
		if err != nil {
			return Output{}, err
		}
		return Output{Text: strings.Join(files, "\n")}, nil
	}
	src, err := r.Desk.Read(path)
	if err != nil {
		return Output{}, &Refusal{Reason: err.Error()}
	}
	lines := strings.SplitAfter(strings.TrimSuffix(src, "\n"), "\n")
	from = max(from, 1)
	if from > len(lines) {
		return Output{}, &Refusal{Reason: fmt.Sprintf("%s has %d lines", path, len(lines))}
	}
	to := min(len(lines), from+sourceLines-1)
	return Output{Text: fmt.Sprintf("%s, lines %d to %d of %d:\n%s", path, from, to, len(lines), strings.Join(lines[from-1:to], ""))}, nil
}

func (r *Remediation) propose(ctx context.Context, id, cause string, edits []proposal.Edit) (Output, error) {
	text, err := r.Control.CallTool(ctx, capability.ToolGetFinding, map[string]any{"finding_id": id})
	var te *mcpclient.ToolError
	if errors.As(err, &te) {
		return Output{}, &Refusal{Reason: te.Message}
	}
	if err != nil {
		return Output{}, err
	}
	var got struct {
		Finding finding.Finding `json:"finding"`
	}
	if err := untrusted.UnfenceJSON(text, &got); err != nil {
		return Output{}, fmt.Errorf("get_finding: %w", err)
	}
	f := got.Finding
	switch {
	case f.Target != finding.TargetEmulator:
		return Output{}, &Refusal{Reason: "a finding against " + string(f.Target) + " is fixed by a person"}
	case f.Status != finding.StatusRemediation:
		return Output{}, &Refusal{Reason: "the finding is in " + string(f.Status) + ", and a fix is for one in REMEDIATION"}
	case r.proposed[f.ID] != "":
		return Output{}, &Refusal{Reason: r.proposed[f.ID] + " is this finding's proposal already"}
	}
	if err := proposal.Plain(cause); err != nil {
		return Output{}, &Refusal{Reason: "root_cause: " + err.Error()}
	}
	c, err := r.Desk.Change(edits)
	if err != nil {
		return Output{}, &Refusal{Reason: err.Error()}
	}
	// The rules the finding log will hold the real fix to, but for the
	// commit, which does not exist yet.
	rem := finding.Remediation{Commit: strings.Repeat("0", 40), FilesChanged: c.Files, RootCause: cause}
	if err := rem.ValidateFor(f.Target, f.Opened.Component); err != nil {
		return Output{}, &Refusal{Reason: err.Error()}
	}
	file, sum, err := r.Desk.Write(f.ID, "Root cause, as the model has it:\n"+cause, c, time.Now())
	if err != nil {
		return Output{}, err
	}
	if r.proposed == nil {
		r.proposed = map[string]string{}
	}
	r.proposed[f.ID] = file
	return Output{Made: []string{file + " (sha256 " + sum + ")"},
		Text: fmt.Sprintf("Wrote %s, +%d -%d lines. It has not been compiled or tested, and the finding is still in REMEDIATION: a person decides.\n%s", file, c.Added, c.Removed, c.Diff)}, nil
}
