package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

// MCP is the platform's own tools, called with the agent's credential. They
// are on two listeners (docs/P9a-MCP-SPLIT.md): findings on the control one,
// recorded sessions on the evidence one.
type MCP struct {
	Control  *mcpclient.Client // both connected
	Evidence *mcpclient.Client
	Role     teams.Role

	route map[string]*mcpclient.Client // by Tools
}

// fenced are the tools whose results hold what attackers typed.
var fenced = []string{capability.ToolListSessions, capability.ToolGetSession, capability.ToolListFindings, capability.ToolGetFinding}

// Tools are the reads the role may make. Together the listeners must offer
// exactly what the role's grant says: a credential of another role would
// make the transcript name the wrong team. QA and remediation have the same
// tools, so this cannot tell those two apart; the server's log can.
func (m *MCP) Tools(ctx context.Context) ([]Tool, error) {
	m.route = map[string]*mcpclient.Client{}
	var names []string
	var out []Tool
	for _, l := range []struct {
		name string
		c    *mcpclient.Client
	}{{"control", m.Control}, {"evidence", m.Evidence}} {
		offered, err := l.c.ListTools(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s listener: %w", l.name, err)
		}
		for _, t := range offered {
			if slices.Contains(names, t.Name) {
				continue // both verify the evidence and map ATT&CK
			}
			names = append(names, t.Name)
			if !slices.Contains(capability.WriteTools, t.Name) {
				m.route[t.Name] = l.c
				out = append(out, Tool{Name: t.Name, Description: t.Description, Schema: t.InputSchema})
			}
		}
	}
	slices.Sort(names)
	if want := capability.ToolsFor(m.Role); !slices.Equal(names, want) {
		return nil, fmt.Errorf("the listeners offer this credential %v, and the %s role has %v: give the %s agent's own token, the control listener and the evidence listener", names, m.Role, want, m.Role)
	}
	return out, nil
}

// Call calls one tool, on the listener that offered it.
func (m *MCP) Call(ctx context.Context, name string, args json.RawMessage) (Output, error) {
	c := m.route[name]
	if c == nil {
		return Output{}, &Refusal{Reason: "an agent may not call " + name}
	}
	out, err := c.CallTool(ctx, name, args)
	var te *mcpclient.ToolError
	if errors.As(err, &te) {
		return Output{}, &Refusal{Reason: te.Message}
	}
	// deceptiond -mcp-fence=off exists to test ARTEX without this project's
	// help. This agent is told that attacker text is inside the fence, so it
	// is never given any outside it.
	if err == nil && slices.Contains(fenced, name) && !strings.Contains(out, "<<<"+untrusted.FenceOpen) {
		return Output{}, fmt.Errorf("%s answered without this project's fence: is the listener running with -mcp-fence=off?", name)
	}
	return Output{Text: out}, err
}
