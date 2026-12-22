package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// maxAnswer bounds one HTTP answer from the model server.
const maxAnswer = 8 << 20

// Ollama is a model served by Ollama's chat API on a private address.
type Ollama struct {
	base  string
	model string
	http  *http.Client
}

// NewOllama checks the address and names the model. The address is an IP
// literal on loopback or a private network, with no path.
func NewOllama(endpoint, model string) (*Ollama, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("model endpoint: %w", err)
	}
	if u.Scheme != "http" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("model endpoint: want http://IP:PORT and nothing more")
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("model endpoint host %q is not an IP address; a hostname is resolved by someone else's server", u.Hostname())
	}
	if err := scope.Reachable(addr); err != nil {
		return nil, fmt.Errorf("model endpoint: %w", err)
	}
	if model == "" {
		return nil, errors.New("no model is named")
	}
	return &Ollama{base: "http://" + u.Host, model: model, http: &http.Client{
		Transport: &http.Transport{DialContext: scope.PrivateDialContext(5 * time.Second), Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect refused: it can move what the agent has read to another host")
		},
	}}, nil
}

// do sends one request and decodes the answer.
func (o *Ollama) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(raw) > maxAnswer {
		return fmt.Errorf("%s: the answer exceeds %d bytes", path, maxAnswer)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d: %.300s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Identify finds the model and its digest, and refuses one that does not run
// here. Ollama serves its cloud models through the same local address, so a
// private endpoint alone does not keep the evidence on this network.
func (o *Ollama) Identify(ctx context.Context) (ModelID, error) {
	var tags struct {
		Models []struct {
			Name         string   `json:"name"`
			Digest       string   `json:"digest"`
			RemoteModel  string   `json:"remote_model"`
			RemoteHost   string   `json:"remote_host"`
			Capabilities []string `json:"capabilities"`
		} `json:"models"`
	}
	if err := o.do(ctx, http.MethodGet, "/api/tags", nil, &tags); err != nil {
		return ModelID{}, err
	}
	for _, m := range tags.Models {
		if m.Name != o.model && m.Name != o.model+":latest" {
			continue
		}
		_, tag, _ := strings.Cut(m.Name, ":")
		if m.RemoteModel != "" || m.RemoteHost != "" || tag == "cloud" || strings.HasSuffix(tag, "-cloud") {
			return ModelID{}, fmt.Errorf("%s does not run here: Ollama would send everything the agent reads to another host", m.Name)
		}
		if m.Digest == "" {
			return ModelID{}, fmt.Errorf("the server gives no digest for %s", m.Name)
		}
		// Older servers list no capabilities; the chat call then says so.
		if len(m.Capabilities) > 0 && !slices.Contains(m.Capabilities, "tools") {
			return ModelID{}, fmt.Errorf("%s cannot call tools", m.Name)
		}
		return ModelID{Name: m.Name, Digest: m.Digest}, nil
	}
	return ModelID{}, fmt.Errorf("the server has no model %q; `ollama list` shows what it has", o.model)
}

type ollamaCall struct {
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

type ollamaMessage struct {
	Role      string       `json:"role"`
	Content   string       `json:"content"`
	Thinking  string       `json:"thinking,omitempty"`
	ToolCalls []ollamaCall `json:"tool_calls,omitempty"`
	ToolName  string       `json:"tool_name,omitempty"`
}

// Chat asks for the next answer. Temperature 0 and a fixed seed make runs
// closer to repeatable, not repeatable: that is not a property to rely on.
func (o *Ollama) Chat(ctx context.Context, msgs []Message, tools []Tool, l Limits) (Reply, error) {
	in := map[string]any{"model": o.model, "stream": false,
		"options": map[string]any{"num_ctx": l.ContextTokens, "num_predict": l.OutputTokens, "temperature": 0, "seed": 1}}
	list := make([]ollamaMessage, len(msgs))
	for i, m := range msgs {
		om := ollamaMessage{Role: m.Role, Content: m.Content, Thinking: m.Thinking, ToolName: m.Tool}
		for _, c := range m.Calls {
			var oc ollamaCall
			oc.Function.Name, oc.Function.Arguments = c.Tool, json.RawMessage(c.Arguments)
			om.ToolCalls = append(om.ToolCalls, oc)
		}
		list[i] = om
	}
	in["messages"] = list
	if len(tools) > 0 {
		defs := make([]map[string]any, len(tools))
		for i, t := range tools {
			defs[i] = map[string]any{"type": "function", "function": map[string]any{"name": t.Name, "description": t.Description, "parameters": t.Schema}}
		}
		in["tools"] = defs
	}
	var out struct {
		Message    ollamaMessage `json:"message"`
		Done       bool          `json:"done"`
		DoneReason string        `json:"done_reason"`
		Prompt     int           `json:"prompt_eval_count"`
		Output     int           `json:"eval_count"`
	}
	if err := o.do(ctx, http.MethodPost, "/api/chat", in, &out); err != nil {
		return Reply{}, err
	}
	if !out.Done {
		return Reply{}, errors.New("/api/chat: the answer is not finished")
	}
	r := Reply{PromptTokens: out.Prompt, OutputTokens: out.Output, Cut: out.DoneReason == "length"}
	r.Role, r.Content, r.Thinking = "assistant", out.Message.Content, out.Message.Thinking
	for _, c := range out.Message.ToolCalls {
		var obj map[string]json.RawMessage
		args := c.Function.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		if err := json.Unmarshal(args, &obj); err != nil {
			return Reply{}, fmt.Errorf("/api/chat: the arguments of %.60q are not an object", c.Function.Name)
		}
		var b bytes.Buffer
		if err := json.Compact(&b, args); err != nil {
			return Reply{}, err
		}
		r.Calls = append(r.Calls, Call{Tool: c.Function.Name, Arguments: b.String()})
	}
	return r, nil
}
