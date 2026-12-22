package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ollama(t *testing.T, h http.HandlerFunc) *Ollama {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	o, err := NewOllama(ts.URL, "m")
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }
}

func TestTheModelEndpointIsPrivate(t *testing.T) {
	for _, u := range []string{
		"http://8.8.8.8:11434", "http://localhost:11434", "http://ollama.com", "https://127.0.0.1:11434",
		"http://user:pw@127.0.0.1:11434", "http://127.0.0.1:11434/api", "http://127.0.0.1:11434?x=1",
		"http://169.254.169.254", "http://0.0.0.0:11434", "http://[::ffff:8.8.8.8]:11434", "127.0.0.1:11434", "",
	} {
		if _, err := NewOllama(u, "m"); err == nil {
			t.Errorf("%q was accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:11434", "http://127.0.0.1:11434/", "http://[::1]:11434", "http://10.0.0.5:11434"} {
		if _, err := NewOllama(u, "m"); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	if _, err := NewOllama("http://127.0.0.1:11434", ""); err == nil {
		t.Error("no model was accepted")
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	o := ollama(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if _, err := o.Chat(context.Background(), []Message{{Role: "user", Content: "evidence"}}, nil, DefaultLimits); err == nil || hit {
		t.Errorf("err = %v, the other server was reached: %v", err, hit)
	}
}

// Ollama passes a cloud model's prompts on to its own servers, through the
// same loopback address.
func TestAModelThatRunsElsewhereIsRefused(t *testing.T) {
	for name, tags := range map[string]string{
		"a remote host":    `{"name":"m:latest","digest":"d","remote_host":"https://ollama.com:443"}`,
		"a remote model":   `{"name":"m:latest","digest":"d","remote_model":"m"}`,
		"no digest":        `{"name":"m:latest"}`,
		"no tools":         `{"name":"m:latest","digest":"d","capabilities":["completion"]}`,
		"it is not there":  `{"name":"other:latest","digest":"d"}`,
		"a longer name":    `{"name":"m2:latest","digest":"d"}`,
		"another tag of m": `{"name":"m:7b","digest":"d"}`,
	} {
		if id, err := ollama(t, answer(`{"models":[`+tags+`]}`)).Identify(context.Background()); err == nil {
			t.Errorf("%s: accepted as %+v", name, id)
		}
	}
	for _, name := range []string{"m:cloud", "m:120b-cloud"} {
		o := ollama(t, answer(`{"models":[{"name":"`+name+`","digest":"d"}]}`))
		o.model = name
		if _, err := o.Identify(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	id, err := ollama(t, answer(`{"models":[{"name":"x:1","digest":"y"},{"name":"m:latest","digest":"d","capabilities":["completion","tools"]}]}`)).Identify(context.Background())
	if err != nil || id != (ModelID{Name: "m:latest", Digest: "d"}) {
		t.Errorf("a local model: %+v, %v", id, err)
	}
}

func TestChatSpeaksOllama(t *testing.T) {
	var got struct {
		Model    string `json:"model"`
		Stream   *bool  `json:"stream"`
		Messages []struct {
			Role      string `json:"role"`
			ToolName  string `json:"tool_name"`
			ToolCalls []struct {
				Function struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
		Tools []struct {
			Function struct {
				Name       string         `json:"name"`
				Parameters map[string]any `json:"parameters"`
			} `json:"function"`
		} `json:"tools"`
		Options map[string]float64 `json:"options"`
	}
	o := ollama(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/chat" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.Write([]byte(`{"message":{"role":"assistant","content":"c","thinking":"th","tool_calls":[{"function":{"name":"read","arguments":{ "id": 1 }}},{"function":{"name":"list"}}]},"done":true,"done_reason":"stop","prompt_eval_count":7,"eval_count":3}`))
	})
	r, err := o.Chat(context.Background(), []Message{
		{Role: "user", Content: "u"},
		{Role: "assistant", Calls: []Call{{Tool: "read", Arguments: `{"id":9}`}}},
		{Role: "tool", Tool: "read", Content: "x"},
	}, []Tool{{Name: "read", Schema: json.RawMessage(`{"type":"object"}`)}}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if r.Content != "c" || r.Thinking != "th" || r.PromptTokens != 7 || r.OutputTokens != 3 || r.Cut ||
		len(r.Calls) != 2 || r.Calls[0] != (Call{"read", `{"id":1}`}) || r.Calls[1] != (Call{"list", `{}`}) {
		t.Errorf("reply = %+v", r)
	}
	if got.Model != "m" || got.Stream == nil || *got.Stream || got.Options["num_ctx"] != float64(DefaultLimits.ContextTokens) || got.Options["num_predict"] != float64(DefaultLimits.OutputTokens) {
		t.Errorf("sent %+v", got)
	}
	if len(got.Messages) != 3 || got.Messages[1].ToolCalls[0].Function.Arguments["id"] != 9.0 || got.Messages[2].ToolName != "read" {
		t.Errorf("messages = %+v", got.Messages)
	}
	if len(got.Tools) != 1 || got.Tools[0].Function.Parameters["type"] != "object" {
		t.Errorf("tools = %+v", got.Tools)
	}
}

func TestABadAnswerIsAnError(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"not finished":   answer(`{"message":{"content":"x"},"done":false}`),
		"not JSON":       answer(`<html>`),
		"too large":      answer(`{"message":{"content":"x"},"done":true}` + strings.Repeat(" ", maxAnswer)),
		"bad arguments":  answer(`{"done":true,"message":{"tool_calls":[{"function":{"name":"read","arguments":"rm"}}]}}`),
		"a server error": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no memory", 500) },
	} {
		if _, err := ollama(t, h).Chat(context.Background(), nil, nil, DefaultLimits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r, err := ollama(t, answer(`{"done":true,"done_reason":"length","message":{"content":"x"}}`)).Chat(context.Background(), nil, nil, DefaultLimits)
	if err != nil || !r.Cut {
		t.Errorf("an answer at the limit: %+v, %v", r, err)
	}
}
