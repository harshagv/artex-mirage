// Command mirage-artex-setup sets the lab's ARTEX up for this project's
// demos, through ARTEX's own API (see internal/artexsetup):
//
//	mirage-artex-setup -lab-manifest PATH -user NAME [-task FILE -task-name NAME] < password
//
// With -task it then creates that analysis task (internal/artexsetup.Task),
// which ARTEX starts on its own.
//
// The admin password is the first line of standard input, and the MCP
// token comes from MIRAGE_MCP_TOKEN; neither is a flag, so neither is in
// the process list. `scripts/lab.sh configure` runs it in B, on net-b,
// after reading the password from the terminal without echoing it.
//
// Exit status: 0 set up, 1 a step failed, 2 a usage or input error.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/harshagv/artex-mirage/internal/artexsetup"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
)

// maxPassword bounds the line read from standard input.
const maxPassword = 1024

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, getenv func(string) string, stdout, stderr io.Writer) int {
	cfg, ok := configure(args, stdin, getenv, stderr)
	if !ok {
		return 2
	}
	if err := artexsetup.Run(ctx, cfg, func(s string) { fmt.Fprintln(stdout, s) }); err != nil {
		fmt.Fprintln(stderr, "mirage-artex-setup:", err)
		return 1
	}
	fmt.Fprintln(stdout, "ARTEX is set up for the demos")
	return 0
}

// configure turns the flags, the password and the token into a checked
// configuration, or says on stderr why it cannot.
func configure(args []string, stdin io.Reader, getenv func(string) string, stderr io.Writer) (artexsetup.Config, bool) {
	fs := flag.NewFlagSet("mirage-artex-setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		manifest = fs.String("lab-manifest", "", "the lab manifest; ARTEX must be one of its endpoints")
		artex    = fs.String("artex", "172.30.3.30:8787", "ARTEX's address, as the manifest names it")
		user     = fs.String("user", "", "the ARTEX admin's user name")
		llmName  = fs.String("llm-name", "lab-ollama", "the LLM profile's name, if one is added")
		llmModel = fs.String("llm-model", "qwen3.8", "the LLM profile's model, if one is added")
		llmURL   = fs.String("llm-url", "http://172.30.3.40:11434", "the lab's LLM relay")
		mcpName  = fs.String("mcp-name", "mirage", "the MCP server's name in ARTEX")
		mcpURL   = fs.String("mcp-url", "http://172.30.8.10:8822/mcp", "the evidence listener, on the evidence interface")
		tools    = fs.String("mcp-tools", "get_session,list_sessions,map_attack,verify_evidence", "tools ARTEX must find on it")
		agents   = fs.String("agents", "mainagent,worker", "ARTEX agents (keys) to show it to; others are left as they are")
		taskFile = fs.String("task", "", "a task to create once ARTEX is set up (a JSON file: an analysis task, or one scoped to the manifest's task targets)")
		taskName = fs.String("task-name", "", "the task's name in ARTEX; needed with -task")
	)
	if err := fs.Parse(args); err != nil {
		return artexsetup.Config{}, false
	}
	if fs.NArg() != 0 || *manifest == "" || *user == "" || (*taskFile == "") != (*taskName == "") {
		fmt.Fprintln(stderr, "usage: mirage-artex-setup -lab-manifest PATH -user NAME [-task FILE -task-name NAME] < password")
		return artexsetup.Config{}, false
	}
	m, err := labmanifest.Load(*manifest)
	if err != nil {
		fmt.Fprintln(stderr, "mirage-artex-setup:", err)
		return artexsetup.Config{}, false
	}
	var task *artexsetup.Task
	if *taskFile != "" {
		if task, err = artexsetup.LoadTask(*taskFile, *taskName, m); err != nil {
			fmt.Fprintln(stderr, "mirage-artex-setup:", err)
			return artexsetup.Config{}, false
		}
	}
	pw, err := readPassword(stdin)
	if err != nil {
		fmt.Fprintln(stderr, "mirage-artex-setup:", err)
		return artexsetup.Config{}, false
	}
	cfg := artexsetup.Config{
		Manifest: m, ARTEX: *artex, User: *user, Password: pw,
		LLMName: *llmName, LLMModel: *llmModel, LLMBaseURL: *llmURL,
		MCPName: *mcpName, MCPURL: *mcpURL, MCPToken: getenv("MIRAGE_MCP_TOKEN"),
		MCPTools: list(*tools), Agents: list(*agents), Task: task,
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(stderr, "mirage-artex-setup:", err)
		return artexsetup.Config{}, false
	}
	return cfg, true
}

// readPassword takes the first line of r, without its line ending.
func readPassword(r io.Reader) (string, error) {
	// Room for the password and a CRLF; anything longer is refused below.
	const room = maxPassword + 2
	line, err := bufio.NewReaderSize(io.LimitReader(r, room), room).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading the password: %w", err)
	}
	pw := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(pw) > maxPassword {
		return "", fmt.Errorf("the password is over %d bytes", maxPassword)
	}
	if pw == "" {
		return "", fmt.Errorf("no password on standard input")
	}
	return pw, nil
}

func list(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
