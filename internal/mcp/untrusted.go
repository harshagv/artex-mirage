// Package mcp serves the honeypot's observations to ARTEX over MCP.
package mcp

import "github.com/harshagv/artex-mirage/internal/untrusted"

// The fence itself lives in internal/untrusted, so the MCP tools and the
// inter-team messages cannot drift apart on what "fenced" means. These are
// aliases, not a second implementation.
const (
	fenceOpen  = untrusted.FenceOpen
	fenceClose = untrusted.FenceClose
	preamble   = untrusted.Preamble
)

func fence(payload string) (string, error) { return untrusted.Fence(payload) }

func fenceJSON(v any) (string, error) { return untrusted.FenceJSON(v) }

func looksLikeInjection(s string) bool { return untrusted.LooksLikeInjection(s) }
