// Package tools runs the read-only tools a model may call over a scan's source.
// The server side runs in the ai-scan-tools container (no network, read-only source);
// the client side runs in the worker and talks to it over a Unix socket.
package tools

import "encoding/json"

// Request is one tool call sent over the socket.
type Request struct {
	Tool     string          `json:"tool"`
	Input    json.RawMessage `json:"input"`
	MaxBytes int             `json:"maxBytes"`
}

// Outcome values of a Response.
const (
	OutcomeOK                 = "ok"
	OutcomeRefused            = "refused"
	OutcomeContainmentFailure = "containment-failure"
)

// Response is the tool's answer. A truncated result says why.
type Response struct {
	Outcome   string `json:"outcome"`
	Content   string `json:"content,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Definition describes a tool to the model.
type Definition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Names of the tools.
const (
	ReadFile      = "read_file"
	ListDirectory = "list_directory"
	SearchCode    = "search_code"
	SemgrepScan   = "semgrep_scan"
	// EdgeScan runs the pinned listener and registration rules; only the pipeline calls it.
	EdgeScan = "edge_scan"
)

// Definitions lists every tool the model may call.
func Definitions() []Definition {
	obj := func(props map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
	}
	str := map[string]any{"type": "string"}
	integer := map[string]any{"type": "integer"}
	return []Definition{
		{
			Name:        ReadFile,
			Description: "Read a text file from the project, with line numbers. Paths are relative to the project root. Optional startLine and endLine (1-based, inclusive).",
			InputSchema: obj(map[string]any{"path": str, "startLine": integer, "endLine": integer}, "path"),
		},
		{
			Name:        ListDirectory,
			Description: "List a directory in the project. Folders end with /, symlinks with @. Paths are relative to the project root.",
			InputSchema: obj(map[string]any{"path": str}, "path"),
		},
		{
			Name:        SearchCode,
			Description: "Search the project with ripgrep. Takes only a regular expression (Rust regex syntax) and a path relative to the project root; flags are fixed. Prints path:line:text for each match.",
			InputSchema: obj(map[string]any{"pattern": str, "path": str}, "pattern"),
		},
		{
			Name:        SemgrepScan,
			Description: "Run Semgrep with the pinned rule set over a file or folder, relative to the project root. Prints path:startLine-endLine rule (severity, then taint for a taint-mode rule, then any CWE ids): message for each result. Results are leads to check by reading the code, not findings.",
			InputSchema: obj(map[string]any{"path": str}, "path"),
		},
	}
}
