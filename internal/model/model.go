// Package model is the seam between a scan and the model endpoint it talks to.
package model

import (
	"context"
	"encoding/json"
)

// Block kinds.
const (
	BlockText       = "text"
	BlockToolUse    = "tool_use"
	BlockToolResult = "tool_result"
	BlockReasoning  = "reasoning"
	// BlockRedactedReasoning is reasoning the endpoint sent encrypted; Text holds its opaque data.
	BlockRedactedReasoning = "redacted_reasoning"
)

// Block is one piece of a message; which fields are set depends on Type.
type Block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"toolUseId,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"isError,omitempty"`
	// Signature is the endpoint's seal on a reasoning block, sent back unchanged.
	Signature string `json:"signature,omitempty"`
}

// Message is one turn of the conversation.
type Message struct {
	Role    string  `json:"role"`
	Content []Block `json:"content"`
}

// Tool describes a tool to the model.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Request is what a scan asks of the model.
type Request struct {
	System   string    `json:"system"`
	Messages []Message `json:"messages"`
	Tools    []Tool    `json:"tools"`
}

// Usage counts tokens of one exchange.
type Usage struct {
	InputTokens  int `json:"inputTokens"`
	OutputTokens int `json:"outputTokens"`
	// Of InputTokens, the ones written to and read from the prompt cache.
	CacheWriteTokens int `json:"cacheWriteTokens,omitempty"`
	CacheReadTokens  int `json:"cacheReadTokens,omitempty"`
}

// Stop reasons, normalised across endpoints.
const (
	StopEndTurn   = "end_turn"
	StopToolUse   = "tool_use"
	StopMaxTokens = "max_tokens"
	StopMalformed = "malformed"
	StopError     = "error"
	StopRefusal   = "refusal"
)

// Exchange is one request and its answer, as written to the record.
type Exchange struct {
	Request      json.RawMessage `json:"request"`
	Status       int             `json:"status"`
	Response     json.RawMessage `json:"response"`
	ServingModel string          `json:"servingModel,omitempty"`
	StopReason   string          `json:"stopReason"`
	StopDetail   string          `json:"stopDetail,omitempty"`
	Content      []Block         `json:"content"`
	Usage        Usage           `json:"usage"`
	LatencyMs    int64           `json:"latencyMs"`
}

// Endpoint sends requests to a model.
type Endpoint interface {
	// Settings are pinned in the record header.
	Settings() map[string]any
	Send(ctx context.Context, req Request) (Exchange, error)
}

// Checker is an endpoint that can say whether it is ready to serve scans.
type Checker interface {
	Check(ctx context.Context) error
}
