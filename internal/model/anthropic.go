package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// AnthropicBaseURL is where Anthropic endpoints send requests unless the row says otherwise.
const AnthropicBaseURL = "https://api.anthropic.com"

// Fixed in code for hosted scans and pinned in the record header.
const (
	anthropicEffort    = "high"
	anthropicMaxTokens = 32000
	anthropicCacheTTL  = "1h"
	anthropicTimeout   = 60 * time.Minute
)

// Anthropic talks to a model through the Anthropic Messages API.
type Anthropic struct {
	BaseURL string
	Model   string
	Client  *http.Client
	// Key reads the endpoint's API key at every request, so a replaced key is used at once.
	Key func(ctx context.Context) (string, error)
	// Pinned holds the endpoint settings frozen at the scan's start.
	Pinned map[string]any
}

func (a *Anthropic) base() string {
	if a.BaseURL == "" {
		return AnthropicBaseURL
	}
	return strings.TrimRight(a.BaseURL, "/")
}

// client builds an SDK client with the current key; nothing is read from the environment.
func (a *Anthropic) client(key string) anthropic.Client {
	opts := []option.RequestOption{option.WithBaseURL(a.base()), option.WithAPIKey(key)}
	if a.Client != nil {
		opts = append(opts, option.WithHTTPClient(a.Client))
	}
	return anthropic.NewClient(opts...)
}

// Settings implements Endpoint; the key is never part of them.
func (a *Anthropic) Settings() map[string]any {
	s := map[string]any{}
	for k, v := range a.Pinned {
		s[k] = v
	}
	for k, v := range map[string]any{
		"kind": "anthropic", "baseUrl": a.base(), "model": a.Model, "maxTokens": anthropicMaxTokens,
		"thinking": "adaptive", "effort": anthropicEffort, "fallback": false, "refusalsCounted": true,
		"promptCacheTtl": anthropicCacheTTL,
	} {
		s[k] = v
	}
	return s
}

// Check implements Checker: the key is accepted and the model exists.
func (a *Anthropic) Check(ctx context.Context) error {
	key, err := a.Key(ctx)
	if err != nil {
		return errors.New("the endpoint's API key cannot be read")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := a.client(key)
	_, err = c.Models.Get(ctx, a.Model, anthropic.ModelGetParams{})
	var apiErr *anthropic.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden):
		return errors.New("Anthropic refused the API key")
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
		return fmt.Errorf("Anthropic has no model %s", a.Model)
	case errors.As(err, &apiErr):
		return errors.New(ErrorDetail(apiErr.StatusCode, []byte(apiErr.RawJSON())))
	case strings.Contains(err.Error(), "AI_SCAN_ALLOWED_PRIVATE_HOSTS"):
		return errors.New("the base URL resolves to a private, loopback or link-local address; the operator must list its host in AI_SCAN_ALLOWED_PRIVATE_HOSTS")
	}
	return errors.New("Anthropic is unreachable")
}

// Send implements Endpoint.
func (a *Anthropic) Send(ctx context.Context, r Request) (Exchange, error) {
	params := a.params(r)
	reqJSON, _ := json.Marshal(params)
	ex := Exchange{Request: reqJSON}
	key, err := a.Key(ctx)
	if err != nil {
		ex.StopReason, ex.StopDetail = StopError, "the endpoint's API key cannot be read"
		ex.Response = json.RawMessage(`null`)
		return ex, nil
	}
	started := time.Now()
	c := a.client(key)
	msg, err := c.Messages.New(ctx, params, option.WithRequestTimeout(anthropicTimeout))
	ex.LatencyMs = time.Since(started).Milliseconds()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ex, ctx.Err()
		}
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) {
			raw := []byte(apiErr.RawJSON())
			ex.Status, ex.StopReason, ex.StopDetail = apiErr.StatusCode, StopError, ErrorDetail(apiErr.StatusCode, raw)
			ex.Response = rawOrString(raw)
			return ex, nil
		}
		ex.StopReason, ex.StopDetail = StopError, "transport error"
		ex.Response, _ = json.Marshal(map[string]string{"transportError": err.Error()})
		return ex, nil
	}
	ex.Status = http.StatusOK
	ex.Response = rawOrString([]byte(msg.RawJSON()))
	ex.ServingModel = string(msg.Model)
	ex.Content = anthropicBlocks(msg.Content)
	u := msg.Usage
	ex.Usage = Usage{
		InputTokens:      int(u.InputTokens + u.CacheCreationInputTokens + u.CacheReadInputTokens),
		OutputTokens:     int(u.OutputTokens),
		CacheWriteTokens: int(u.CacheCreationInputTokens),
		CacheReadTokens:  int(u.CacheReadInputTokens),
	}
	ex.StopReason = anthropicStop(string(msg.StopReason), ex.Content)
	if ex.StopReason == StopRefusal {
		ex.StopDetail = "refusal"
		if c := string(msg.StopDetails.Category); c != "" {
			ex.StopDetail += ": " + c
		}
	}
	return ex, nil
}

func rawOrString(raw []byte) json.RawMessage {
	if json.Valid(raw) {
		return raw
	}
	b, _ := json.Marshal(string(raw))
	return b
}

func (a *Anthropic) params(r Request) anthropic.MessageNewParams {
	cache := anthropic.CacheControlEphemeralParam{TTL: anthropicCacheTTL}
	p := anthropic.MessageNewParams{
		Model:        anthropic.Model(a.Model),
		MaxTokens:    anthropicMaxTokens,
		OutputConfig: anthropic.OutputConfigParam{Effort: anthropicEffort},
		// The growing conversation is cached too, with the same 1-hour TTL as the system prompt.
		CacheControl: cache,
	}
	if r.System != "" {
		p.System = []anthropic.TextBlockParam{{Text: r.System, CacheControl: cache}}
	}
	for _, t := range r.Tools {
		p.Tools = append(p.Tools, anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{
			Name: t.Name, Description: anthropic.String(t.Description), InputSchema: inputSchema(t.InputSchema),
		}})
	}
	for _, m := range r.Messages {
		var blocks []anthropic.ContentBlockParamUnion
		for _, b := range m.Content {
			switch b.Type {
			case BlockText:
				if b.Text != "" {
					blocks = append(blocks, anthropic.NewTextBlock(b.Text))
				}
			case BlockReasoning:
				// Only reasoning the endpoint sealed can go back to it.
				if b.Signature != "" {
					blocks = append(blocks, anthropic.NewThinkingBlock(b.Signature, b.Text))
				}
			case BlockRedactedReasoning:
				blocks = append(blocks, anthropic.NewRedactedThinkingBlock(b.Text))
			case BlockToolUse:
				blocks = append(blocks, anthropic.NewToolUseBlock(b.ID, b.Input, b.Name))
			case BlockToolResult:
				blocks = append(blocks, anthropic.NewToolResultBlock(b.ToolUseID, b.Content, b.IsError))
			}
		}
		if m.Role == "assistant" {
			p.Messages = append(p.Messages, anthropic.NewAssistantMessage(blocks...))
		} else {
			p.Messages = append(p.Messages, anthropic.NewUserMessage(blocks...))
		}
	}
	return p
}

// inputSchema splits a JSON schema into the SDK's fields; the rest goes through as is.
func inputSchema(s map[string]any) anthropic.ToolInputSchemaParam {
	out := anthropic.ToolInputSchemaParam{Properties: s["properties"], ExtraFields: map[string]any{}}
	switch req := s["required"].(type) {
	case []string:
		out.Required = req
	case []any:
		for _, v := range req {
			if name, ok := v.(string); ok {
				out.Required = append(out.Required, name)
			}
		}
	}
	for k, v := range s {
		if k != "type" && k != "properties" && k != "required" {
			out.ExtraFields[k] = v
		}
	}
	return out
}

func anthropicBlocks(content []anthropic.ContentBlockUnion) []Block {
	var out []Block
	for _, c := range content {
		switch v := c.AsAny().(type) {
		case anthropic.TextBlock:
			out = append(out, Block{Type: BlockText, Text: v.Text})
		case anthropic.ThinkingBlock:
			out = append(out, Block{Type: BlockReasoning, Text: v.Thinking, Signature: v.Signature})
		case anthropic.RedactedThinkingBlock:
			out = append(out, Block{Type: BlockRedactedReasoning, Text: v.Data})
		case anthropic.ToolUseBlock:
			input := json.RawMessage(v.Input)
			if !json.Valid(input) {
				input, _ = json.Marshal(string(v.Input))
			}
			out = append(out, Block{Type: BlockToolUse, ID: v.ID, Name: v.Name, Input: input})
		}
	}
	return out
}

func anthropicStop(reason string, content []Block) string {
	for _, b := range content {
		if b.Type == BlockToolUse {
			return StopToolUse
		}
	}
	switch reason {
	case "end_turn", "stop_sequence":
		return StopEndTurn
	case "max_tokens", "model_context_window_exceeded":
		return StopMaxTokens
	case "refusal":
		return StopRefusal
	}
	return reason
}
