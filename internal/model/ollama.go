package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MinContextLength is the smallest context an Ollama model must serve for scans.
const MinContextLength = 128 * 1024

// Ollama talks to a model through Ollama's OpenAI-compatible chat completions API.
type Ollama struct {
	BaseURL       string
	Model         string
	ContextLength int
	Client        *http.Client
	// Pinned holds the endpoint settings frozen at the scan's start, written beside the sampling settings.
	Pinned map[string]any

	calls int
}

// Sampling settings are fixed in code (the harness's tuned Qwen values).
const (
	ollamaTemperature = 1.0
	ollamaTopP        = 0.95
	ollamaSeed        = 4242
	ollamaMaxTokens   = 32768
	ollamaReasoning   = "high"
)

func (o *Ollama) base() string { return strings.TrimRight(o.BaseURL, "/") }

func (o *Ollama) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return &http.Client{Timeout: 60 * time.Minute}
}

// Settings implements Endpoint.
func (o *Ollama) Settings() map[string]any {
	s := map[string]any{}
	for k, v := range o.Pinned {
		s[k] = v
	}
	for k, v := range map[string]any{
		"kind": "ollama", "baseUrl": o.BaseURL, "model": o.Model, "contextLength": o.ContextLength,
		"temperature": ollamaTemperature, "topP": ollamaTopP, "seed": ollamaSeed,
		"maxTokens": ollamaMaxTokens, "reasoningEffort": ollamaReasoning,
	} {
		s[k] = v
	}
	return s
}

func (o *Ollama) api(ctx context.Context, path string, body any, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	method, reader := http.MethodGet, io.Reader(nil)
	if body != nil {
		b, _ := json.Marshal(body)
		method, reader = http.MethodPost, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.base()+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	resp, err := o.client().Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "AI_SCAN_ALLOWED_PRIVATE_HOSTS") {
			return errors.New("the base URL resolves to a private, loopback or link-local address; the operator must list its host in AI_SCAN_ALLOWED_PRIVATE_HOSTS")
		}
		return fmt.Errorf("Ollama is unreachable (%s)", path)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Ollama %s answered HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// Check implements Checker: Ollama answers its version, has the model, and the model serves at
// least MinContextLength tokens.
func (o *Ollama) Check(ctx context.Context) error {
	if o.ContextLength < MinContextLength {
		return fmt.Errorf("configured context %d is below %d", o.ContextLength, MinContextLength)
	}
	var version struct {
		Version string `json:"version"`
	}
	if err := o.api(ctx, "/api/version", nil, &version); err != nil {
		return err
	}
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := o.api(ctx, "/api/tags", nil, &tags); err != nil {
		return err
	}
	found := false
	for _, m := range tags.Models {
		found = found || m.Name == o.Model
	}
	if !found {
		return fmt.Errorf("Ollama has no model %s", o.Model)
	}
	var show struct {
		Parameters string `json:"parameters"`
	}
	if err := o.api(ctx, "/api/show", map[string]string{"model": o.Model}, &show); err != nil {
		return err
	}
	numCtx := numCtxOf(show.Parameters)
	if numCtx < o.ContextLength {
		return fmt.Errorf("model %s serves num_ctx %d tokens of context; scans need at least %d", o.Model, numCtx, o.ContextLength)
	}
	return nil
}

var numCtxLine = regexp.MustCompile(`(?m)^\s*num_ctx\s+(\d+)`)

func numCtxOf(parameters string) int {
	m := numCtxLine.FindStringSubmatch(parameters)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// Send implements Endpoint.
func (o *Ollama) Send(ctx context.Context, r Request) (Exchange, error) {
	body := o.body(r)
	reqJSON, _ := json.Marshal(body)
	started := time.Now()
	ex := Exchange{Request: reqJSON}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base()+"/v1/chat/completions", bytes.NewReader(reqJSON))
	if err != nil {
		return ex, err
	}
	httpReq.Header.Set("content-type", "application/json")
	resp, err := o.client().Do(httpReq)
	ex.LatencyMs = time.Since(started).Milliseconds()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return ex, ctx.Err()
		}
		ex.StopReason, ex.StopDetail = StopError, "transport error"
		ex.Response, _ = json.Marshal(map[string]string{"transportError": err.Error()})
		return ex, nil
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	ex.Status = resp.StatusCode
	if json.Valid(raw) {
		ex.Response = raw
	} else {
		ex.Response, _ = json.Marshal(string(raw))
	}
	if resp.StatusCode != http.StatusOK {
		ex.StopReason, ex.StopDetail = StopError, ErrorDetail(resp.StatusCode, raw)
		if msg := toolCallParseError(resp.StatusCode, raw); msg != "" {
			ex.StopReason, ex.StopDetail = StopMalformed, "Ollama could not parse the model's tool call"
		}
		return ex, nil
	}
	var msg struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string        `json:"finish_reason"`
			Message      wireAssistant `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || len(msg.Choices) == 0 {
		ex.StopReason, ex.StopDetail = StopError, "unreadable response"
		return ex, nil
	}
	choice := msg.Choices[0]
	ex.ServingModel = msg.Model
	ex.Content = o.parse(choice.Message)
	ex.Usage = Usage{InputTokens: msg.Usage.PromptTokens, OutputTokens: msg.Usage.CompletionTokens}
	ex.StopReason = normaliseStop(choice.FinishReason, ex.Content)
	return ex, nil
}

type wireToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type wireAssistant struct {
	Content          string         `json:"content"`
	Reasoning        string         `json:"reasoning"`
	ReasoningContent string         `json:"reasoning_content"`
	ToolCalls        []wireToolCall `json:"tool_calls"`
}

func (o *Ollama) body(r Request) map[string]any {
	msgs := []map[string]any{{"role": "system", "content": r.System}}
	for _, m := range r.Messages {
		msgs = append(msgs, toWire(m)...)
	}
	tools := make([]map[string]any, 0, len(r.Tools))
	for _, t := range r.Tools {
		tools = append(tools, map[string]any{
			"type":     "function",
			"function": map[string]any{"name": t.Name, "description": t.Description, "parameters": t.InputSchema},
		})
	}
	return map[string]any{
		"model": o.Model, "messages": msgs, "tools": tools,
		"temperature": ollamaTemperature, "top_p": ollamaTopP, "seed": ollamaSeed,
		"max_tokens": ollamaMaxTokens, "reasoning_effort": ollamaReasoning, "stream": false,
	}
}

func texts(blocks []Block) string {
	var parts []string
	for _, b := range blocks {
		if b.Type == BlockText {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n\n")
}

func toWire(m Message) []map[string]any {
	if m.Role == "assistant" {
		out := map[string]any{"role": "assistant", "content": texts(m.Content)}
		var calls []map[string]any
		var reasoning []string
		for _, b := range m.Content {
			switch b.Type {
			case BlockToolUse:
				args := string(b.Input)
				var s string
				if json.Unmarshal(b.Input, &s) == nil {
					args = s
				}
				calls = append(calls, map[string]any{"id": b.ID, "type": "function", "function": map[string]any{"name": b.Name, "arguments": args}})
			case BlockReasoning:
				reasoning = append(reasoning, b.Text)
			}
		}
		if len(reasoning) > 0 {
			out["reasoning"] = strings.Join(reasoning, "\n")
		}
		if len(calls) > 0 {
			out["tool_calls"] = calls
		}
		return []map[string]any{out}
	}
	var out []map[string]any
	for _, b := range m.Content {
		if b.Type == BlockToolResult {
			out = append(out, map[string]any{"role": "tool", "tool_call_id": b.ToolUseID, "content": b.Content})
		}
	}
	if t := texts(m.Content); t != "" {
		out = append(out, map[string]any{"role": "user", "content": t})
	}
	return out
}

func (o *Ollama) parse(m wireAssistant) []Block {
	var blocks []Block
	if r := m.Reasoning + m.ReasoningContent; r != "" {
		blocks = append(blocks, Block{Type: BlockReasoning, Text: r})
	}
	if m.Content != "" {
		blocks = append(blocks, Block{Type: BlockText, Text: m.Content})
	}
	for _, c := range m.ToolCalls {
		input := json.RawMessage(c.Function.Arguments)
		if !json.Valid(input) {
			// Unparseable arguments are kept as the string the model sent.
			input, _ = json.Marshal(c.Function.Arguments)
		}
		id := c.ID
		if id == "" {
			o.calls++
			id = fmt.Sprintf("call_%d", o.calls)
		}
		blocks = append(blocks, Block{Type: BlockToolUse, ID: id, Name: c.Function.Name, Input: input})
	}
	return blocks
}

var toolCallParse = regexp.MustCompile(`^(XML syntax error on line \d+: |error parsing tool call)`)

// toolCallParseError reads Ollama's HTTP 500 answer when it cannot parse the model's tool call.
func toolCallParseError(status int, raw []byte) string {
	if status != http.StatusInternalServerError {
		return ""
	}
	var body struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	var msg string
	if json.Unmarshal(body.Error, &msg) != nil {
		var obj struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body.Error, &obj)
		msg = obj.Message
	}
	if toolCallParse.MatchString(msg) {
		return msg
	}
	return ""
}

func normaliseStop(reason string, content []Block) string {
	for _, b := range content {
		if b.Type == BlockToolUse {
			return StopToolUse
		}
	}
	switch reason {
	case "stop":
		return StopEndTurn
	case "length":
		return StopMaxTokens
	}
	return reason
}
