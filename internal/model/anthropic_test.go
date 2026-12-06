package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// stubAnthropic answers /v1/messages with the queued bodies and records each request and key
// (the SDK sends the key as x-api-key or as a bearer token, by version).
type stubAnthropic struct {
	srv      *httptest.Server
	mu       sync.Mutex
	answers  []stubAnswer
	requests []map[string]any
	keys     []string
}

type stubAnswer struct {
	status int
	body   string
}

func newStubAnthropic(t *testing.T) *stubAnthropic {
	t.Helper()
	s := &stubAnthropic{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		key := r.Header.Get("x-api-key")
		if key == "" {
			key = strings.TrimPrefix(r.Header.Get("authorization"), "Bearer ")
		}
		s.keys = append(s.keys, key)
		w.Header().Set("content-type", "application/json")
		switch {
		case r.URL.Path == "/v1/models/claude-opus-5-5":
			if key != "sk-ant-good" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"type":"model","id":"claude-opus-5-5","display_name":"Claude Opus 5.5","created_at":"2026-10-01T00:00:00Z"}`)
		case strings.HasPrefix(r.URL.Path, "/v1/models/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"not_found_error","message":"model not found"}}`)
		case r.URL.Path == "/v1/messages":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.requests = append(s.requests, body)
			a := stubAnswer{status: 500, body: `{"type":"error","error":{"type":"api_error","message":"no answer queued"}}`}
			if len(s.answers) > 0 {
				a, s.answers = s.answers[0], s.answers[1:]
			}
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(a.status)
			_, _ = io.WriteString(w, a.body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubAnthropic) answer(status int, body string) {
	s.mu.Lock()
	s.answers = append(s.answers, stubAnswer{status, body})
	s.mu.Unlock()
}

const toolTurn = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
 "content":[{"type":"thinking","thinking":"","signature":"sig-1"},{"type":"text","text":"Reading."},
  {"type":"tool_use","id":"toolu_1","name":"read_file","input":{"path":"a.js"}}],
 "stop_reason":"tool_use","stop_details":null,
 "usage":{"input_tokens":100,"cache_creation_input_tokens":2000,"cache_read_input_tokens":30000,"output_tokens":500}}`

func testAnthropic(s *stubAnthropic, key *string) *Anthropic {
	return &Anthropic{
		BaseURL: s.srv.URL, Model: "claude-opus-5-5", Client: s.srv.Client(),
		Key: func(context.Context) (string, error) { return *key, nil },
	}
}

func TestAnthropicSendsTheFixedSettingsAndReadsTheTurn(t *testing.T) {
	s := newStubAnthropic(t)
	key := "sk-ant-first"
	a := testAnthropic(s, &key)
	s.answer(200, toolTurn)
	req := Request{
		System:   "You are a scanner.",
		Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "Go."}}}},
		Tools:    []Tool{{Name: "read_file", Description: "Read a file.", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}}},
	}
	ex, err := a.Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ex.StopReason != StopToolUse || ex.Status != 200 || ex.ServingModel != "claude-opus-5-5" {
		t.Fatalf("exchange %+v", ex)
	}
	// Input counts every prompt token, cached or not, so the context budget sees the whole prompt.
	want := Usage{InputTokens: 32100, OutputTokens: 500, CacheWriteTokens: 2000, CacheReadTokens: 30000}
	if ex.Usage != want {
		t.Fatalf("usage %+v, want %+v", ex.Usage, want)
	}
	if len(ex.Content) != 3 || ex.Content[0].Type != BlockReasoning || ex.Content[0].Signature != "sig-1" ||
		ex.Content[2].Type != BlockToolUse || ex.Content[2].ID != "toolu_1" || string(ex.Content[2].Input) != `{"path":"a.js"}` {
		t.Fatalf("content %+v", ex.Content)
	}

	body := s.requests[0]
	if body["model"] != "claude-opus-5-5" {
		t.Fatalf("model %v", body["model"])
	}
	if oc, _ := body["output_config"].(map[string]any); oc["effort"] != "high" {
		t.Fatalf("output_config %v", body["output_config"])
	}
	if cc, _ := body["cache_control"].(map[string]any); cc["ttl"] != "1h" {
		t.Fatalf("top-level cache_control %v", body["cache_control"])
	}
	sys, _ := body["system"].([]any)
	if len(sys) != 1 || sys[0].(map[string]any)["cache_control"].(map[string]any)["ttl"] != "1h" {
		t.Fatalf("system %v", body["system"])
	}
	if _, ok := body["fallbacks"]; ok {
		t.Fatal("fallbacks must stay off")
	}
	if s.keys[0] != "sk-ant-first" {
		t.Fatalf("key %q", s.keys[0])
	}

	// The thinking block goes back unchanged, and a replaced key is used at the next request.
	key = "sk-ant-second"
	s.answer(200, `{"id":"msg_2","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"Done."}],"stop_reason":"end_turn","stop_details":null,"usage":{"input_tokens":10,"output_tokens":5}}`)
	req.Messages = append(req.Messages, Message{Role: "assistant", Content: ex.Content},
		Message{Role: "user", Content: []Block{{Type: BlockToolResult, ToolUseID: "toolu_1", Content: "const a = 1"}}})
	ex2, err := a.Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ex2.StopReason != StopEndTurn || s.keys[1] != "sk-ant-second" {
		t.Fatalf("stop %s, key %q", ex2.StopReason, s.keys[1])
	}
	msgs := s.requests[1]["messages"].([]any)
	asst := msgs[1].(map[string]any)["content"].([]any)
	if th := asst[0].(map[string]any); th["type"] != "thinking" || th["signature"] != "sig-1" {
		t.Fatalf("thinking sent back as %v", th)
	}
	if tr := msgs[2].(map[string]any)["content"].([]any)[0].(map[string]any); tr["type"] != "tool_result" || tr["tool_use_id"] != "toolu_1" {
		t.Fatalf("tool result sent as %v", tr)
	}
}

func TestAnthropicCountsARefusal(t *testing.T) {
	s := newStubAnthropic(t)
	key := "sk-ant-first"
	s.answer(200, `{"id":"msg_3","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":"x"},"usage":{"input_tokens":10,"output_tokens":0}}`)
	ex, err := testAnthropic(s, &key).Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "Go."}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if ex.StopReason != StopRefusal || ex.StopDetail != "refusal: cyber" {
		t.Fatalf("stop %q detail %q", ex.StopReason, ex.StopDetail)
	}
}

func TestAnthropicCutsAnErrorAnswer(t *testing.T) {
	s := newStubAnthropic(t)
	key := "sk-ant-first"
	s.answer(400, `{"type":"error","error":{"type":"invalid_request_error","message":"`+strings.Repeat("x", 300)+`"}}`)
	a := testAnthropic(s, &key)
	ex, err := a.Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "Go."}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if ex.StopReason != StopError || ex.Status != 400 || ex.StopDetail != "HTTP 400: "+strings.Repeat("x", 200) {
		t.Fatalf("exchange %+v", ex)
	}

	// A key that cannot be read ends the turn as an error without calling the endpoint.
	a.Key = func(context.Context) (string, error) { return "", errors.New("gone") }
	ex, err = a.Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "Go."}}}}})
	if err != nil || ex.StopReason != StopError || len(s.requests) != 1 {
		t.Fatalf("exchange %+v, %v, %d requests", ex, err, len(s.requests))
	}
}

func TestAnthropicCheckLooksTheModelUpWithTheKey(t *testing.T) {
	s := newStubAnthropic(t)
	key := "sk-ant-good"
	a := testAnthropic(s, &key)
	if err := a.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	key = "sk-ant-bad"
	if err := a.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("bad key: %v", err)
	}
	key = "sk-ant-good"
	a.Model = "claude-nope"
	if err := a.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "claude-nope") {
		t.Fatalf("unknown model: %v", err)
	}
}

func TestAnthropicSettingsNeverHoldTheKey(t *testing.T) {
	s := newStubAnthropic(t)
	key := "sk-ant-secret-value"
	settings, _ := json.Marshal(testAnthropic(s, &key).Settings())
	if strings.Contains(string(settings), "sk-ant") {
		t.Fatalf("settings hold the key: %s", settings)
	}
	for _, want := range []string{`"effort":"high"`, `"fallback":false`, `"refusalsCounted":true`, `"promptCacheTtl":"1h"`} {
		if !strings.Contains(string(settings), want) {
			t.Fatalf("settings %s lack %s", settings, want)
		}
	}
}
