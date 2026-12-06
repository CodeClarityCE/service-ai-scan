package model

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeOllama(t *testing.T, numCtx int, chat func(body map[string]any) (int, string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_, _ = io.WriteString(w, `{"version":"0.13.1"}`)
		case "/api/tags":
			_, _ = io.WriteString(w, `{"models":[{"name":"qwen-scan:128k"}]}`)
		case "/api/show":
			_ = json.NewEncoder(w).Encode(map[string]string{"parameters": "temperature 1\nnum_ctx " + itoa(numCtx) + "\n"})
		case "/v1/chat/completions":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			status, out := chat(body)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, out)
		default:
			http.NotFound(w, r)
		}
	}))
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestOllamaCheck(t *testing.T) {
	srv := fakeOllama(t, 131072, nil)
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "qwen-scan:128k", ContextLength: 131072}
	if err := o.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	o.Model = "other"
	if err := o.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "no model") {
		t.Fatalf("got %v", err)
	}
}

func TestOllamaCheckRefusesSmallContext(t *testing.T) {
	srv := fakeOllama(t, 32768, nil)
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "qwen-scan:128k", ContextLength: 131072}
	if err := o.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "num_ctx 32768") {
		t.Fatalf("got %v", err)
	}
	o.ContextLength = 65536
	if err := o.Check(context.Background()); err == nil {
		t.Fatal("a configured context under 128K must fail")
	}
}

func TestOllamaSendParsesToolCalls(t *testing.T) {
	var sent map[string]any
	srv := fakeOllama(t, 131072, func(body map[string]any) (int, string) {
		sent = body
		return 200, `{"model":"qwen-scan:128k","choices":[{"finish_reason":"tool_calls","message":{"content":"","reasoning":"think","tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a.ts\"}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":3}}`
	})
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "qwen-scan:128k", ContextLength: 131072}
	ex, err := o.Send(context.Background(), Request{
		System:   "sys",
		Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "go"}}}},
		Tools:    []Tool{{Name: "read_file", InputSchema: map[string]any{"type": "object"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ex.StopReason != StopToolUse || len(ex.Content) != 2 || string(ex.Content[1].Input) != `{"path":"a.ts"}` || ex.Usage.InputTokens != 10 {
		t.Fatalf("got %+v", ex)
	}
	msgs := sent["messages"].([]any)
	if msgs[0].(map[string]any)["role"] != "system" {
		t.Fatalf("sent %v", sent)
	}
	// The operator's Modelfile sets sampling; the service overrides none of it.
	for _, k := range []string{"temperature", "top_p", "seed"} {
		if _, ok := sent[k]; ok {
			t.Fatalf("sent a %s override", k)
		}
	}
	if s := o.Settings(); s["seed"] != nil || s["temperature"] != nil || s["sampling"] != "modelfile" {
		t.Fatalf("settings %v", s)
	}
}

func TestOllamaToolCallParseErrorIsMalformed(t *testing.T) {
	srv := fakeOllama(t, 131072, func(map[string]any) (int, string) {
		return 500, `{"error":"XML syntax error on line 3: unexpected EOF"}`
	})
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "qwen-scan:128k", ContextLength: 131072}
	ex, err := o.Send(context.Background(), Request{Messages: []Message{{Role: "user"}}})
	if err != nil || ex.StopReason != StopMalformed {
		t.Fatalf("got %+v, %v", ex, err)
	}
}
