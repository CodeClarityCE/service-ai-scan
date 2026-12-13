package model

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

// Fake answers from a script, never a real model. Tests and the dev stack use it.
type Fake struct {
	Replies func(req Request, index int) ([]Block, string)

	mu       sync.Mutex
	requests []Request
}

// Settings implements Endpoint.
func (f *Fake) Settings() map[string]any {
	return map[string]any{"kind": "fake", "model": "fake-model"}
}

// Check implements Checker; a fake is always ready.
func (f *Fake) Check(context.Context) error { return nil }

// Requests returns the requests seen so far.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// Send implements Endpoint.
func (f *Fake) Send(_ context.Context, req Request) (Exchange, error) {
	f.mu.Lock()
	index := len(f.requests)
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	content, stop := f.Replies(req, index)
	if content == nil {
		return Exchange{}, fmt.Errorf("fake endpoint has no reply for request %d", index+1)
	}
	reqJSON, _ := json.Marshal(req)
	respJSON, _ := json.Marshal(map[string]any{"content": content, "stop_reason": stop})
	return Exchange{
		Request: reqJSON, Status: 200, Response: respJSON, ServingModel: "fake-model",
		StopReason: stop, Content: content, LatencyMs: 1,
	}, nil
}

// ListThenFinish is the default script: list the project root once, then end the turn.
func ListThenFinish(req Request, _ int) ([]Block, string) {
	last := req.Messages[len(req.Messages)-1]
	for _, b := range last.Content {
		if b.Type == BlockToolResult {
			return []Block{{Type: BlockText, Text: "Listed the project root."}}, StopEndTurn
		}
	}
	return []Block{{Type: BlockToolUse, ID: "call_1", Name: "list_directory", Input: json.RawMessage(`{"path":"."}`)}}, StopToolUse
}
