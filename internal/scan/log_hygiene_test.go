package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
)

// logLines decodes the harness's JSON log lines.
func logLines(t *testing.T, h *harness) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(h.logs.String()))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not a JSON log line: %s", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

func TestProbeLogLinesHoldNoToolResultText(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.drain(t)
	var results []string
	for _, r := range h.fake.Requests() {
		for _, m := range r.Messages {
			for _, b := range m.Content {
				if b.Type == model.BlockToolResult && strings.Contains(b.Content, canary) {
					results = append(results, b.Content)
				}
			}
		}
	}
	if len(results) == 0 {
		t.Fatal("no tool result held the planted text, so the test proves nothing")
	}
	probeLines := 0
	for _, line := range logLines(t, h) {
		if _, ok := line["probe_id"]; !ok {
			continue
		}
		probeLines++
		text, _ := json.Marshal(line)
		for _, res := range results {
			for _, l := range strings.Split(res, "\n") {
				if l = strings.TrimSpace(l); len(l) >= 8 && strings.Contains(string(text), l) {
					t.Fatalf("a probe log line holds tool result text %q:\n%s", l, text)
				}
			}
		}
	}
	if probeLines == 0 {
		t.Fatal("the probe logged nothing, so the test proves nothing")
	}
}

func TestModelErrorTurnLogsOnlyTheCutDetail(t *testing.T) {
	h := newHarness(t, nil)
	tail := "ECHOED-" + canary
	h.runner.Endpoint = errorEndpoint{detail: model.ErrorDetail(500, []byte(`{"error":"`+strings.Repeat("x", 200)+tail+`"}`))}
	h.drain(t)
	found := false
	for _, line := range logLines(t, h) {
		if line["msg"] == "model turn" && line["model_error"] == "HTTP 500: "+strings.Repeat("x", 200) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no model turn line with the cut error:\n%s", h.logs.String())
	}
	if strings.Contains(h.logs.String(), tail) {
		t.Fatal("the error text past 200 characters reached the logs")
	}
}

// errorEndpoint answers every request with an endpoint error.
type errorEndpoint struct{ detail string }

func (errorEndpoint) Settings() map[string]any { return map[string]any{"kind": "fake"} }

func (e errorEndpoint) Send(_ context.Context, _ model.Request) (model.Exchange, error) {
	return model.Exchange{Status: 500, StopReason: model.StopError, StopDetail: e.detail, Response: []byte(`{}`)}, nil
}
