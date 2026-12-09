package model

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestOllamaErrorDetailIsStatusPlus200Characters(t *testing.T) {
	head := strings.Repeat("a", 200)
	echoed := "ECHOED-PROMPT-tail-that-must-not-survive"
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"message": head + echoed}})
	srv := fakeOllama(t, 131072, func(map[string]any) (int, string) { return 503, string(body) })
	defer srv.Close()
	o := &Ollama{BaseURL: srv.URL, Model: "qwen-scan:128k", ContextLength: 131072}
	ex, err := o.Send(context.Background(), Request{Messages: []Message{{Role: "user", Content: []Block{{Type: BlockText, Text: "hi"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if ex.StopReason != StopError || ex.StopDetail != "HTTP 503: "+head {
		t.Fatalf("stop %s, detail %q", ex.StopReason, ex.StopDetail)
	}
}

func TestErrorDetail(t *testing.T) {
	long := strings.Repeat("é", 250)
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{500, `{"error":"model runner crashed"}`, "HTTP 500: model runner crashed"},
		{400, `{"error":{"type":"invalid","message":"bad tool schema"}}`, "HTTP 400: bad tool schema"},
		{502, `<html>Bad gateway</html>`, "HTTP 502: <html>Bad gateway</html>"},
		{429, ``, "HTTP 429"},
		// Cut by characters, not bytes, so a multi-byte letter is never split.
		{500, `{"error":"` + long + `"}`, "HTTP 500: " + strings.Repeat("é", 200)},
	} {
		if got := ErrorDetail(c.status, []byte(c.body)); got != c.want {
			t.Fatalf("ErrorDetail(%d, %q) = %q, want %q", c.status, c.body, got, c.want)
		}
	}
}
