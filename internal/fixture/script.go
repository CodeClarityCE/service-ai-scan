// Package fixture scripts a companion scan of testdata/fixture-app on the fake endpoint, for tests
// and the committed fixture records: model replies and the person's checkpoint answers.
package fixture

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
)

// Script answers as a model scanning the fixture app would, with a few planted mistakes the
// pipeline must catch (missing edge slice, long summaries, a verifier report without a reason).
func Script(req model.Request, _ int) ([]model.Block, string) {
	prompt := firstText(req)
	turn := 0
	for _, m := range req.Messages {
		if m.Role == "assistant" {
			turn++
		}
	}
	retried := strings.Contains(lastText(req), "malformed")
	switch reportTool(req) {
	case pipeline.ToolSlices:
		switch turn {
		case 0:
			return use("list_directory", map[string]any{"path": "src"})
		case 1:
			return use("read_file", map[string]any{"path": "src/server.ts"})
		}
		return report(pipeline.ToolSlices, reconReport(!retried))
	case pipeline.ToolHypotheses:
		title := sliceTitle(prompt)
		if turn == 0 && entryOf(title) != "" {
			return use("read_file", map[string]any{"path": entryOf(title)})
		}
		return report(pipeline.ToolHypotheses, map[string]any{"hypotheses": hypotheses(title), "observations": []any{}})
	case pipeline.ToolFindings:
		title, focus := sliceTitle(prompt), field(prompt, `Attack focus: ([\w-]+)`)
		if turn == 0 && entryOf(title) != "" {
			return use("read_file", map[string]any{"path": entryOf(title)})
		}
		// Later passes find nothing new, so each finding is reported once.
		found := []any{}
		if field(prompt, `Pass (\d+) of`) == "1" {
			found = findings(title, focus)
		}
		return report(pipeline.ToolFindings, map[string]any{"findings": found, "observations": []any{}})
	case pipeline.ToolVerdict:
		file := field(prompt, `"file": "([^"]+)"`)
		if turn == 0 {
			return use("read_file", map[string]any{"path": file})
		}
		return report(pipeline.ToolVerdict, verdict(file, retried))
	case pipeline.ToolMerges:
		return report(pipeline.ToolMerges, map[string]any{"merges": []any{}, "observations": []any{}})
	}
	return []model.Block{{Type: model.BlockText, Text: "No report tool was offered."}}, model.StopEndTurn
}

func firstText(req model.Request) string {
	if len(req.Messages) == 0 || len(req.Messages[0].Content) == 0 {
		return ""
	}
	return req.Messages[0].Content[0].Text
}

func lastText(req model.Request) string {
	var b strings.Builder
	for _, c := range req.Messages[len(req.Messages)-1].Content {
		b.WriteString(c.Text)
		b.WriteString(c.Content)
	}
	return b.String()
}

func reportTool(req model.Request) string {
	for _, t := range req.Tools {
		if strings.HasPrefix(t.Name, "report_") {
			return t.Name
		}
	}
	return ""
}

func field(text, pattern string) string {
	if m := regexp.MustCompile(pattern).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

func sliceTitle(prompt string) string {
	return field(prompt, `Slice S\d+ \([\w-]+, [\w-]+\): (.*)`)
}

func use(name string, input map[string]any) ([]model.Block, string) {
	b, _ := json.Marshal(input)
	return []model.Block{{Type: model.BlockToolUse, ID: "call_" + name, Name: name, Input: b}}, model.StopToolUse
}

func report(name string, input map[string]any) ([]model.Block, string) {
	b, _ := json.Marshal(input)
	return []model.Block{{Type: model.BlockToolUse, ID: "call_report", Name: name, Input: b}}, model.StopToolUse
}

// Slice titles the script proposes, with the file each starts from.
const (
	edgeTitle  = "HTTP server and middleware"
	usersTitle = "User search"
	filesTitle = "File download"
	adminTitle = "Admin reset"
	// JobsTitle is the slice the scripted person adds for the uncovered job.
	JobsTitle = "Clean-up job"
)

func entryOf(title string) string {
	return map[string]string{
		edgeTitle: "src/server.ts", usersTitle: "src/routes/users.ts", filesTitle: "src/routes/files.ts",
		adminTitle: "src/routes/admin.ts", JobsTitle: "src/lib/jobs.ts",
	}[title]
}

func slice(kind, exposure, title, summary string, rank int) map[string]any {
	return map[string]any{
		"kind": kind, "exposure": exposure, "title": title, "entryPoints": []string{entryOf(title)},
		"description": "Requests reach " + entryOf(title) + ".", "reason": "It takes caller input.",
		"summary": summary, "rank": rank,
	}
}

// reconReport is the recon report; the first one calls the listener a handler slice and runs long.
func reconReport(first bool) map[string]any {
	edgeKind, edgeSummary := "edge", "Anyone on the network reaches the Express app, its middleware and its routers"
	if first {
		edgeKind = "handler"
		edgeSummary = strings.Repeat("Anyone on the network reaches the Express app and every router it mounts ", 2)
	}
	return map[string]any{
		"slices": []any{
			slice(edgeKind, "network-public", edgeTitle, edgeSummary, 1),
			slice("handler", "network-login", usersTitle, "A logged-in user searches users by name through a query string", 2),
			slice("handler", "network-login", filesTitle, "A logged-in user downloads a file by name", 3),
			slice("handler", "network-public", adminTitle, "A caller resets the user table through the admin router", 4),
		},
		"inventory": []any{
			map[string]any{"kind": "listener", "file": "src/server.ts", "description": "app.listen on 8080"},
			map[string]any{"kind": "route", "file": "src/routes/users.ts", "description": "GET /users/search"},
			map[string]any{"kind": "route", "file": "src/routes/files.ts", "description": "GET /files/:name"},
			map[string]any{"kind": "route", "file": "src/routes/admin.ts", "description": "POST /admin/reset"},
			map[string]any{"kind": "job", "file": "src/lib/jobs.ts", "description": "purgeOldSessions"},
		},
		"observations": []any{},
	}
}

func hyp(focus string, likelihood float64, severity, summary string, overlaps ...string) map[string]any {
	return map[string]any{
		"attackFocus": focus, "reason": "Caller input reaches code for " + focus + ".", "likelihood": likelihood,
		"severity": severity, "summary": summary, "overlapsWith": append([]string{}, overlaps...),
	}
}

func hypotheses(title string) []any {
	switch title {
	case edgeTitle:
		return []any{
			hyp("broken-access-control", 0.8, "high", "Anyone can call the admin router, which is mounted without the auth middleware"),
			hyp("authentication", 0.6, "high", "The auth middleware may accept any bearer token"),
			hyp("request-origin", 0.2, "medium", "State-changing routes have no Origin or CSRF check"),
			hyp("injection", 0.1, "high", "Query values may reach SQL through the routers"),
			hyp("xss", 0.1, "medium", "Responses may echo request data"),
			hyp("path-traversal", 0.1, "high", "Route parameters may reach file paths"),
			hyp("ssrf", 0.1, "medium", "Request data may reach outgoing requests"),
			hyp("unsafe-deserialization", 0.1, "medium", "The JSON body parser may accept unsafe input"),
		}
	case usersTitle:
		return []any{hyp("injection", 0.9, "critical", "A logged-in user may run SQL through the name query parameter")}
	case filesTitle:
		long := strings.Repeat("A logged-in user may read any file on the server by putting dot-dot segments in the name ", 2)
		return []any{hyp("path-traversal", 0.85, "high", long)}
	case adminTitle:
		return []any{hyp("broken-access-control", 0.9, "critical", "Anyone can reset the user table without logging in", "H1")}
	}
	return []any{}
}

func finding(file string, line int, focus, cwe, owasp, severity, summary, quote string) map[string]any {
	return map[string]any{
		"file": file, "startLine": line, "endLine": line, "attackFocus": focus, "cwe": cwe, "owasp": owasp,
		"sourceToSink": []any{map[string]any{"file": file, "line": line, "description": "caller input reaches the sink"}},
		"explanation":  "Caller input reaches this line without a check.", "severity": severity, "confidence": "high",
		"summary": summary, "overlapsWith": []string{},
		"citations": []any{map[string]any{"file": file, "startLine": line, "endLine": line, "quote": quote}},
	}
}

func findings(title, focus string) []any {
	switch title + "/" + focus {
	case edgeTitle + "/broken-access-control":
		return []any{finding("src/routes/admin.ts", 8, focus, "CWE-306", "A01", "critical",
			"Anyone can POST /admin/reset and empty the user table", `adminRouter.post("/reset", async (_req, res) => {`)}
	case edgeTitle + "/authentication":
		return []any{finding("src/lib/auth.ts", 5, focus, "CWE-287", "A07", "high",
			"Any string after Bearer passes the auth middleware", `if (!token || !token.startsWith("Bearer ")) {`)}
	case usersTitle + "/injection":
		return []any{
			finding("src/routes/users.ts", 10, focus, "CWE-89", "A05", "critical",
				"A logged-in user runs any SQL through the name query parameter", `const rows = await db.query("SELECT * FROM users WHERE name = '" + name + "'");`),
			finding("src/routes/admin.ts", 9, focus, "CWE-89", "A05", "high",
				"The admin reset builds SQL from request data", `await db.query("DROP TABLE users");`),
		}
	case filesTitle + "/path-traversal":
		return []any{
			finding("src/routes/files.ts", 10, focus, "CWE-22", "A01", "high",
				"A logged-in user reads any file with ../ in the name", `const file = path.join("/srv/files", req.params.name);`),
			finding("src/routes/files.ts", 11, focus, "CWE-22", "A01", "high",
				"The joined path is read and sent back", `res.send(await readFile(file, "utf8"));`),
		}
	}
	return []any{}
}

func verdict(file string, retried bool) map[string]any {
	steps := []any{map[string]any{"file": file, "line": 1, "description": "request input enters"}}
	if file == "src/lib/auth.ts" {
		v := map[string]any{"verdict": "refuted", "summary": "The fixture checks tokens nowhere else, but no route trusts the token's content.",
			"reason":       "No route reads the token, so accepting any bearer string grants nothing beyond the prefix check.",
			"sourceToSink": []any{}, "observations": []any{}}
		if !retried {
			delete(v, "reason")
		}
		return v
	}
	return map[string]any{"verdict": "confirmed", "summary": "Request input reaches the sink unchecked.",
		"reason": "The path from the request to the sink has no check.", "sourceToSink": steps,
		"advice": map[string]any{
			"attacker": "Anyone who can send a request to this route.",
			"impact":   "They control what the sink in " + file + " does.",
			"fix":      "Check the request input in " + file + " before it reaches the sink.",
			"test":     "Send a request with unexpected input and expect it to be refused.",
		}, "observations": []any{}}
}

// EdgeScan is what the pinned edge rules report on the fixture app.
const EdgeScan = "src/server.ts:15 codeclarity-edge-listener-http\n" +
	"src/routes/users.ts:7 codeclarity-edge-registration-route\n" +
	"src/routes/files.ts:8 codeclarity-edge-registration-route\n" +
	"src/routes/admin.ts:8 codeclarity-edge-registration-route"

// Tools answers edge_scan with EdgeScan and passes every other call to Next; Semgrep is not in
// the test images.
type Tools struct {
	Next pipeline.Tools
}

// Call implements pipeline.Tools.
func (t Tools) Call(ctx context.Context, tool string, input json.RawMessage) tools.Response {
	if tool == tools.EdgeScan {
		return tools.Response{Outcome: tools.OutcomeOK, Content: EdgeScan}
	}
	return t.Next.Call(ctx, tool, input)
}

// Driver is the scripted person at the checkpoints: it accepts the suggestions, adds the
// suggested slice and rejects the hypotheses the model gave little chance.
type Driver struct{}

// Decide answers one checkpoint.
func (d *Driver) Decide(v pipeline.View) pipeline.Decision {
	dec := pipeline.Decision{Kind: v.Kind, Marks: map[string]string{}}
	switch v.Kind {
	case pipeline.CheckpointRecon:
		var add []pipeline.SliceEdit
		for _, it := range v.Items {
			dec.Marks[it.ID] = "suggested"
			if it.Suggestion != nil && it.Suggestion.Action == "add" {
				add = append(add, pipeline.SliceEdit{Title: JobsTitle, EntryPoints: []string{it.EntryPoints}, Kind: "handler", Exposure: "internal"})
			}
		}
		dec.Add, _ = json.Marshal(add)
		for i := range add {
			dec.Marks[fmt.Sprintf("add:%d", i)] = "suggested"
		}
		dec.Guidance = append(dec.Guidance, guidance("slice", "S2", "The name parameter comes straight from the URL."))
		dec.Marks["guidance:0"] = "typed"
	case pipeline.CheckpointTriage:
		for _, it := range v.Items {
			dec.Marks[it.ID] = "suggested"
			reject := it.Suggestion != nil && it.Suggestion.Action == "reject"
			if it.Confidence == "low" && !reject {
				reject, dec.Marks[it.ID] = true, "typed"
			}
			if reject {
				dec.Reject = append(dec.Reject, it.ID)
			}
		}
	case pipeline.CheckpointFindings:
		for _, it := range v.Items {
			switch {
			case it.Suggestion == nil:
				dec.Accepted, dec.Marks[it.ID] = append(dec.Accepted, it.ID), "typed"
			case it.Suggestion.Action == "accept":
				dec.Accepted, dec.Marks[it.ID] = append(dec.Accepted, it.ID), "suggested"
			default:
				dec.Rejected, dec.Marks[it.ID] = append(dec.Rejected, it.ID), "suggested"
			}
		}
	default:
		panic(fmt.Sprintf("no scripted answer for a %s checkpoint", v.Kind))
	}
	return dec
}

func guidance(kind, id, text string) pipeline.GuidanceInput {
	var g pipeline.GuidanceInput
	g.Target.Kind, g.Target.ID, g.Text = kind, id, text
	return g
}
