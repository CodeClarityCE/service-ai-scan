package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/fixture"
	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/google/uuid"
)

// state reads the pipeline state the scan row holds.
func (h *harness) state(t *testing.T) *pipeline.State {
	t.Helper()
	st, err := loadState(h.store.scans[h.scan])
	if err != nil || st == nil {
		t.Fatalf("no pipeline state: %v", err)
	}
	return st
}

// checkpoints lists the scan's checkpoints in order.
func (h *harness) checkpoints() []*Checkpoint {
	out := make([]*Checkpoint, 0, len(h.store.checkpoints))
	for i := 1; i <= len(h.store.checkpoints); i++ {
		for _, cp := range h.store.checkpoints {
			if cp.Seq == i {
				out = append(out, cp)
			}
		}
	}
	return out
}

func item(v pipeline.View, id string) pipeline.Item {
	for _, it := range v.Items {
		if it.ID == id {
			return it
		}
	}
	return pipeline.Item{}
}

func TestCompanionScanOfTheFixtureApp(t *testing.T) {
	h := newFixtureHarness(t)
	h.drain(t)
	sc := h.store.scans[h.scan]
	if sc.Status != StatusFinished {
		t.Fatalf("scan ended %s (%v)", sc.Status, sc.FailureReason)
	}
	st := h.state(t)
	cps := h.checkpoints()
	var kinds []string
	for _, cp := range cps {
		kinds = append(kinds, cp.Kind)
	}
	want := "recon triage findings"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("checkpoints %v", kinds)
	}

	// Recon: the retry put the listener in an edge slice, and the uncovered job was suggested and added.
	recon := cps[0].View
	if s := st.Slices[0]; s.Kind != "edge" || s.Title != "HTTP server and middleware" || s.SummaryFallback {
		t.Fatalf("first slice %+v", s)
	}
	gap := item(recon, "C1")
	if gap.Suggestion == nil || gap.Suggestion.Action != "add" || gap.EntryPoints != "src/lib/jobs.ts" {
		t.Fatalf("coverage gap %+v", gap)
	}
	if s := st.Slices[4]; s.Title != fixture.JobsTitle || s.Source != "user" || !contains(st.Triaged, s.Key) {
		t.Fatalf("added slice %+v", s)
	}

	// Triage: every catalog focus on the edge slice, the model overlap suggested for rejection.
	edge := 0
	for _, hy := range st.Hypotheses {
		if hy.Slice == "S1" {
			edge++
		}
	}
	if edge != len(pipeline.Catalog) {
		t.Fatalf("edge slice got %d hypotheses, want one per focus", edge)
	}
	admin := item(cps[1].View, "H11")
	if admin.Suggestion == nil || admin.Suggestion.Action != "reject" || strings.Join(admin.Overlap, ",") != "~ H1" {
		t.Fatalf("admin hypothesis %+v", admin)
	}
	files := item(cps[1].View, "H10")
	if len([]rune(files.Summary)) != pipeline.SummaryMaxChars || !strings.HasSuffix(files.Summary, "...") {
		t.Fatalf("a summary still too long after the retry is cut: %q", files.Summary)
	}

	// Iteration: the pick took the edge slice's best first, and the passes ran without a question.
	for key, n := range map[string]bool{"H1": true, "H11": false} {
		if hy := st.Hypotheses[slices.IndexFunc(st.Hypotheses, func(h pipeline.Hypothesis) bool { return h.Key == key })]; (hy.Passes > 0) != n {
			t.Fatalf("%s ran %d passes", key, hy.Passes)
		}
	}

	// Findings: stable ids, a rule merge, and suggestions from the verifier and the citation check.
	findings := cps[len(cps)-1].View
	var ids []string
	for _, it := range findings.Items {
		ids = append(ids, it.ID)
	}
	if strings.Join(ids, " ") != "F1 F2 F3 F4 F6" {
		t.Fatalf("listed findings %v", ids)
	}
	if f4 := item(findings, "F4"); strings.Join(f4.Also, ",") != "F5" || f4.Location != "src/routes/files.ts:10" {
		t.Fatalf("F4 %+v", f4)
	}
	suggest := map[string]string{}
	for _, it := range findings.Items {
		if it.Suggestion != nil {
			suggest[it.ID] = it.Suggestion.Action
		}
	}
	if s, _ := json.Marshal(suggest); string(s) != `{"F1":"accept","F2":"accept","F4":"accept","F6":"reject"}` {
		t.Fatalf("suggestions %s", s)
	}
	if f3 := item(findings, "F3"); f3.Why == nil || len(f3.Why.CitationFlags) != 1 || f3.Why.CitationFlags[0].Flag != "quote-mismatch" {
		t.Fatalf("F3 citation flags %+v", f3.Why)
	}
	if f6 := item(findings, "F6"); f6.Verdict != "refuted" {
		t.Fatalf("F6 verdict %q", f6.Verdict)
	}

	// The record holds every answer with its marks, and its chain verifies.
	rec, err := record.Read(filepath.Join(h.runner.recordDir(sc)))
	if err != nil {
		t.Fatal(err)
	}
	answered, retries := 0, 0
	for _, e := range rec.Events {
		switch e.Type {
		case "checkpoint.answered":
			answered++
		case "probe.retry":
			retries++
		}
	}
	if answered != len(cps) || retries != 3 {
		t.Fatalf("record has %d answers and %d retries", answered, retries)
	}
	if !strings.Contains(string(rec.Events[len(rec.Events)-1].Data), `"findings":5`) {
		t.Fatalf("last event %s %s", rec.Events[len(rec.Events)-1].Type, rec.Events[len(rec.Events)-1].Data)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// answerer is the user the tests answer checkpoints as.
var answerer = uuid.MustParse("6f1c2a52-0d3e-4c6b-9a57-3f0e8b1d2c4a")

// answerLikeTheAPI stores a decision and queues the scan again with the apply step next, as the API
// does; admission then resumes it.
func (d *dbHarness) answerLikeTheAPI(t *testing.T, decide func(pipeline.View) pipeline.Decision) bool {
	t.Helper()
	var cp Checkpoint
	err := d.db.DB.NewSelect().Model(&cp).Where(`"scanId" = ? AND status = 'waiting'`, d.scan).Scan(context.Background())
	if err != nil {
		return false
	}
	dec, _ := json.Marshal(decide(cp.View))
	d.exec(t, `UPDATE ai_scan_checkpoint SET status = 'answered', decision = ?, answered_on = ?, decision_ms = 2000, why_count = 0, "answeredById" = ?
		WHERE id = ? AND status = 'waiting'`, string(dec), d.clock.Now(), answerer, cp.ID)
	d.exec(t, `UPDATE ai_scan SET status = 'queued', step_seq = step_seq + 1, next_step = ?, stage = 'apply',
		heartbeat_at = ?, step_attempt = 0, requeued_at = NULL WHERE id = ? AND status = 'waiting_for_user'`,
		fmt.Sprintf(`{"kind":"apply","checkpointId":"%s"}`, cp.ID), d.clock.Now(), d.scan)
	d.admit(t)
	return true
}

// companionOnPostgres runs the fixture scan to its end on Postgres, answered like the API does.
func companionOnPostgres(t *testing.T, reply func(*dbHarness, model.Request, int) ([]model.Block, string)) *dbHarness {
	t.Helper()
	d := newDBHarness(t, reply)
	fx := newFixtureHarness(t)
	d.runner.DownloadPath, d.runner.Tools = fx.runner.DownloadPath, fixture.Tools{Next: d.runner.Tools}
	// The fixture checkout sits under the memory harness's scan; point this scan at it.
	mem := fx.store.scans[fx.scan]
	d.exec(t, `INSERT INTO project (id, type) VALUES (?, 'GITHUB')`, mem.ProjectID)
	d.exec(t, `UPDATE ai_scan SET "organizationId" = ?, "projectId" = ? WHERE id = ?`, mem.OrganizationID, mem.ProjectID, d.scan)
	d.exec(t, `UPDATE analysis SET "projectId" = ? WHERE id = (SELECT "analysisId" FROM ai_scan WHERE id = ?)`, mem.ProjectID, d.scan)
	driver := &fixture.Driver{}
	d.admit(t)
	for {
		d.run(t)
		if !d.answerLikeTheAPI(t, driver.Decide) {
			break
		}
	}
	if sc := d.get(t); sc.Status != StatusFinished {
		t.Fatalf("scan ended %s (%v)", sc.Status, sc.FailureReason)
	}
	return d
}

func TestCompanionScanOnPostgresKeepsItsRows(t *testing.T) {
	d := companionOnPostgres(t, func(_ *dbHarness, req model.Request, i int) ([]model.Block, string) { return fixture.Script(req, i) })
	count := func(q string) int {
		var n int
		if err := d.db.DB.NewRaw(q, d.scan).Scan(context.Background(), &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM ai_scan_slice WHERE "scanId" = ? AND kept`); n != 5 {
		t.Fatalf("%d kept slices", n)
	}
	if n := count(`SELECT count(*) FROM ai_scan_hypothesis WHERE "scanId" = ? AND status = 'rejected'`); n != 7 {
		t.Fatalf("%d rejected hypotheses", n)
	}
	var merged string
	if err := d.db.DB.NewRaw(`SELECT f.key FROM ai_scan_finding f JOIN ai_scan_finding m ON m.id = f."mergedIntoId" WHERE f."scanId" = ? AND m.key = 'F4'`, d.scan).Scan(context.Background(), &merged); err != nil || merged != "F5" {
		t.Fatalf("F5 merged into F4: %q %v", merged, err)
	}
	if n := count(`SELECT count(*) FROM ai_scan_finding WHERE "scanId" = ? AND verdict = 'accepted' AND review_state = 'confirmed'`); n != 4 {
		t.Fatalf("%d verifier-accepted findings Confirmed at the checkpoint", n)
	}
	if n := count(`SELECT count(*) FROM ai_scan_finding WHERE "scanId" = ? AND verdict = 'refuted' AND review_state = 'false_positive'`); n != 1 {
		t.Fatalf("%d refuted findings rejected at the checkpoint", n)
	}
	q := `SELECT count(*) FROM ai_scan_finding_review r JOIN ai_scan_finding f ON f.id = r."findingId" WHERE f."scanId" = ? AND r.source = 'checkpoint' AND r."authorId" = '` + answerer.String() + `' AND r.state = f.review_state`
	if n := count(q + ` AND r.note IS NULL`); n != 4 {
		t.Fatalf("%d checkpoint Confirmed reviews", n)
	}
	if n := count(q + ` AND r.note = 'rejected at the findings checkpoint'`); n != 1 {
		t.Fatalf("%d checkpoint False positive reviews", n)
	}
	checkGolden(t, filepath.Join("..", "..", "testdata", "finding-rows.json"), findingRows(t, d))
	if n := count(`SELECT count(*) FROM ai_scan_checkpoint WHERE "scanId" = ? AND status = 'answered'`); n != 3 {
		t.Fatalf("%d answered checkpoints", n)
	}
}

func TestASkipStoredByTheAPIEndsTheHypothesisAndSurvives(t *testing.T) {
	d := companionOnPostgres(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if strings.Contains(req.Messages[0].Content[0].Text, "Attack focus: ") {
			d.exec(t, `UPDATE ai_scan_hypothesis SET skipped_on = now(), "skippedById" = ? WHERE "scanId" = ? AND key IN ('H1', 'H9') AND skipped_on IS NULL`, answerer, d.scan)
		}
		return fixture.Script(req, i)
	})
	var rows []struct {
		Key    string
		Stop   string
		Passes int
	}
	err := d.db.DB.NewRaw(`SELECT key, detail->>'stop' AS stop, (detail->>'passes')::int AS passes FROM ai_scan_hypothesis
		WHERE "scanId" = ? AND skipped_on IS NOT NULL ORDER BY key`, d.scan).Scan(context.Background(), &rows)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(rows); got != "[{H1 user-skipped 1} {H9 user-skipped 0}]" {
		t.Fatalf("skipped rows %s", got)
	}
}

func TestStopMidIterationMergesAndChecksTheFindingsSoFar(t *testing.T) {
	h := newFixtureHarness(t)
	h.fake.Replies = func(req model.Request, i int) ([]model.Block, string) {
		if strings.Contains(req.Messages[0].Content[0].Text, "Attack focus: path-traversal\n") {
			_ = h.store.RequestStop(context.Background(), h.scan, "Stopped by a user.")
		}
		return fixture.Script(req, i)
	}
	h.drain(t)
	sc := h.store.scans[h.scan]
	if sc.Status != StatusStopped {
		t.Fatalf("scan ended %s", sc.Status)
	}
	st := h.state(t)
	var keys []string
	for _, f := range st.Findings {
		if !f.Checked || f.Verdict == nil {
			t.Fatalf("%s was not wrapped up: %+v", f.Key, f)
		}
		keys = append(keys, f.Key)
	}
	// The cut pass's findings are dropped with it; earlier ones are kept, checked and merged.
	if strings.Join(keys, " ") != "F1 F2 F3" || !st.Merged {
		t.Fatalf("findings %v, merged %v", keys, st.Merged)
	}
	rec, err := record.Read(h.runner.recordDir(sc))
	if err != nil {
		t.Fatal(err)
	}
	var tail []string
	for _, e := range rec.Events[len(rec.Events)-8:] {
		tail = append(tail, e.Type)
	}
	if got := strings.Join(tail, " "); !strings.HasSuffix(got, "citation.check scan.stopped") || strings.Contains(got, "verifier") {
		t.Fatalf("record ends %s", got)
	}
}

// countsAtFirstPass drives the fixture scan and returns its counts as its first pass starts.
func countsAtFirstPass(t *testing.T) (*Scan, PipelineProgress) {
	t.Helper()
	h := newFixtureHarness(t)
	var at *Scan
	var first PipelineProgress
	h.runner.PipelineProgress = func(ctx context.Context, sc *Scan) (PipelineProgress, error) {
		pp, err := PipelineCounts(ctx, sc)
		if next := h.store.scans[h.scan].NextStep; at == nil && next != nil && next.Kind == pipeline.StepPass {
			row := *sc
			at, first = &row, pp
		}
		return pp, err
	}
	h.drain(t)
	if at == nil {
		t.Fatal("no pass ran")
	}
	return at, first
}

func TestPipelineCountsFeedTheProgressLine(t *testing.T) {
	_, pp := countsAtFirstPass(t)
	// Four hypotheses picked, none passed yet.
	got := fmt.Sprintf("%d %d %d %d", *pp.HypothesesLeft, *pp.CurrentPass, *pp.MaxPasses, *pp.ProbesLeft)
	if got != "4 1 12 49" {
		t.Fatalf("counts %s", got)
	}
}

func TestProgressFollowsTriageSliceBySlice(t *testing.T) {
	h := newFixtureHarness(t)
	done, found := 0, 0
	h.runner.PipelineProgress = func(ctx context.Context, sc *Scan) (PipelineProgress, error) {
		pp, err := PipelineCounts(ctx, sc)
		next := h.store.scans[h.scan].NextStep
		if err != nil || next == nil || next.Kind != pipeline.StepTriage {
			return pp, err
		}
		// Saved before the next step runs, so it names the slice that step is on.
		if pp.Slice == nil || pp.Slice.Key != next.Key || pp.Slice.Title == "" {
			t.Errorf("slice %+v while %s is next", pp.Slice, next.Key)
		}
		if pp.SlicesDone == nil || *pp.SlicesDone != done || *pp.SlicesTotal <= done {
			t.Errorf("slices done %v, want %d", pp.SlicesDone, done)
		}
		if pp.HypothesesFound == nil || *pp.HypothesesFound < found || (done > 0 && *pp.HypothesesFound == 0) {
			t.Errorf("hypotheses found %v after %d", pp.HypothesesFound, found)
		} else {
			found = *pp.HypothesesFound
		}
		if pp.HypothesesLeft != nil || pp.HypothesesCap == nil || *pp.HypothesesCap != pipeline.MaxHypotheses {
			t.Errorf("before picking: left %v, cap %v", pp.HypothesesLeft, pp.HypothesesCap)
		}
		done++
		return pp, nil
	}
	h.drain(t)
	if done < 2 {
		t.Fatalf("saw %d triage steps, want several", done)
	}
	// Once triage is over the scan counts what is left instead.
	pp, err := PipelineCounts(context.Background(), h.store.scans[h.scan])
	if err != nil || pp.Slice != nil || pp.SlicesTotal != nil || pp.HypothesesCap != nil || pp.HypothesesLeft == nil || *pp.HypothesesFound < found {
		t.Fatalf("after triage %+v, %v", pp, err)
	}
}

func TestProgressNamesTheIteratedHypothesis(t *testing.T) {
	sc, pp := countsAtFirstPass(t)
	if pp.Hypothesis == nil || pp.Hypothesis.Key == "" || pp.Hypothesis.Summary == "" {
		t.Fatalf("hypothesis %+v", pp.Hypothesis)
	}
	raw, _ := json.Marshal(buildProgress(sc, 0, time.Now(), pp))
	if !strings.Contains(string(raw), `"hypothesis":{"key":"`+pp.Hypothesis.Key+`","summary":`) {
		t.Fatalf("progress %s", raw)
	}
}

// findingRows reads the scan's finding rows as the API reads them, ids replaced by keys.
func findingRows(t *testing.T, d *dbHarness) []byte {
	t.Helper()
	var raw string
	err := d.db.DB.NewRaw(`SELECT json_agg(json_build_object(
		'key', f.key, 'merged_into', m.key, 'summary', f.summary, 'cwe', f.cwe, 'severity', f.severity,
		'confidence', f.confidence, 'file', f.file, 'line', f.line, 'verdict', f.verdict,
		'review_state', f.review_state, 'focus', h.focus, 'detail', f.detail) ORDER BY length(f.key), f.key)
		FROM ai_scan_finding f LEFT JOIN ai_scan_finding m ON m.id = f."mergedIntoId"
		LEFT JOIN ai_scan_hypothesis h ON h.id = f."hypothesisId" WHERE f."scanId" = ?`, d.scan).Scan(context.Background(), &raw)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	return append(out, '\n')
}

// checkGolden compares got with a golden file; UPDATE_GOLDEN=1 rewrites it.
func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // a golden file path written in the test
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s differs (UPDATE_GOLDEN=1 rewrites it); got:\n%s", path, got)
	}
}
