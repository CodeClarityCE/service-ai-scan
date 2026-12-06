package scan

import (
	"context"

	"encoding/json"
	"github.com/CodeClarityCE/service-ai-scan/internal/fixture"
	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"strings"
	"testing"

	"github.com/CodeClarityCE/service-ai-scan/internal/record"
)

func TestUnattendedScanOfTheFixtureAppAnswersItsOwnCheckpoints(t *testing.T) {
	h := newFixtureHarness(t)
	h.store.scans[h.scan].Mode = ModeUnattended
	// Nobody answers: the scan must finish on its own.
	h.decide = nil
	h.drain(t)
	sc := h.store.scans[h.scan]
	if sc.Status != StatusFinished {
		t.Fatalf("scan ended %s (%v)", sc.Status, sc.FailureReason)
	}
	cps := h.checkpoints()
	if len(cps) < 4 || cps[0].Kind != "recon" || cps[1].Kind != "triage" || cps[len(cps)-1].Kind != "findings" {
		t.Fatalf("%d checkpoints", len(cps))
	}
	for _, cp := range cps {
		if cp.Status != CheckpointAnswered || cp.Decision == nil || cp.AnsweredBy != nil {
			t.Fatalf("checkpoint %d (%s) %+v", cp.Seq, cp.Kind, cp)
		}
		d, _ := json.Marshal(cp.Decision)
		want := `{"kind":"` + cp.Kind + `"}`
		if cp.Kind == "iteration" {
			want = `{"kind":"iteration","action":"continue"}`
		}
		if string(d) != want {
			t.Fatalf("checkpoint %d got %s, want the pass decision %s", cp.Seq, d, want)
		}
	}

	// No suggestion was applied: the uncovered job stays out, the rule duplicate is not rejected.
	st := h.state(t)
	if len(st.Slices) != 4 {
		t.Fatalf("%d slices; the suggested slice must not be added", len(st.Slices))
	}
	for _, hy := range st.Hypotheses {
		if hy.Status == "rejected" {
			t.Fatalf("%s was rejected", hy.Key)
		}
	}
	// Each iterated hypothesis ran until a stop rule ended it.
	for _, hy := range st.Hypotheses {
		if hy.Status == "stopped" && strings.HasPrefix(hy.Stop, "user") {
			t.Fatalf("%s stopped by %s", hy.Key, hy.Stop)
		}
	}
	for _, f := range st.Findings {
		if f.Review != "" {
			t.Fatalf("%s reviewed %s", f.Key, f.Review)
		}
	}

	rec, err := record.Read(h.runner.recordDir(sc))
	if err != nil {
		t.Fatal(err)
	}
	answered := 0
	for _, e := range rec.Events {
		if e.Type == "checkpoint.answered" {
			answered++
			if !strings.Contains(string(e.Data), `"decidedBy":"service"`) {
				t.Fatalf("answer %s", e.Data)
			}
		}
	}
	if answered != len(cps) {
		t.Fatalf("record has %d answers for %d checkpoints", answered, len(cps))
	}
}

func TestUnattendedScanOnPostgresStoresAnsweredCheckpoints(t *testing.T) {
	d := newDBHarness(t, func(_ *dbHarness, req model.Request, i int) ([]model.Block, string) { return fixture.Script(req, i) })
	fx := newFixtureHarness(t)
	d.runner.DownloadPath, d.runner.Tools = fx.runner.DownloadPath, fixture.Tools{Next: d.runner.Tools}
	mem := fx.store.scans[fx.scan]
	d.exec(t, `INSERT INTO project (id, type) VALUES (?, 'GITHUB')`, mem.ProjectID)
	d.exec(t, `UPDATE ai_scan SET mode = 'unattended', "organizationId" = ?, "projectId" = ? WHERE id = ?`, mem.OrganizationID, mem.ProjectID, d.scan)
	d.exec(t, `UPDATE analysis SET "projectId" = ? WHERE id = (SELECT "analysisId" FROM ai_scan WHERE id = ?)`, mem.ProjectID, d.scan)
	d.admit(t)
	d.run(t)
	if sc := d.get(t); sc.Status != StatusFinished {
		t.Fatalf("scan ended %s (%v)", sc.Status, sc.FailureReason)
	}
	var waiting, answered, byPerson int
	err := d.db.DB.NewRaw(`SELECT count(*) FILTER (WHERE status = 'waiting'), count(*) FILTER (WHERE status = 'answered' AND answered_on IS NOT NULL),
		count(*) FILTER (WHERE "answeredById" IS NOT NULL) FROM ai_scan_checkpoint WHERE "scanId" = ?`, d.scan).
		Scan(context.Background(), &waiting, &answered, &byPerson)
	if err != nil {
		t.Fatal(err)
	}
	if waiting != 0 || answered < 4 || byPerson != 0 {
		t.Fatalf("checkpoints: %d waiting, %d answered, %d by a person", waiting, answered, byPerson)
	}
}
