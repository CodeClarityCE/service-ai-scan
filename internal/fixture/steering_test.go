package fixture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// event is one appended record event, decoded into a map.
type event struct {
	Type string
	Data map[string]any
}

type memoryRecord struct{ events []event }

func (m *memoryRecord) Append(t string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var d map[string]any
	_ = json.Unmarshal(b, &d)
	m.events = append(m.events, event{t, d})
	return nil
}

func (m *memoryRecord) of(t string) []map[string]any {
	var out []map[string]any
	for _, e := range m.events {
		if e.Type == t {
			out = append(out, e.Data)
		}
	}
	return out
}

// steer drives the fixture scan, letting decide steer a checkpoint before the scripted person answers.
func steer(t *testing.T, decide func(v pipeline.View, d *pipeline.Decision)) (*memoryRecord, []pipeline.View, *model.Fake) {
	t.Helper()
	log := logrus.New()
	log.SetOutput(io.Discard)
	rec := &memoryRecord{}
	fake := &model.Fake{Replies: Script}
	e := &pipeline.Engine{
		Endpoint: fake, Tools: Tools{Next: local{&tools.Server{Root: "../../testdata/fixture-app"}}},
		Record: rec, Now: time.Now, Log: log,
	}
	driver := &Driver{}
	var views []pipeline.View
	err := pipeline.Drive(context.Background(), e, &pipeline.State{}, "companion", func(v pipeline.View) (pipeline.Answer, error) {
		views = append(views, v)
		d := driver.Decide(v)
		d.Guidance = nil
		decide(v, &d)
		return pipeline.Answer{CheckpointID: fmt.Sprintf("cp-%d", len(views)), Decision: d, DecidedBy: "u1"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec, views, fake
}

func sliceTitled(v pipeline.View, title string) string {
	for _, s := range v.Slices {
		if s.Title == title {
			return s.ID
		}
	}
	return ""
}

func note(kind, id, text string) pipeline.GuidanceInput {
	var g pipeline.GuidanceInput
	g.Target.Kind, g.Target.ID, g.Text = kind, id, text
	return g
}

func TestAnAddedHypothesisIsIteratedAndShownInLaterCheckpointsWithItsID(t *testing.T) {
	rec, views, _ := steer(t, func(v pipeline.View, d *pipeline.Decision) {
		if v.Kind == pipeline.CheckpointTriage {
			add := []pipeline.NewHypothesis{{SliceID: sliceTitled(v, usersTitle), AttackFocus: "xss", Reason: "The search page echoes the name back"}}
			d.Add, _ = json.Marshal(add)
			d.Marks["add:0"] = "typed"
		}
	})
	var added string
	for _, h := range rec.of("hypothesis") {
		if h["source"] == "user" {
			added, _ = h["key"].(string)
		}
	}
	if added == "" {
		t.Fatal("no hypothesis from the person was recorded")
	}
	shown := false
	for _, v := range views {
		if v.Kind == pipeline.CheckpointIteration && v.Hypothesis == added && v.Items[0].ID == added && v.Items[0].Focus == "xss" {
			shown = true
		}
	}
	if !shown {
		t.Fatalf("no iteration checkpoint on %s", added)
	}
	iterated := false
	for _, p := range rec.of("probe.started") {
		if p["kind"] == pipeline.StepPass && p["hypothesisId"] == added && p["attackFocus"] == "xss" {
			iterated = true
		}
	}
	if !iterated {
		t.Fatalf("%s got no pass", added)
	}
}

func TestARedirectReplacesTheHypothesisAndTheNextPassUsesTheNewFocus(t *testing.T) {
	var from string
	rec, views, fake := steer(t, func(v pipeline.View, d *pipeline.Decision) {
		if v.Kind == pipeline.CheckpointIteration && from == "" {
			from = v.Hypothesis
			d.Action, d.Marks[v.Hypothesis] = "redirect", "typed"
			d.Redirect = &pipeline.Redirect{AttackFocus: "ssrf", Reason: "The admin router fetches a URL from the body"}
			d.Marks["redirect"] = "typed"
		}
	})
	var to string
	for _, h := range rec.of("hypothesis") {
		if h["redirectedFrom"] == from {
			to, _ = h["key"].(string)
		}
	}
	if to == "" {
		t.Fatalf("no hypothesis replaced %s", from)
	}
	stopped := slices.ContainsFunc(rec.of("iteration.stopped"), func(s map[string]any) bool {
		return s["hypothesisId"] == from && s["reason"] == "user-redirected"
	})
	if !stopped {
		t.Fatalf("%s was not ended as redirected", from)
	}
	if views[3].Kind != pipeline.CheckpointIteration || views[3].Hypothesis != to {
		t.Fatalf("the checkpoint after the redirect is %s on %s", views[3].Kind, views[3].Hypothesis)
	}
	var pass map[string]any
	for _, p := range rec.of("probe.started") {
		if p["kind"] == pipeline.StepPass && pass == nil {
			pass = p
		}
	}
	if pass["hypothesisId"] != to || pass["attackFocus"] != "ssrf" {
		t.Fatalf("the first pass ran on %v with %v", pass["hypothesisId"], pass["attackFocus"])
	}
	prompted := slices.ContainsFunc(fake.Requests(), func(r model.Request) bool {
		return strings.Contains(firstText(r), "Attack focus: ssrf")
	})
	if !prompted {
		t.Fatal("no pass prompt names the new focus")
	}
}

func TestAGuidanceNoteReachesTheProbesOnItsTargetAsTheRecordShows(t *testing.T) {
	const text = "The name parameter is also logged unescaped"
	var target string
	rec, _, fake := steer(t, func(v pipeline.View, d *pipeline.Decision) {
		if v.Kind == pipeline.CheckpointIteration && target == "" {
			target = v.Hypothesis
			d.Guidance = []pipeline.GuidanceInput{note("hypothesis", target, text)}
			d.Marks["guidance:0"] = "typed"
		}
	})
	notes := rec.of("guidance")
	if len(notes) != 1 || notes[0]["targetId"] != target {
		t.Fatalf("guidance recorded %v", notes)
	}
	key := notes[0]["key"]
	for _, p := range rec.of("probe.started") {
		got := slices.Contains(toStrings(p["guidance"]), key.(string))
		if want := p["hypothesisId"] == target; got != want {
			t.Fatalf("probe %v on %v lists guidance %v", p["probeId"], p["hypothesisId"], p["guidance"])
		}
	}
	reached := 0
	for _, r := range fake.Requests() {
		if len(r.Messages) == 1 && strings.Contains(firstText(r), text) {
			reached++
		}
	}
	if reached == 0 {
		t.Fatal("no probe prompt carries the note")
	}
}

func toStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
