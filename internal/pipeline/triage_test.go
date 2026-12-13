package pipeline

import (
	"strings"
	"testing"
)

// triaged is a state after triage: each hypothesis is key, slice, likelihood and the keys it overlaps.
func triaged(hs ...Hypothesis) *State {
	st := &State{}
	for _, h := range hs {
		if st.slice(h.Slice) == nil {
			st.Slices = append(st.Slices, Slice{Key: h.Slice, Title: h.Slice, Kind: "handler", Kept: true})
		}
		h.Focus, h.Status = "broken-access-control", HypProposed
		st.Hypotheses = append(st.Hypotheses, h)
	}
	return st
}

func hyp(key, slice string, likelihood float64, with ...string) Hypothesis {
	h := Hypothesis{Key: key, Slice: slice, Likelihood: &likelihood}
	for _, w := range with {
		h.Overlap = append(h.Overlap, Overlap{With: w})
	}
	return h
}

func TestTriageSuggestsWhatItWillInvestigate(t *testing.T) {
	// H2 repeats H1 and H3 repeats H2 only; H4 shares H1's slice and focus but is another flaw.
	st := triaged(hyp("H1", "S1", 0.9), hyp("H2", "S2", 0.8, "H1"), hyp("H3", "S3", 0.7, "H2"), hyp("H4", "S1", 0.2))
	got := map[string]string{}
	for _, it := range buildView(st, CheckpointTriage).Items {
		got[it.ID] = it.Suggestion.Action
		if it.ID == "H2" && it.Suggestion.Rule != "looks like the same issue as H1" {
			t.Errorf("rule %q", it.Suggestion.Rule)
		}
	}
	for id, want := range map[string]string{"H1": "accept", "H2": "reject", "H3": "accept", "H4": "accept"} {
		if got[id] != want {
			t.Errorf("%s: %s, want %s", id, got[id], want)
		}
	}
}

func TestTriageNeverRejectsForARejectedHypothesis(t *testing.T) {
	var hs []Hypothesis
	keys := strings.Fields("H1 H2 H3 H4 H5 H6 H7 H8 H9 H10 H11 H12 H13 H14")
	for i, k := range keys {
		h := hyp(k, "S"+k[1:], 0.9-float64(i)*0.05)
		if i > 0 && i%2 == 0 {
			h.Overlap = []Overlap{{With: keys[i-1]}, {With: keys[i-2]}}
		}
		hs = append(hs, h)
	}
	st := triaged(hs...)
	sug := triageSuggestions(st)
	accepted := 0
	for k, s := range sug {
		if s.Action == "accept" {
			accepted++
			continue
		}
		with := s.Rule[strings.LastIndex(s.Rule, " ")+1:]
		if sug[with] == nil || sug[with].Action != "accept" {
			t.Errorf("%s is rejected for %s, which is not investigated", k, with)
		}
	}
	if accepted == 0 || accepted > MaxHypotheses {
		t.Fatalf("%d suggested", accepted)
	}
}

func TestAnExactTriageAnswerInvestigatesOnlyWhatWasAccepted(t *testing.T) {
	st := triaged(hyp("H1", "S1", 0.9), hyp("H2", "S2", 0.8), hyp("H3", "S3", 0.7))
	accepted := map[string]bool{"H3": true}
	chosen, reasons := pick(st, accepted, nil, true)
	if strings.Join(chosen, " ") != "H3" || reasons["H1"] != "not chosen at the triage checkpoint" {
		t.Fatalf("chosen %v, reasons %v", chosen, reasons)
	}
	if chosen, _ := pick(st, accepted, nil, false); len(chosen) != 3 {
		t.Fatalf("without exact the scan fills the free places, got %v", chosen)
	}
}

func TestConfidenceUsesAllThreeLevels(t *testing.T) {
	for l, want := range map[float64]string{0.15: "low", 0.4: "medium", 0.69: "medium", 0.7: "high"} {
		if got := Confidence(&l); got != want {
			t.Errorf("%g is %s, want %s", l, got, want)
		}
	}
}

func TestAnExactTriageAnswerNeedsAHypothesis(t *testing.T) {
	v := View{Kind: CheckpointTriage, Items: []Item{{ID: "H1", Type: "hypothesis"}}}
	d := Decision{Kind: CheckpointTriage, Exact: true, Marks: map[string]string{"H1": "typed"}}
	if errs := CheckDecision(v, d); strings.Join(errs, "; ") != "an exact answer needs a hypothesis to investigate" {
		t.Fatalf("errors %v", errs)
	}
	d.Accept = []string{"H1"}
	if errs := CheckDecision(v, d); len(errs) > 0 {
		t.Fatalf("errors %v", errs)
	}
}
