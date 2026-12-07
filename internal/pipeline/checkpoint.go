package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
)

// View is what a checkpoint shows: items with suggestions, the progress line and the forms' choices.
type View struct {
	Seq        int        `json:"seq"`
	Kind       string     `json:"kind"`
	Items      []Item     `json:"items"`
	Slices     []SliceRef `json:"slices"`
	Catalog    []string   `json:"catalog"`
	Hypothesis string     `json:"hypothesis,omitempty"`
	Pass       int        `json:"pass,omitempty"`
	PassMax    int        `json:"passMax,omitempty"`
	Progress   Counts     `json:"progress"`
}

// SliceRef names a slice a form may pick.
type SliceRef struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// Item is one row of a checkpoint: a slice, hypothesis, finding or coverage gap.
type Item struct {
	ID          string      `json:"id"`
	Type        string      `json:"type"`
	Summary     string      `json:"summary"`
	Kind        string      `json:"kind,omitempty"`
	Exposure    string      `json:"exposure,omitempty"`
	EntryPoints string      `json:"entryPoints,omitempty"`
	Slice       string      `json:"slice,omitempty"`
	Focus       string      `json:"focus,omitempty"`
	Severity    string      `json:"severity,omitempty"`
	Confidence  string      `json:"confidence,omitempty"`
	Verdict     string      `json:"verdict,omitempty"`
	Overlap     []string    `json:"overlap,omitempty"`
	Location    string      `json:"location,omitempty"`
	Also        []string    `json:"also,omitempty"`
	Status      string      `json:"status,omitempty"`
	Suggestion  *Suggestion `json:"suggestion,omitempty"`
	Why         *Why        `json:"why,omitempty"`
}

// Suggestion is the rule-based action Enter accepts, with the rule in a few words.
type Suggestion struct {
	Action string `json:"action"`
	Rule   string `json:"rule"`
}

// Why is what the side sheet shows for an item.
type Why struct {
	Explanation   string         `json:"explanation,omitempty"`
	SourceToSink  []Location     `json:"sourceToSink,omitempty"`
	Citations     []Citation     `json:"citations,omitempty"`
	CitationFlags []CitationFlag `json:"citationFlags,omitempty"`
	Verdict       string         `json:"verdict,omitempty"`
	Description   string         `json:"description,omitempty"`
	EntryPoints   []string       `json:"entryPoints,omitempty"`
}

// Decision is a full checkpoint decision with per-item marks.
type Decision struct {
	Kind string `json:"kind"`
	// recon
	Remove []string    `json:"remove,omitempty"`
	Change []SliceEdit `json:"change,omitempty"`
	// recon: slices; triage: hypotheses.
	Add json.RawMessage `json:"add,omitempty"`
	// triage
	Accept []string `json:"accept,omitempty"`
	Reject []string `json:"reject,omitempty"`
	// Exact investigates only the accepted and added hypotheses; without it the scan fills the
	// free places by its own rules.
	Exact bool `json:"exact,omitempty"`
	// iteration
	Action   string    `json:"action,omitempty"`
	Redirect *Redirect `json:"redirect,omitempty"`
	// findings
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	// any
	Guidance []GuidanceInput   `json:"guidance,omitempty"`
	Marks    map[string]string `json:"marks,omitempty"`
}

// SliceEdit changes or adds a slice.
type SliceEdit struct {
	ID          string   `json:"id,omitempty"`
	Title       string   `json:"title"`
	EntryPoints []string `json:"entryPoints"`
	Description string   `json:"description,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Exposure    string   `json:"exposure,omitempty"`
}

// NewHypothesis is a hypothesis a person adds.
type NewHypothesis struct {
	SliceID     string `json:"sliceId"`
	AttackFocus string `json:"attackFocus"`
	Reason      string `json:"reason"`
}

// Redirect replaces the iterated hypothesis with a new one.
type Redirect struct {
	SliceID     string `json:"sliceId,omitempty"`
	AttackFocus string `json:"attackFocus"`
	Reason      string `json:"reason"`
}

// GuidanceInput is a note on an item.
type GuidanceInput struct {
	Target struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"target"`
	Text string `json:"text"`
}

// Answer is a stored checkpoint answer, as the API wrote it.
type Answer struct {
	CheckpointID string   `json:"checkpointId"`
	View         View     `json:"-"`
	Decision     Decision `json:"decision"`
	DecidedBy    string   `json:"decidedBy"`
	DecisionMs   int64    `json:"decisionMs"`
	WhyCount     int      `json:"whyCount"`
}

func (d Decision) addedSlices() []SliceEdit {
	var out []SliceEdit
	if len(d.Add) > 0 {
		_ = json.Unmarshal(d.Add, &out)
	}
	return out
}

func (d Decision) addedHypotheses() []NewHypothesis {
	var out []NewHypothesis
	if len(d.Add) > 0 {
		_ = json.Unmarshal(d.Add, &out)
	}
	return out
}

// wait builds the checkpoint view and records it; the scan then waits for an answer.
func (e *Engine) wait(st *State, kind string) (Outcome, error) {
	st.Checkpoints++
	v := buildView(st, kind)
	v.Seq = st.Checkpoints
	v.Progress = CountsOf(st)
	if err := e.append("checkpoint.waiting", v); err != nil {
		return Outcome{}, err
	}
	return Outcome{Wait: &v}, nil
}

// shortEntryPoints is one path plus "+n more".
func shortEntryPoints(eps []string) string {
	switch len(eps) {
	case 0:
		return ""
	case 1:
		return eps[0]
	}
	return fmt.Sprintf("%s +%d more", eps[0], len(eps)-1)
}

func overlapStrings(os []Overlap) []string {
	var out []string
	for _, o := range os {
		out = append(out, o.String())
	}
	return out
}

// Confidence maps a likelihood to the checkpoint's high, medium or low scale.
func Confidence(l *float64) string {
	switch {
	case l == nil:
		return ""
	case *l >= HighLikelihood:
		return "high"
	case *l >= MediumLikelihood:
		return "medium"
	}
	return "low"
}

func sliceItem(s Slice) Item {
	return Item{
		ID: s.Key, Type: "slice", Summary: s.Summary, Kind: s.Kind, Exposure: s.Exposure,
		EntryPoints: shortEntryPoints(s.EntryPoints), Status: sliceStatus(s),
		Why: &Why{Description: s.Description, EntryPoints: s.EntryPoints, Explanation: s.Why},
	}
}

func sliceStatus(s Slice) string {
	switch {
	case s.Removed:
		return "removed"
	case !s.Kept:
		return "not-kept"
	}
	return "kept"
}

func hypothesisItem(h Hypothesis) Item {
	return Item{
		ID: h.Key, Type: "hypothesis", Summary: h.Summary, Slice: h.Slice, Focus: h.Focus, Severity: h.Severity,
		Confidence: Confidence(h.Likelihood), Overlap: overlapStrings(h.Overlap), Status: h.Status,
		Why: &Why{Explanation: h.Reason},
	}
}

func verdictWord(f *Finding) string {
	switch {
	case f.Verdict == nil:
		return ""
	case !f.Verdict.Verified:
		return "not verified"
	case f.Verdict.Accepted:
		return "confirmed"
	}
	return "refuted"
}

func findingItem(f *Finding) Item {
	verdict := ""
	if f.Verdict != nil {
		verdict = f.Verdict.Summary
	}
	return Item{
		ID: f.Key, Type: "finding", Summary: f.Summary, Slice: f.Slice, Focus: f.Focus, Severity: f.Severity,
		Confidence: f.Confidence, Verdict: verdictWord(f), Overlap: overlapStrings(f.Overlap),
		Location: fmt.Sprintf("%s:%d", f.File, f.StartLine), Also: f.Also,
		Why: &Why{Explanation: f.Explanation, SourceToSink: f.SourceToSink, Citations: f.Citations, CitationFlags: f.CitationFlags, Verdict: verdict},
	}
}

func buildView(st *State, kind string) View {
	v := View{Kind: kind, Catalog: Catalog, Items: []Item{}}
	for _, s := range st.Slices {
		if s.Active() {
			v.Slices = append(v.Slices, SliceRef{ID: s.Key, Title: s.Title})
		}
	}
	switch kind {
	case CheckpointRecon:
		for _, s := range st.Slices {
			v.Items = append(v.Items, sliceItem(s))
		}
		for _, g := range st.Coverage {
			it := Item{
				ID: g.Key, Type: "gap", Summary: cutSummary(fmt.Sprintf("%s in %s is in no slice", g.Kind, g.File)),
				EntryPoints: g.File, Kind: g.Kind,
				Suggestion: &Suggestion{Action: "add", Rule: "entry point in no slice (" + g.Source + ")"},
			}
			// A slice past the ceiling was left out on purpose, so adding it back is not suggested.
			if g.Source == GapCeiling {
				it.Summary = cutSummary(fmt.Sprintf("%s in %s is past the slice ceiling", g.Kind, g.File))
				it.Suggestion = nil
			}
			v.Items = append(v.Items, it)
		}
	case CheckpointTriage:
		suggestions := triageSuggestions(st)
		for _, h := range st.Hypotheses {
			it := hypothesisItem(h)
			it.Suggestion = suggestions[h.Key]
			v.Items = append(v.Items, it)
		}
	case CheckpointIteration:
		it := st.Iteration
		h := st.hypothesis(it.Hypothesis)
		v.Hypothesis, v.Pass, v.PassMax = h.Key, it.Passes+1, PassMax
		cur := hypothesisItem(*h)
		cur.Suggestion = iterationSuggestion(st, h, it)
		v.Items = append(v.Items, cur)
		for _, k := range it.Known {
			v.Items = append(v.Items, findingItem(st.finding(k)))
		}
		for _, k := range st.Queue {
			v.Items = append(v.Items, hypothesisItem(*st.hypothesis(k)))
		}
	case CheckpointFindings:
		for _, f := range st.listed() {
			item := findingItem(f)
			item.Suggestion = findingSuggestion(f)
			v.Items = append(v.Items, item)
		}
	}
	return v
}

// triageSuggestions suggests which hypotheses to investigate, and to reject one that looks like the
// same issue as an investigated one. No hypothesis is rejected for one that is itself rejected.
func triageSuggestions(st *State) map[string]*Suggestion {
	same := map[string]bool{}
	chosen, reasons := pick(st, nil, same, false)
	// Dropping a repeat frees its place, so the pick runs again until no two overlap.
	for again := true; again; {
		again = false
		for i, key := range chosen {
			if overlapIn(st, key, chosen[:i]) != "" {
				same[key], again = true, true
				chosen, reasons = pick(st, nil, same, false)
				break
			}
		}
	}
	out := map[string]*Suggestion{}
	for _, h := range st.Hypotheses {
		if contains(chosen, h.Key) {
			out[h.Key] = &Suggestion{Action: "accept", Rule: reasons[h.Key]}
		} else if with := overlapIn(st, h.Key, chosen); with != "" {
			out[h.Key] = &Suggestion{Action: "reject", Rule: "looks like the same issue as " + with}
		}
	}
	return out
}

// overlapIn is the first of keys that the hypothesis overlaps, whichever of the two named the other.
func overlapIn(st *State, key string, keys []string) string {
	for _, k := range keys {
		if overlaps(st.hypothesis(key).Overlap, k) || overlaps(st.hypothesis(k).Overlap, key) {
			return k
		}
	}
	return ""
}

// iterationSuggestion: stop when the last pass found nothing new and the hypothesis overlaps an
// item already found; otherwise continue.
func iterationSuggestion(st *State, h *Hypothesis, it *Iteration) *Suggestion {
	if it.Passes > 0 && it.LastFresh == 0 {
		for _, o := range h.Overlap {
			if found(st, o.With) {
				return &Suggestion{Action: "stop", Rule: "nothing new last pass; overlaps " + o.With + ", already found"}
			}
		}
	}
	if it.Passes == 0 {
		return &Suggestion{Action: "continue", Rule: "first pass"}
	}
	if it.LastFresh > 0 {
		return &Suggestion{Action: "continue", Rule: "last pass found something new"}
	}
	return &Suggestion{Action: "continue", Rule: fmt.Sprintf("pass %d of at least %d", it.Passes+1, PassMin)}
}

// found reports whether an id is a finding, or a hypothesis that has findings.
func found(st *State, id string) bool {
	if strings.HasPrefix(id, "F") {
		return st.finding(id) != nil
	}
	for _, f := range st.Findings {
		if f.Hypothesis == id {
			return true
		}
	}
	return false
}

// findingSuggestion: accept a confirmed finding with clean citations, reject a refuted one.
func findingSuggestion(f *Finding) *Suggestion {
	switch {
	case len(f.CitationFlags) > 0:
		return nil
	case f.Verdict != nil && f.Verdict.Verified && f.Verdict.Accepted:
		return &Suggestion{Action: "accept", Rule: "verifier confirmed, citations clean"}
	case f.Verdict != nil && f.Verdict.Verified:
		return &Suggestion{Action: "reject", Rule: "verifier refuted"}
	}
	return nil
}

// PassDecision is how an unattended scan answers a checkpoint: it changes nothing and applies no
// suggestion, so the pipeline's own rules pick hypotheses and end iterations.
func PassDecision(v View) Decision {
	d := Decision{Kind: v.Kind}
	if v.Kind == CheckpointIteration {
		d.Action = "continue"
	}
	return d
}

// ServiceAnswer is who decided a checkpoint the service answered itself (unattended mode).
const ServiceAnswer = "service"

// CheckDecision lists what is wrong with a person's decision for a view; empty means it can be applied.
func CheckDecision(v View, d Decision) []string { return checkDecision(v, d, true) }

// markKeys lists the marks a decision needs: each item it decides, each added entry and note, a redirect.
func markKeys(v View, d Decision) []string {
	keys := append([]string{}, d.Remove...)
	for _, c := range d.Change {
		keys = append(keys, c.ID)
	}
	keys = append(keys, d.Accept...)
	keys = append(keys, d.Reject...)
	keys = append(keys, d.Accepted...)
	keys = append(keys, d.Rejected...)
	if d.Kind == CheckpointIteration && v.Hypothesis != "" {
		keys = append(keys, v.Hypothesis)
	}
	var added []json.RawMessage
	if len(d.Add) > 0 {
		_ = json.Unmarshal(d.Add, &added)
	}
	for i := range added {
		keys = append(keys, fmt.Sprintf("add:%d", i))
	}
	for i := range d.Guidance {
		keys = append(keys, fmt.Sprintf("guidance:%d", i))
	}
	if d.Redirect != nil {
		keys = append(keys, "redirect")
	}
	return keys
}

// checkDecision is CheckDecision; needMarks is false for the service's own answers.
func checkDecision(v View, d Decision, needMarks bool) []string {
	if d.Kind != v.Kind {
		return []string{fmt.Sprintf("a %s checkpoint got a %s decision", v.Kind, d.Kind)}
	}
	var errs []string
	ids := map[string]map[string]bool{"slice": {}, "hypothesis": {}, "finding": {}, "gap": {}}
	for _, it := range v.Items {
		ids[it.Type][it.ID] = true
		for _, a := range it.Also {
			ids["finding"][a] = true
		}
	}
	active := map[string]bool{}
	for _, s := range v.Slices {
		active[s.ID] = true
	}
	unknown := func(kind string, list []string) {
		for _, id := range list {
			if !ids[kind][id] {
				errs = append(errs, "unknown "+kind+" "+id)
			}
		}
	}
	sliceOK := func(e SliceEdit) {
		if strings.TrimSpace(e.Title) == "" || len(e.EntryPoints) == 0 {
			errs = append(errs, "a slice needs a title and entry points")
		}
		if e.Kind != "" && e.Kind != "edge" && e.Kind != "handler" {
			errs = append(errs, "unknown slice kind "+e.Kind)
		}
		if e.Exposure != "" && !contains(Exposures, e.Exposure) {
			errs = append(errs, "unknown exposure "+e.Exposure)
		}
	}
	focus := func(f string) {
		if !contains(Catalog, f) {
			errs = append(errs, "attack focus "+f+" is not in the catalog")
		}
	}
	both := func(a, b []string, what string) {
		for _, x := range a {
			if contains(b, x) {
				errs = append(errs, what+" "+x+" is both accepted and rejected")
			}
		}
	}
	switch d.Kind {
	case CheckpointRecon:
		unknown("slice", d.Remove)
		for _, c := range d.Change {
			unknown("slice", []string{c.ID})
			sliceOK(c)
		}
		for _, a := range d.addedSlices() {
			sliceOK(a)
		}
	case CheckpointTriage:
		unknown("hypothesis", d.Accept)
		unknown("hypothesis", d.Reject)
		both(d.Accept, d.Reject, "hypothesis")
		if d.Exact && len(d.Accept) == 0 && len(d.addedHypotheses()) == 0 {
			errs = append(errs, "an exact answer needs a hypothesis to investigate")
		}
		for _, a := range d.addedHypotheses() {
			if !active[a.SliceID] {
				errs = append(errs, "unknown slice "+a.SliceID)
			}
			focus(a.AttackFocus)
			if strings.TrimSpace(a.Reason) == "" {
				errs = append(errs, "an added hypothesis needs a reason")
			}
		}
	case CheckpointIteration:
		switch d.Action {
		case "continue", "stop", "stop-all":
		case "redirect":
			if d.Redirect == nil {
				errs = append(errs, "redirect needs an attack focus and a reason")
				break
			}
			if d.Redirect.SliceID != "" && !active[d.Redirect.SliceID] {
				errs = append(errs, "unknown slice "+d.Redirect.SliceID)
			}
			focus(d.Redirect.AttackFocus)
			if strings.TrimSpace(d.Redirect.Reason) == "" {
				errs = append(errs, "redirect needs a reason")
			}
		default:
			errs = append(errs, "unknown action "+d.Action)
		}
	case CheckpointFindings:
		unknown("finding", d.Accepted)
		unknown("finding", d.Rejected)
		both(d.Accepted, d.Rejected, "finding")
	default:
		errs = append(errs, "unknown checkpoint kind "+d.Kind)
	}
	for _, g := range d.Guidance {
		if strings.TrimSpace(g.Text) == "" {
			errs = append(errs, "guidance needs text")
		}
		m, ok := ids[g.Target.Kind]
		known := ok && g.Target.Kind != "gap" && (m[g.Target.ID] || (g.Target.Kind == "slice" && active[g.Target.ID]))
		if !known {
			errs = append(errs, fmt.Sprintf("guidance names unknown %s %s", g.Target.Kind, g.Target.ID))
		}
	}
	for id, m := range d.Marks {
		if m != "suggested" && m != "typed" {
			errs = append(errs, "mark of "+id+" must be suggested or typed")
		}
	}
	if !needMarks {
		return errs
	}
	if d.Marks == nil {
		return append(errs, "marks are required")
	}
	for _, k := range markKeys(v, d) {
		if _, ok := d.Marks[k]; !ok {
			errs = append(errs, "missing mark for "+k)
		}
	}
	return errs
}

// apply applies a stored answer and moves the pipeline on.
func (e *Engine) apply(st *State, a Answer) (Outcome, error) {
	if errs := checkDecision(a.View, a.Decision, a.DecidedBy != ServiceAnswer); len(errs) > 0 {
		return Outcome{}, UserError{"A checkpoint decision could not be applied: " + strings.Join(errs, "; ")}
	}
	d := a.Decision
	if err := e.append("checkpoint.answered", map[string]any{
		"checkpointId": a.CheckpointID, "seq": a.View.Seq, "kind": d.Kind, "decision": d,
		"decidedBy": a.DecidedBy, "decisionMs": a.DecisionMs, "whyCount": a.WhyCount,
	}); err != nil {
		return Outcome{}, err
	}
	for _, g := range d.Guidance {
		st.GuidanceNext++
		gd := Guidance{Key: fmt.Sprintf("G%d", st.GuidanceNext), TargetKind: g.Target.Kind, TargetID: g.Target.ID, Text: g.Text, Author: a.DecidedBy}
		if gd.TargetKind == "finding" {
			if f := st.finding(gd.TargetID); f != nil {
				gd.TargetID, gd.Hypothesis = f.Key, f.Hypothesis
			}
		}
		st.Guidance = append(st.Guidance, gd)
		if err := e.append("guidance", gd); err != nil {
			return Outcome{}, err
		}
	}
	switch d.Kind {
	case CheckpointRecon:
		return e.applyRecon(st, d)
	case CheckpointTriage:
		return e.applyTriage(st, d)
	case CheckpointIteration:
		return e.applyIteration(st, d)
	default:
		for _, id := range d.Accepted {
			st.finding(id).Review = "accepted"
		}
		for _, id := range d.Rejected {
			st.finding(id).Review = "rejected"
		}
		return next(Step{Kind: StepFinish})
	}
}

func (e *Engine) applyRecon(st *State, d Decision) (Outcome, error) {
	for _, id := range d.Remove {
		st.slice(id).Removed = true
		if err := e.append("recon.edit", map[string]any{"action": "removed", "sliceId": id}); err != nil {
			return Outcome{}, err
		}
	}
	for _, c := range d.Change {
		s := st.slice(c.ID)
		before := *s
		s.Title, s.EntryPoints, s.Description = c.Title, c.EntryPoints, c.Description
		if c.Kind != "" {
			s.Kind = c.Kind
		}
		if c.Exposure != "" {
			s.Exposure = c.Exposure
		}
		if err := e.append("recon.edit", map[string]any{"action": "changed", "sliceId": c.ID, "before": before, "after": *s}); err != nil {
			return Outcome{}, err
		}
	}
	for _, a := range d.addedSlices() {
		s := Slice{
			Key: fmt.Sprintf("S%d", len(st.Slices)+1), Kind: a.Kind, Title: a.Title, Exposure: a.Exposure,
			EntryPoints: a.EntryPoints, Description: a.Description, Source: "user", Kept: true,
			Why: "added at the recon checkpoint", Summary: cutSummary(a.Title),
		}
		if s.Kind == "" {
			s.Kind = "handler"
		}
		if s.Exposure == "" {
			s.Exposure = "network-public"
		}
		st.Slices = append(st.Slices, s)
		if err := e.append("recon.slice", s); err != nil {
			return Outcome{}, err
		}
		if err := e.append("recon.edit", map[string]any{"action": "added", "sliceId": s.Key, "after": s}); err != nil {
			return Outcome{}, err
		}
	}
	for _, s := range st.Slices {
		if s.Active() {
			return next(Step{Kind: StepTriage, Key: s.Key})
		}
	}
	return next(Step{Kind: StepMerge})
}

func (e *Engine) applyTriage(st *State, d Decision) (Outcome, error) {
	for _, a := range d.addedHypotheses() {
		h := Hypothesis{
			Key: e.nextHypothesis(st), Slice: a.SliceID, Focus: a.AttackFocus, Reason: a.Reason,
			Summary: cutSummary(a.Reason), Source: "user", Status: HypProposed,
		}
		h.Overlap = hypothesisOverlap(st, h, nil)
		st.Hypotheses = append(st.Hypotheses, h)
		if err := e.append("hypothesis", h); err != nil {
			return Outcome{}, err
		}
	}
	set := func(ids []string) map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return m
	}
	chosen, reasons := pick(st, set(d.Accept), set(d.Reject), d.Exact)
	for i := range st.Hypotheses {
		h := &st.Hypotheses[i]
		h.Pick = reasons[h.Key]
		switch {
		case contains(chosen, h.Key):
			h.Status = HypPicked
		case contains(d.Reject, h.Key):
			h.Status = HypRejected
		default:
			h.Status = HypNotPicked
		}
		if err := e.append("iteration.decision", map[string]any{"hypothesisId": h.Key, "sliceId": h.Slice, "attackFocus": h.Focus, "iterate": h.Status == HypPicked, "reason": h.Pick}); err != nil {
			return Outcome{}, err
		}
	}
	st.Queue, st.Picked = chosen, true
	return e.nextIteration(st)
}

func (e *Engine) applyIteration(st *State, d Decision) (Outcome, error) {
	it := st.Iteration
	switch d.Action {
	case "continue":
		return next(Step{Kind: StepPass, Key: it.Hypothesis, Pass: it.Passes + 1})
	case "stop":
		if err := e.endHypothesis(st, "user-stopped"); err != nil {
			return Outcome{}, err
		}
	case "stop-all":
		st.StopAll = true
		if err := e.endHypothesis(st, "user-stopped"); err != nil {
			return Outcome{}, err
		}
	case "redirect":
		from := it.Hypothesis
		slice := d.Redirect.SliceID
		if slice == "" {
			slice = st.hypothesis(from).Slice
		}
		h := Hypothesis{
			Key: e.nextHypothesis(st), Slice: slice, Focus: d.Redirect.AttackFocus, Reason: d.Redirect.Reason,
			Summary: cutSummary(d.Redirect.Reason), Source: "user", Status: HypPicked, RedirectedFrom: from,
			Pick: "redirected from " + from + " at an iteration checkpoint",
		}
		h.Overlap = hypothesisOverlap(st, h, nil)
		st.Hypotheses = append(st.Hypotheses, h)
		if err := e.append("hypothesis", h); err != nil {
			return Outcome{}, err
		}
		if err := e.append("iteration.decision", map[string]any{"hypothesisId": h.Key, "sliceId": h.Slice, "attackFocus": h.Focus, "iterate": true, "reason": h.Pick}); err != nil {
			return Outcome{}, err
		}
		if err := e.endHypothesis(st, "user-redirected"); err != nil {
			return Outcome{}, err
		}
		st.Queue = append([]string{h.Key}, st.Queue...)
	}
	return e.nextIteration(st)
}
