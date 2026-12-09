package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
)

// edgeScan runs the pinned listener and registration rules; ok is false when Semgrep is unavailable.
func (e *Engine) edgeScan(ctx context.Context) (listeners, registrations []string, ok bool, err error) {
	resp, err := e.callTool(ctx, "", 0, "", tools.EdgeScan, json.RawMessage(`{"path":"."}`))
	if err != nil {
		return nil, nil, false, err
	}
	if resp.Outcome != tools.OutcomeOK {
		return nil, nil, false, nil
	}
	for _, f := range tools.ParseEdgeScan(resp.Content) {
		if f.Listener {
			listeners = appendUnique(listeners, f.File)
		} else {
			registrations = appendUnique(registrations, f.File)
		}
	}
	return listeners, registrations, true, nil
}

func appendUnique(list []string, v string) []string {
	if contains(list, v) {
		return list
	}
	return append(list, v)
}

// recon proposes slices, keeps every one up to the ceiling, enforces an edge slice per listener and
// flags what no slice covers.
func (e *Engine) recon(ctx context.Context, st *State) (Outcome, error) {
	listeners, registrations, scanned, err := e.edgeScan(ctx)
	if err != nil {
		return Outcome{}, err
	}
	if err := e.append("recon.edge-scan", map[string]any{"available": scanned, "listeners": listeners, "registrations": registrations}); err != nil {
		return Outcome{}, err
	}
	prompt, err := e.Prompts["recon"].Render(map[string]string{"catalog": strings.Join(Catalog, ", ")})
	if err != nil {
		return Outcome{}, err
	}
	res, err := e.runProbe(ctx, st, probeSpec{
		kind: StepRecon, prompt: prompt, report: reconReport(),
		soft:     func(v any) []string { return missingEdges(v.(slicesReport).Slices, listeners) },
		softName: FallbackEdge,
	})
	if err != nil {
		return Outcome{}, err
	}
	var rep slicesReport
	if r, ok := res.value.(slicesReport); ok {
		rep = r
	}
	order := make([]int, len(rep.Slices))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return rep.Slices[order[a]].Rank < rep.Slices[order[b]].Rank })
	handlers := 0
	for n, i := range order {
		p := rep.Slices[i]
		s := Slice{
			Key: fmt.Sprintf("S%d", len(st.Slices)+1), Kind: p.Kind, Title: p.Title, Exposure: p.Exposure,
			EntryPoints: p.EntryPoints, Description: p.Description, Reason: p.Reason, Rank: p.Rank,
			Source: "recon", Probe: res.probe, Kept: true, Summary: p.Summary,
		}
		if checkSummary(s.Summary) != "" {
			s.Summary, s.SummaryFallback = sliceFallback(p), true
		}
		if s.Kind == "edge" {
			s.Why = fmt.Sprintf("edge slice, ranked %d of %d; edge slices are always triaged", n+1, len(order))
		} else {
			handlers++
			s.Kept = handlers <= SliceCeiling
			s.Why = fmt.Sprintf("ranked %d of %d, within the ceiling of %d", n+1, len(order), SliceCeiling)
			if !s.Kept {
				s.Why = fmt.Sprintf("ranked %d of %d, past the ceiling of %d", n+1, len(order), SliceCeiling)
			}
		}
		st.Slices = append(st.Slices, s)
	}
	// A listener recon left out even after the retry gets an edge slice of its own.
	for _, file := range missingEdgeFiles(st.Slices, listeners) {
		st.Slices = append(st.Slices, Slice{
			Key: fmt.Sprintf("S%d", len(st.Slices)+1), Kind: "edge", Title: "Edge: " + file, Exposure: "network-public",
			EntryPoints: []string{file}, Description: "A network listener recon put in no edge slice.",
			Summary: cutSummary("Network listener in " + file + ", added because recon put it in no edge slice"),
			Source:  "harness", Kept: true, Why: "a pinned rule found a listener in this file and no edge slice covered it",
		})
	}
	for _, s := range st.Slices {
		if err := e.append("recon.slice", s); err != nil {
			return Outcome{}, err
		}
	}
	st.Inventory = rep.Inventory
	st.Coverage = coverage(st, registrations)
	if err := e.append("recon.coverage", map[string]any{"inventory": st.Inventory, "gaps": st.Coverage}); err != nil {
		return Outcome{}, err
	}
	return e.wait(st, CheckpointRecon)
}

func sliceFallback(p ProposedSlice) string {
	if strings.TrimSpace(p.Summary) != "" {
		return cutSummary(p.Summary)
	}
	return cutSummary(p.Title + ": " + strings.Join(p.EntryPoints, ", "))
}

// missingEdges names each listener file in no edge slice, for the recon retry.
func missingEdges(slices []ProposedSlice, listeners []string) []string {
	var as []Slice
	for _, p := range slices {
		as = append(as, Slice{Kind: p.Kind, EntryPoints: p.EntryPoints, Kept: true})
	}
	var out []string
	for _, f := range missingEdgeFiles(as, listeners) {
		out = append(out, "listener file "+f+" is in no edge slice; add an edge slice for it")
	}
	return out
}

func missingEdgeFiles(slices []Slice, listeners []string) []string {
	var out []string
	for _, f := range listeners {
		covered := false
		for _, s := range slices {
			if s.Kind == "edge" && contains(s.EntryPoints, f) {
				covered = true
			}
		}
		if !covered {
			out = append(out, f)
		}
	}
	return out
}

// coverage flags inventory items, registering files and entry points of slices past the ceiling
// that no triaged slice starts from.
func coverage(st *State, registrations []string) []Gap {
	inSlice := func(file string) bool {
		for _, s := range st.Slices {
			if s.Active() && contains(s.EntryPoints, file) {
				return true
			}
		}
		return false
	}
	var gaps []Gap
	seen := map[string]bool{}
	add := func(file, kind, source string) {
		if seen[file] || inSlice(file) {
			return
		}
		seen[file] = true
		gaps = append(gaps, Gap{Key: fmt.Sprintf("C%d", len(gaps)+1), File: file, Kind: kind, Source: source})
	}
	inventory := map[string]bool{}
	for _, it := range st.Inventory {
		inventory[it.File] = true
		add(it.File, it.Kind, "inventory")
	}
	for _, f := range registrations {
		if !inventory[f] {
			add(f, "route", "semgrep")
		}
	}
	for _, s := range st.Slices {
		if !s.Kept {
			for _, f := range s.EntryPoints {
				add(f, s.Kind, GapCeiling)
			}
		}
	}
	return gaps
}

func sliceVars(s *Slice) map[string]string {
	var eps []string
	for _, p := range s.EntryPoints {
		eps = append(eps, "- "+p)
	}
	return map[string]string{
		"sliceId": s.Key, "sliceKind": s.Kind, "exposure": s.Exposure, "sliceTitle": s.Title,
		"sliceDescription": s.Description, "entryPoints": strings.Join(eps, "\n"),
		"catalog": strings.Join(Catalog, ", "),
	}
}

// triage runs one probe on a slice and records its hypotheses with their overlap.
func (e *Engine) triage(ctx context.Context, st *State, key string) (Outcome, error) {
	s := st.slice(key)
	if s == nil {
		return Outcome{}, fmt.Errorf("triage of unknown slice %s", key)
	}
	vars := sliceVars(s)
	var earlier []string
	for _, h := range st.Hypotheses {
		earlier = append(earlier, fmt.Sprintf("- %s on %s, %s: %s", h.Key, h.Slice, h.Focus, h.Summary))
	}
	vars["earlierHypotheses"] = "- none yet"
	if len(earlier) > 0 {
		vars["earlierHypotheses"] = strings.Join(earlier, "\n")
	}
	vars["focusRule"] = "Leave out foci with no plausible path."
	if s.Kind == "edge" {
		vars["focusRule"] = "This is an edge slice: give a hypothesis, with its likelihood, for every attack focus in the catalog."
	}
	prompt, err := e.Prompts["triage"].Render(vars)
	if err != nil {
		return Outcome{}, err
	}
	spec := probeSpec{kind: StepTriage, slice: key, focus: OpenFocus, prompt: prompt, report: triageReport()}
	if s.Kind == "edge" {
		spec.soft, spec.softName = func(v any) []string { return missingFoci(v.(hypothesesReport).Hypotheses) }, FallbackFocus
	}
	res, err := e.runProbe(ctx, st, spec)
	if err != nil {
		return Outcome{}, err
	}
	st.Triaged = append(st.Triaged, key)
	if rep, ok := res.value.(hypothesesReport); ok {
		for _, p := range rep.Hypotheses {
			l := *p.Likelihood
			h := Hypothesis{
				Key: e.nextHypothesis(st), Slice: key, Focus: p.AttackFocus, Reason: p.Reason, Summary: p.Summary,
				Severity: p.Severity, Likelihood: &l, Source: "triage", Probe: res.probe, Status: HypProposed,
			}
			if checkSummary(h.Summary) != "" {
				h.Summary, h.SummaryFallback = hypothesisFallback(p, s), true
			}
			h.Overlap = hypothesisOverlap(st, h, p.OverlapsWith)
			st.Hypotheses = append(st.Hypotheses, h)
			if err := e.append("hypothesis", h); err != nil {
				return Outcome{}, err
			}
		}
	}
	for _, n := range st.Slices {
		if n.Active() && !contains(st.Triaged, n.Key) {
			return next(Step{Kind: StepTriage, Key: n.Key})
		}
	}
	return e.wait(st, CheckpointTriage)
}

// missingFoci names each catalog focus an edge slice's triage gave no likelihood for.
func missingFoci(hs []ProposedHypothesis) []string {
	var out []string
	for _, f := range Catalog {
		given := false
		for _, h := range hs {
			given = given || (h.AttackFocus == f && h.Likelihood != nil)
		}
		if !given {
			out = append(out, "edge slice: no likelihood for attack focus "+f+"; give a hypothesis with its likelihood for every catalog focus")
		}
	}
	return out
}

func (e *Engine) nextHypothesis(st *State) string {
	st.HypothesisNext++
	return fmt.Sprintf("H%d", st.HypothesisNext)
}

func hypothesisFallback(p ProposedHypothesis, s *Slice) string {
	if strings.TrimSpace(p.Summary) != "" {
		return cutSummary(p.Summary)
	}
	return cutSummary(p.AttackFocus + " in " + s.Title)
}

// hypothesisOverlap is "~" for each earlier hypothesis the model called the same issue. Sharing a slice
// and focus is no sign of that: a slice often has several different flaws of one kind.
func hypothesisOverlap(st *State, h Hypothesis, said []string) []Overlap {
	var out []Overlap
	for _, id := range said {
		if st.hypothesis(id) != nil && id != h.Key && !overlaps(out, id) {
			out = append(out, Overlap{With: id})
		}
	}
	return out
}

func overlaps(list []Overlap, id string) bool {
	for _, o := range list {
		if o.With == id {
			return true
		}
	}
	return false
}

// pick chooses up to MaxHypotheses: forced ones, the best on each edge slice, then on each other
// slice, then the rest by likelihood; with exact only the forced ones. It returns the chosen keys and
// each hypothesis's reason.
func pick(st *State, accepted, rejected map[string]bool, exact bool) ([]string, map[string]string) {
	reasons := map[string]string{}
	like := func(h *Hypothesis) float64 {
		if h.Likelihood == nil {
			return 1
		}
		return *h.Likelihood
	}
	var cands []*Hypothesis
	var chosen []string
	taken := map[string]bool{}
	take := func(h *Hypothesis, why string) {
		chosen = append(chosen, h.Key)
		taken[h.Key] = true
		reasons[h.Key] = why
	}
	for i := range st.Hypotheses {
		h := &st.Hypotheses[i]
		switch {
		case h.Status == HypStopped:
			continue
		case rejected[h.Key]:
			reasons[h.Key] = "rejected at the triage checkpoint"
		case h.Source == "user":
			take(h, "added at the triage checkpoint")
		case accepted[h.Key]:
			take(h, "accepted at the triage checkpoint")
		case exact:
			reasons[h.Key] = "not chosen at the triage checkpoint"
		case like(h) <= LikelihoodThreshold:
			reasons[h.Key] = fmt.Sprintf("weak: likelihood %g not above %g", like(h), LikelihoodThreshold)
		default:
			cands = append(cands, h)
		}
	}
	sort.SliceStable(cands, func(a, b int) bool { return like(cands[a]) > like(cands[b]) })
	room := func() bool { return len(chosen) < MaxHypotheses }
	bestPer := func(edge bool) {
		done := map[string]bool{}
		for _, c := range chosen {
			done[st.hypothesis(c).Slice] = true
		}
		for _, h := range cands {
			s := st.slice(h.Slice)
			if !room() || taken[h.Key] || done[h.Slice] || s == nil || (s.Kind == "edge") != edge {
				continue
			}
			done[h.Slice] = true
			why := "best on its slice"
			if edge {
				why = "best on edge slice " + h.Slice
			}
			take(h, fmt.Sprintf("%s: likelihood %g", why, like(h)))
		}
	}
	bestPer(true)
	bestPer(false)
	for _, h := range cands {
		if room() && !taken[h.Key] {
			take(h, fmt.Sprintf("by likelihood: %g", like(h)))
		}
	}
	for _, h := range cands {
		if !taken[h.Key] {
			reasons[h.Key] = fmt.Sprintf("likelihood %g, but past the cap of %d iterated hypotheses", like(h), MaxHypotheses)
		}
	}
	return chosen, reasons
}

// nextIteration starts the next queued hypothesis nobody skipped, or moves to merge.
func (e *Engine) nextIteration(st *State) (Outcome, error) {
	for !st.StopAll && len(st.Queue) > 0 {
		key := st.Queue[0]
		st.Queue = st.Queue[1:]
		st.Iteration = &Iteration{Hypothesis: key}
		skip, err := e.skipped(key, 0)
		if err != nil {
			return Outcome{}, err
		}
		if !skip {
			st.hypothesis(key).Status = HypIterating
			return next(Step{Kind: StepPass, Key: key, Pass: 1})
		}
		if err := e.endHypothesis(st, StopSkipped); err != nil {
			return Outcome{}, err
		}
	}
	st.Queue = nil
	return next(Step{Kind: StepMerge})
}

// skipped reports whether a person skipped the hypothesis, which has run the given passes.
func (e *Engine) skipped(key string, passes int) (bool, error) {
	if e.Skipped == nil {
		return false, nil
	}
	return e.Skipped(key, passes)
}

func (e *Engine) endHypothesis(st *State, reason string) error {
	it := st.Iteration
	h := st.hypothesis(it.Hypothesis)
	h.Status, h.Stop, h.Passes = HypStopped, reason, it.Passes
	st.Iteration = nil
	return e.append("iteration.stopped", map[string]any{"hypothesisId": h.Key, "reason": reason, "passes": it.Passes, "newFindings": it.Known})
}

// samePlace: same file and attack focus, lines within 10 of each other.
func samePlace(a, b *Finding) bool {
	return a.File == b.File && a.Focus == b.Focus &&
		a.StartLine <= b.EndLine+SamePlaceLines && b.StartLine <= a.EndLine+SamePlaceLines
}

func findingLine(f *Finding) string {
	return fmt.Sprintf("- %s: %s:%d-%d %s %s %s: %s", f.Key, f.File, f.StartLine, f.EndLine, f.Focus, f.CWE, f.Severity, strings.Join(strings.Fields(f.Summary), " "))
}

// pass runs one pass on the iterated hypothesis; its new findings go to the verifier.
func (e *Engine) pass(ctx context.Context, st *State, step Step) (Outcome, error) {
	it := st.Iteration
	if it == nil || it.Hypothesis != step.Key || it.Passes+1 != step.Pass {
		return Outcome{}, fmt.Errorf("pass %d of %s does not match the iteration", step.Pass, step.Key)
	}
	h := st.hypothesis(it.Hypothesis)
	s := st.slice(h.Slice)
	vars := sliceVars(s)
	var earlier []string
	for _, f := range st.listed() {
		earlier = append(earlier, findingLine(f))
	}
	vars["earlierFindings"] = "- nothing yet"
	if len(earlier) > 0 {
		vars["earlierFindings"] = strings.Join(earlier, "\n")
	}
	vars["attackFocus"], vars["hypothesisId"], vars["hypothesis"] = h.Focus, h.Key, h.Reason
	vars["pass"], vars["passMax"] = strconv.Itoa(step.Pass), strconv.Itoa(PassMax)
	prompt, err := e.Prompts["probe"].Render(vars)
	if err != nil {
		return Outcome{}, err
	}
	res, err := e.runProbe(ctx, st, probeSpec{kind: StepPass, slice: h.Slice, focus: h.Focus, hypothesis: h.Key, pass: step.Pass, prompt: prompt, report: passReport()})
	if err != nil {
		return Outcome{}, err
	}
	it.Passes++
	h.Passes = it.Passes
	var fresh []string
	if rep, ok := res.value.(findingsReport); ok {
		for i, r := range rep.Findings {
			f := Finding{
				Key: e.nextFinding(st), RecordID: fmt.Sprintf("%s-F%d", res.probe, i+1), Probe: res.probe,
				Slice: h.Slice, Hypothesis: h.Key, Pass: step.Pass, File: r.File, StartLine: r.StartLine, EndLine: r.EndLine,
				Focus: r.AttackFocus, CWE: r.CWE, OWASP: r.OWASP, Severity: r.Severity, Confidence: r.Confidence,
				Summary: r.Summary, Explanation: r.Explanation, SourceToSink: r.SourceToSink, Citations: r.Citations,
			}
			if checkSummary(f.Summary) != "" {
				f.Summary, f.SummaryFallback = findingFallback(r), true
			}
			f.Overlap = findingOverlap(st, &f, r.OverlapsWith)
			isFresh := true
			for _, k := range it.Known {
				if samePlace(st.finding(k), &f) {
					isFresh = false
				}
			}
			st.Findings = append(st.Findings, f)
			if isFresh {
				fresh = append(fresh, f.Key)
				it.Known = append(it.Known, f.Key)
			}
			if err := e.append("finding", f); err != nil {
				return Outcome{}, err
			}
		}
	}
	if len(fresh) == 0 {
		it.NothingNewRun++
	} else {
		it.NothingNewRun = 0
	}
	st.ToVerify = fresh
	if len(fresh) > 0 {
		return next(Step{Kind: StepVerify, Key: fresh[0]})
	}
	return e.afterPass(st)
}

func (e *Engine) nextFinding(st *State) string {
	st.FindingNext++
	return fmt.Sprintf("F%d", st.FindingNext)
}

func findingFallback(r ReportedFinding) string {
	if strings.TrimSpace(r.Summary) != "" {
		return cutSummary(r.Summary)
	}
	return cutSummary(fmt.Sprintf("%s at %s:%d", r.CWE, r.File, r.StartLine))
}

// findingOverlap is "=" for an earlier finding in the same place, "~" for the model's.
func findingOverlap(st *State, f *Finding, said []string) []Overlap {
	var out []Overlap
	for i := range st.Findings {
		o := &st.Findings[i]
		if samePlace(o, f) {
			out = append(out, Overlap{With: o.Key, Rule: true})
		}
	}
	for _, id := range said {
		if o := st.finding(id); o != nil && !overlaps(out, o.Key) {
			out = append(out, Overlap{With: o.Key})
		}
	}
	return out
}

// afterPass ends the hypothesis when a person skipped it or a stop rule says so, or goes on with its next pass.
func (e *Engine) afterPass(st *State) (Outcome, error) {
	it := st.Iteration
	skip, err := e.skipped(it.Hypothesis, it.Passes)
	if err != nil {
		return Outcome{}, err
	}
	reason := ""
	switch {
	case skip:
		reason = StopSkipped
	case it.Passes >= PassMin && it.Accepted:
		reason = "verifier-accepted"
	case it.Passes >= PassMin && it.NothingNewRun >= NothingNewPasses:
		reason = "nothing-new"
	case it.Passes >= PassMax:
		reason = "pass-max"
	}
	if reason != "" {
		if err := e.endHypothesis(st, reason); err != nil {
			return Outcome{}, err
		}
		return e.nextIteration(st)
	}
	return next(Step{Kind: StepPass, Key: it.Hypothesis, Pass: it.Passes + 1})
}

// verify runs a fresh-context verifier probe on a finding.
func (e *Engine) verify(ctx context.Context, st *State, key string) (Outcome, error) {
	f := st.finding(key)
	if f == nil || len(st.ToVerify) == 0 || st.ToVerify[0] != key {
		return Outcome{}, fmt.Errorf("verify of %s does not match the queue", key)
	}
	shown := map[string]any{
		"file": f.File, "startLine": f.StartLine, "endLine": f.EndLine, "attackFocus": f.Focus, "cwe": f.CWE,
		"owasp": f.OWASP, "severity": f.Severity, "explanation": f.Explanation, "sourceToSink": f.SourceToSink, "citations": f.Citations,
	}
	b, _ := json.MarshalIndent(shown, "", "  ")
	prompt, err := e.Prompts["verifier"].Render(map[string]string{
		"findingId": f.Key, "attackFocus": f.Focus, "finding": tools.WrapAsData("the finding under review", string(b)),
	})
	if err != nil {
		return Outcome{}, err
	}
	res, err := e.runProbe(ctx, st, probeSpec{kind: StepVerify, slice: f.Slice, focus: f.Focus, hypothesis: f.Hypothesis, finding: f.Key, prompt: prompt, report: verifierReport(),
		soft: func(v any) []string { return missingAdvice(v.(verdictReport)) }, softName: FallbackAdvice})
	if err != nil {
		return Outcome{}, err
	}
	v := Verdict{Probe: res.probe, Reason: "not verified: the verifier probe ended " + res.outcome}
	if rep, ok := res.value.(verdictReport); ok {
		v = Verdict{Accepted: rep.Verdict == "confirmed", Summary: rep.Summary, Reason: rep.Reason, Probe: res.probe, Verified: true}
		if v.Accepted {
			v.SourceToSink = rep.SourceToSink
			v.Advice = rep.Advice
		}
		if res.fallback {
			v.Summary, v.Fallback = verdictFallback(rep), true
		}
	}
	if v.Summary == "" {
		v.Summary = cutSummary(v.Reason)
	}
	f.Verdict = &v
	if err := e.append("verifier.verdict", map[string]any{"findingId": f.Key, "verdict": v}); err != nil {
		return Outcome{}, err
	}
	if v.Accepted && st.Iteration != nil {
		st.Iteration.Accepted = true
	}
	st.ToVerify = st.ToVerify[1:]
	if len(st.ToVerify) > 0 {
		return next(Step{Kind: StepVerify, Key: st.ToVerify[0]})
	}
	return e.afterPass(st)
}

// verdictFallback keeps a too-long verdict summary to its first 25 words, on one line.
func verdictFallback(r verdictReport) string {
	words := strings.Fields(r.Summary)
	if len(words) == 0 {
		words = strings.Fields(r.Reason)
	}
	if len(words) > VerdictSummaryWords {
		return strings.Join(words[:VerdictSummaryWords], " ") + "..."
	}
	return strings.Join(words, " ")
}

// merge folds findings into one per vulnerability: first by rule, then by the model on root cause.
func (e *Engine) merge(ctx context.Context, st *State) (Outcome, error) {
	type group struct{ kept, members []string }
	var groups []*group
	for i := range st.Findings {
		f := &st.Findings[i]
		var g *group
		var match *Finding
		for _, x := range groups {
			for _, m := range x.members {
				if mf := &st.Findings[indexOf(st, m)]; samePlace(mf, f) {
					g, match = x, mf
					break
				}
			}
			if g != nil {
				break
			}
		}
		if g == nil {
			groups = append(groups, &group{kept: []string{f.Key}, members: []string{f.Key}})
			continue
		}
		g.members = append(g.members, f.Key)
		if err := e.append("merge.decision", map[string]any{
			"by": "rule", "keptId": g.kept[0], "mergedIds": []string{f.Key}, "probeId": nil,
			"reason": fmt.Sprintf("same file %s and attack focus %s; lines %d-%d and %d-%d are within %d lines", f.File, f.Focus, match.StartLine, match.EndLine, f.StartLine, f.EndLine, SamePlaceLines),
		}); err != nil {
			return Outcome{}, err
		}
	}
	if len(groups) > 1 {
		var ids, lines []string
		for _, g := range groups {
			ids = append(ids, g.kept[0])
			lines = append(lines, findingLine(&st.Findings[indexOf(st, g.kept[0])]))
		}
		prompt, err := e.Prompts["merge"].Render(map[string]string{"findings": strings.Join(lines, "\n")})
		if err != nil {
			return Outcome{}, err
		}
		res, err := e.runProbe(ctx, st, probeSpec{kind: StepMerge, prompt: prompt, report: mergeReport(ids)})
		if err != nil {
			return Outcome{}, err
		}
		if rep, ok := res.value.(mergesReport); ok {
			for _, m := range rep.Merges {
				var chosen []*group
				for _, g := range groups {
					if contains(m.FindingIDs, g.kept[0]) {
						chosen = append(chosen, g)
					}
				}
				into, rest := chosen[0], chosen[1:]
				var mergedIDs []string
				for _, r := range rest {
					into.members = append(into.members, r.members...)
					mergedIDs = append(mergedIDs, r.kept[0])
				}
				var left []*group
				for _, g := range groups {
					if !containsGroup(rest, g) {
						left = append(left, g)
					}
				}
				groups = left
				if err := e.append("merge.decision", map[string]any{"by": "model", "keptId": into.kept[0], "mergedIds": mergedIDs, "reason": m.RootCause, "probeId": res.probe}); err != nil {
					return Outcome{}, err
				}
			}
		}
	}
	for _, g := range groups {
		kept := &st.Findings[indexOf(st, g.kept[0])]
		kept.Also = nil
		for _, m := range g.members[1:] {
			st.Findings[indexOf(st, m)].MergedInto = kept.Key
			kept.Also = append(kept.Also, m)
		}
		sort.Slice(kept.Also, func(a, b int) bool { return findingNum(kept.Also[a]) < findingNum(kept.Also[b]) })
	}
	st.Merged = true
	return next(Step{Kind: StepCitations})
}

func containsGroup[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func indexOf(st *State, key string) int {
	for i := range st.Findings {
		if st.Findings[i].Key == key {
			return i
		}
	}
	return -1
}

func findingNum(key string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(key, "F"))
	return n
}

var readHeader = regexp.MustCompile(`\(lines \d+-\d+ of (\d+)\)$`)
var lineNumber = regexp.MustCompile(`^\s*\d+\| ?`)

// citations checks the citations, then waits at the findings checkpoint when there is anything to review.
func (e *Engine) citations(ctx context.Context, st *State) (Outcome, error) {
	if err := e.checkCitations(ctx, st); err != nil {
		return Outcome{}, err
	}
	if len(st.listed()) == 0 {
		return next(Step{Kind: StepFinish})
	}
	return e.wait(st, CheckpointFindings)
}

// checkCitations checks each listed finding's citations against the source through read_file.
func (e *Engine) checkCitations(ctx context.Context, st *State) error {
	for _, f := range st.listed() {
		if f.Checked {
			continue
		}
		f.CitationFlags = []CitationFlag{}
		corrected := map[string]string{}
		for i, c := range f.Citations {
			flag := func(kind, detail string) {
				f.CitationFlags = append(f.CitationFlags, CitationFlag{Citation: i, Flag: kind, Detail: detail})
			}
			in, _ := json.Marshal(map[string]any{"path": c.File, "startLine": c.StartLine, "endLine": c.EndLine})
			resp, err := e.callTool(ctx, "", 0, "", tools.ReadFile, in)
			if err != nil {
				return err
			}
			if resp.Outcome != tools.OutcomeOK {
				flag("missing-file", c.File+": "+resp.Reason)
				continue
			}
			parts := strings.Split(resp.Content, "\n")
			total := 0
			if m := readHeader.FindStringSubmatch(parts[0]); m != nil {
				total, _ = strconv.Atoi(m[1])
			}
			if c.StartLine > total || c.EndLine > total || c.EndLine < c.StartLine {
				flag("lines-out-of-range", fmt.Sprintf("%s has %d lines; the citation names %d-%d", c.File, total, c.StartLine, c.EndLine))
				if c.StartLine > total {
					continue
				}
			}
			if _, _, ok := quoteLines(resp.Content, c.Quote); ok {
				continue
			}
			near, err := e.correctLines(ctx, &f.Citations[i])
			if err != nil {
				return err
			}
			if near {
				now := f.Citations[i]
				corrected[strconv.Itoa(i)] = fmt.Sprintf("%d-%d to %d-%d", c.StartLine, c.EndLine, now.StartLine, now.EndLine)
			} else {
				flag("quote-mismatch", fmt.Sprintf("the quote is not in %s:%d-%d", c.File, c.StartLine, min(c.EndLine, total)))
			}
		}
		f.Checked = true
		if f.Verdict == nil {
			f.Verdict = &Verdict{Summary: "Not verified: the scan stopped before its verifier probe.", Reason: "not verified: the scan stopped"}
		}
		if err := e.append("citation.check", map[string]any{"findingId": f.Key, "citations": len(f.Citations), "flags": f.CitationFlags, "corrected": corrected}); err != nil {
			return err
		}
	}
	return nil
}

// correctLines looks for a citation's quote just around its lines and, when it is there, sets the
// lines it really covers.
func (e *Engine) correctLines(ctx context.Context, c *Citation) (bool, error) {
	start := max(1, c.StartLine-CitationMargin)
	end := max(c.StartLine, c.EndLine) + strings.Count(c.Quote, "\n") + CitationMargin
	in, _ := json.Marshal(map[string]any{"path": c.File, "startLine": start, "endLine": end})
	resp, err := e.callTool(ctx, "", 0, "", tools.ReadFile, in)
	if err != nil || resp.Outcome != tools.OutcomeOK {
		return false, err
	}
	first, last, ok := quoteLines(resp.Content, c.Quote)
	if ok {
		c.StartLine, c.EndLine = start+first, start+last
	}
	return ok, nil
}

// quoteLines finds a quote in a read_file answer, ignoring spacing: the first and last line it
// covers, counted from 0 at the answer's first line.
func quoteLines(content, quote string) (first, last int, ok bool) {
	squash := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	want := squash(quote)
	lines := strings.Split(content, "\n")[1:]
	for i := range lines {
		lines[i] = lineNumber.ReplaceAllString(lines[i], "")
	}
	has := func(from, to int) bool { return strings.Contains(squash(strings.Join(lines[from:to], "\n")), want) }
	if !has(0, len(lines)) {
		return 0, 0, false
	}
	end := 1
	for end < len(lines) && !has(0, end) {
		end++
	}
	for first+1 < end && has(first+1, end) {
		first++
	}
	return first, end - 1, true
}

// finish writes the scan's end to the record.
func (e *Engine) finish(st *State) (Outcome, error) {
	accepted := 0
	for _, f := range st.listed() {
		if f.Verdict != nil && f.Verdict.Accepted {
			accepted++
		}
	}
	err := e.append("scan.finished", map[string]any{
		"slices": len(st.Slices), "hypotheses": len(st.Hypotheses), "findings": len(st.listed()),
		"verifierAccepted": accepted, "probes": st.ProbeCount, "observations": len(st.Observations),
	})
	return Outcome{Done: true}, err
}
