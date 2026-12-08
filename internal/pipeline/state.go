// Package pipeline runs an AI scan's stages one step at a time: recon, triage, iteration, verifier,
// merge and the citation check, with companion checkpoints between them.
package pipeline

// Step kinds the pipeline runs.
const (
	StepRecon     = "recon"
	StepTriage    = "triage"
	StepPass      = "pass"
	StepVerify    = "verify"
	StepMerge     = "merge"
	StepCitations = "citations"
	StepApply     = "apply"
	StepFinish    = "finish"
)

// Step names the work one step message runs; Key is a slice, hypothesis or finding id.
type Step struct {
	Kind         string `json:"kind"`
	Key          string `json:"key,omitempty"`
	Pass         int    `json:"pass,omitempty"`
	CheckpointID string `json:"checkpointId,omitempty"`
}

// Checkpoint kinds.
const (
	CheckpointRecon  = "recon"
	CheckpointTriage = "triage"
	// CheckpointIteration is no longer asked; a scan an older version left waiting at one is still answered.
	CheckpointIteration = "iteration"
	CheckpointFindings  = "findings"
)

// State is everything the pipeline carries between steps. The scan row stores it as JSON.
type State struct {
	Mode string `json:"mode"`
	// RecordEvents is how many record events there were when the runner saved this state.
	RecordEvents   *int          `json:"recordEvents,omitempty"`
	ProbeCount     int           `json:"probeCount"`
	HypothesisNext int           `json:"hypothesisNext"`
	FindingNext    int           `json:"findingNext"`
	GuidanceNext   int           `json:"guidanceNext"`
	Checkpoints    int           `json:"checkpoints"`
	Slices         []Slice       `json:"slices"`
	Inventory      []EntryPoint  `json:"inventory"`
	Coverage       []Gap         `json:"coverage"`
	Hypotheses     []Hypothesis  `json:"hypotheses"`
	Findings       []Finding     `json:"findings"`
	Guidance       []Guidance    `json:"guidance"`
	Triaged        []string      `json:"triaged"`
	Queue          []string      `json:"queue"`
	Iteration      *Iteration    `json:"iteration,omitempty"`
	StopAll        bool          `json:"stopAll,omitempty"`
	ToVerify       []string      `json:"toVerify,omitempty"`
	Picked         bool          `json:"picked,omitempty"`
	Merged         bool          `json:"merged,omitempty"`
	Observations   []Observation `json:"observations"`
}

// Slice is a part of the project recon proposed (or the harness or a user added).
type Slice struct {
	Key             string   `json:"key"`
	Kind            string   `json:"kind"`
	Title           string   `json:"title"`
	Summary         string   `json:"summary"`
	SummaryFallback bool     `json:"summaryFallback,omitempty"`
	Exposure        string   `json:"exposure"`
	EntryPoints     []string `json:"entryPoints"`
	Description     string   `json:"description"`
	Reason          string   `json:"reason,omitempty"`
	Rank            int      `json:"rank"`
	Kept            bool     `json:"kept"`
	Why             string   `json:"why"`
	Source          string   `json:"source"`
	Removed         bool     `json:"removed,omitempty"`
	Probe           string   `json:"probe,omitempty"`
}

// Active reports whether the slice is triaged: kept by recon and not removed at the checkpoint.
func (s Slice) Active() bool { return s.Kept && !s.Removed }

// EntryPoint is one item of recon's inventory.
type EntryPoint struct {
	Kind        string `json:"kind"`
	File        string `json:"file"`
	Description string `json:"description"`
}

// GapCeiling is the source of a gap left by a slice past the slice ceiling.
const GapCeiling = "ceiling"

// Gap is an entry point no slice covers, flagged at the recon checkpoint.
type Gap struct {
	Key    string `json:"key"`
	File   string `json:"file"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
}

// Hypothesis is a slice and attack focus worth a full audit.
type Hypothesis struct {
	Key             string    `json:"key"`
	Slice           string    `json:"slice"`
	Focus           string    `json:"focus"`
	Reason          string    `json:"reason"`
	Summary         string    `json:"summary"`
	SummaryFallback bool      `json:"summaryFallback,omitempty"`
	Severity        string    `json:"severity,omitempty"`
	Likelihood      *float64  `json:"likelihood,omitempty"`
	Source          string    `json:"source"`
	Probe           string    `json:"probe,omitempty"`
	Overlap         []Overlap `json:"overlap"`
	Status          string    `json:"status"`
	Pick            string    `json:"pick,omitempty"`
	Passes          int       `json:"passes"`
	Stop            string    `json:"stop,omitempty"`
}

// Hypothesis statuses.
const (
	HypProposed  = "proposed"
	HypPicked    = "picked"
	HypNotPicked = "not-picked"
	HypRejected  = "rejected"
	HypIterating = "iterating"
	HypStopped   = "stopped"
)

// StopSkipped is why a hypothesis ended when a person skipped it.
const StopSkipped = "user-skipped"

// Overlap is "= H4" when a rule matched and "~ H4" when the model said so.
type Overlap struct {
	With string `json:"with"`
	Rule bool   `json:"rule"`
}

func (o Overlap) String() string {
	if o.Rule {
		return "= " + o.With
	}
	return "~ " + o.With
}

// Location is one step of a source-to-sink path.
type Location struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Description string `json:"description"`
}

// Citation is a quoted range of the source a finding relies on.
type Citation struct {
	File      string `json:"file"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Quote     string `json:"quote"`
}

// CitationFlag is a citation the mechanical check could not match.
type CitationFlag struct {
	Citation int    `json:"citation"`
	Flag     string `json:"flag"`
	Detail   string `json:"detail"`
}

// Advice is the verifier's help with acting on a finding it confirmed.
type Advice struct {
	Attacker string `json:"attacker"`
	Impact   string `json:"impact"`
	Fix      string `json:"fix"`
	Test     string `json:"test"`
}

// Verdict is what the verifier said about a finding.
type Verdict struct {
	Accepted     bool       `json:"accepted"`
	Summary      string     `json:"summary"`
	Fallback     bool       `json:"summaryFallback,omitempty"`
	Reason       string     `json:"reason"`
	Probe        string     `json:"probe,omitempty"`
	SourceToSink []Location `json:"sourceToSink"`
	Advice       *Advice    `json:"advice,omitempty"`
	Verified     bool       `json:"verified"`
}

// Finding is a suspected vulnerability with a scan-wide id that never changes.
type Finding struct {
	Key             string         `json:"key"`
	RecordID        string         `json:"recordId"`
	Probe           string         `json:"probe"`
	Slice           string         `json:"slice"`
	Hypothesis      string         `json:"hypothesis"`
	File            string         `json:"file"`
	StartLine       int            `json:"startLine"`
	EndLine         int            `json:"endLine"`
	Focus           string         `json:"focus"`
	Pass            int            `json:"pass,omitempty"`
	CWE             string         `json:"cwe"`
	OWASP           string         `json:"owasp"`
	Severity        string         `json:"severity"`
	Confidence      string         `json:"confidence"`
	Summary         string         `json:"summary"`
	SummaryFallback bool           `json:"summaryFallback,omitempty"`
	Explanation     string         `json:"explanation"`
	SourceToSink    []Location     `json:"sourceToSink"`
	Citations       []Citation     `json:"citations"`
	Overlap         []Overlap      `json:"overlap"`
	Verdict         *Verdict       `json:"verdict,omitempty"`
	CitationFlags   []CitationFlag `json:"citationFlags"`
	Checked         bool           `json:"checked,omitempty"`
	MergedInto      string         `json:"mergedInto,omitempty"`
	Also            []string       `json:"also,omitempty"`
	Review          string         `json:"review,omitempty"`
}

// Guidance is a note a person attached to a slice, hypothesis or finding; later probes on it get it.
type Guidance struct {
	Key        string `json:"key"`
	TargetKind string `json:"targetKind"`
	TargetID   string `json:"targetId"`
	Text       string `json:"text"`
	Author     string `json:"author"`
	// For a finding: its hypothesis, whose later probes get the note too.
	Hypothesis string `json:"hypothesis,omitempty"`
}

// Iteration is the hypothesis being iterated.
type Iteration struct {
	Hypothesis    string   `json:"hypothesis"`
	Passes        int      `json:"passes"`
	NothingNewRun int      `json:"nothingNewRun"`
	Accepted      bool     `json:"accepted"`
	Known         []string `json:"known"`
}

// Observation is text in the code that tried to instruct the model; recorded, never a finding.
type Observation struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
	Note string `json:"note"`
}

func (st *State) slice(key string) *Slice {
	for i := range st.Slices {
		if st.Slices[i].Key == key {
			return &st.Slices[i]
		}
	}
	return nil
}

func (st *State) hypothesis(key string) *Hypothesis {
	for i := range st.Hypotheses {
		if st.Hypotheses[i].Key == key {
			return &st.Hypotheses[i]
		}
	}
	return nil
}

// finding finds a finding by its id or, for a merged one, by any member's id.
func (st *State) finding(key string) *Finding {
	for i := range st.Findings {
		if st.Findings[i].Key == key {
			f := &st.Findings[i]
			if f.MergedInto != "" {
				return st.finding(f.MergedInto)
			}
			return f
		}
	}
	return nil
}

// listed returns the findings that stand on their own after merge.
func (st *State) listed() []*Finding {
	var out []*Finding
	for i := range st.Findings {
		if st.Findings[i].MergedInto == "" {
			out = append(out, &st.Findings[i])
		}
	}
	return out
}
