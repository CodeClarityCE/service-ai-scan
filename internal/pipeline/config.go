package pipeline

// Fixed configuration: the preview's tuned defaults, written into every record's header.
const (
	ReconTurns          = 35
	ProbeTurns          = 25
	ReportAtInputTokens = 96_000
	SliceCeiling        = 30
	MaxHypotheses       = 10
	LikelihoodThreshold = 0.0
	PassMin             = 6
	PassMax             = 12
	NothingNewPasses    = 3
	SummaryMaxChars     = 120
	VerdictSummaryWords = 25
	SamePlaceLines      = 10
	CitationMargin      = 10
	MalformedRetries    = 1
	HighLikelihood      = 0.7
	MediumLikelihood    = 0.4
	OpenFocus           = "open"
)

// Catalog is the attack focus catalog; triage also uses the open focus.
var Catalog = []string{
	"injection", "xss", "path-traversal", "ssrf", "broken-access-control",
	"unsafe-deserialization", "authentication", "request-origin",
}

// Exposures a slice may have.
var Exposures = []string{"network-public", "network-login", "internal", "library-input"}

// Severities and confidences, low to high.
var (
	Severities  = []string{"low", "medium", "high", "critical"}
	Confidences = []string{"low", "medium", "high"}
)

// Configuration is the fixed configuration as the record header pins it.
func Configuration() map[string]any {
	return map[string]any{
		"turns":               map[string]any{"recon": ReconTurns, "probe": ProbeTurns, "remainingTurnsTold": true, "reportToolOnlyOnLastTurn": true},
		"reportAtInputTokens": ReportAtInputTokens,
		"malformedRetries":    MalformedRetries,
		"recon":               map[string]any{"cut": false, "sliceCeiling": SliceCeiling, "edgeSlicesCount": false},
		"iteration": map[string]any{
			"maxHypotheses": MaxHypotheses, "likelihoodThreshold": LikelihoodThreshold,
			"passMin": PassMin, "passMax": PassMax, "stopAfterPassesWithNothingNew": NothingNewPasses,
			"pick": "best per edge slice, then best per other slice, then by likelihood",
		},
		"limits":             map[string]any{"summaryMaxChars": SummaryMaxChars, "verdictSummaryMaxWords": VerdictSummaryWords},
		"samePlaceLines":     SamePlaceLines,
		"citationMargin":     CitationMargin,
		"attackFocusCatalog": Catalog,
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
