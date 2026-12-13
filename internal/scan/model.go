// Package scan runs AI scans one step at a time: admission, steps, and the scan's rows.
package scan

import (
	"encoding/json"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// Scan statuses.
const (
	StatusQueued         = "queued"
	StatusRunning        = "running"
	StatusWaitingForUser = "waiting_for_user"
	StatusFinished       = "finished"
	StatusStopped        = "stopped"
	StatusFailed         = "failed"
)

// Modes.
const (
	ModeCompanion  = "companion"
	ModeUnattended = "unattended"
)

// Scan is a row of ai_scan.
type Scan struct {
	bun.BaseModel `bun:"table:ai_scan,alias:s"`

	ID             uuid.UUID  `bun:"id,pk,type:uuid"`
	OrganizationID uuid.UUID  `bun:"organizationId,type:uuid"`
	ProjectID      uuid.UUID  `bun:"projectId,type:uuid"`
	AnalysisID     *uuid.UUID `bun:"analysisId,type:uuid"`
	Mode           string     `bun:"mode"`
	Status         string     `bun:"status"`
	Stage          *string    `bun:"stage"`
	StepSeq        int        `bun:"step_seq"`
	NextStep       *Step      `bun:"next_step,type:jsonb"`
	StopRequested  bool       `bun:"stop_requested"`
	// Endpoint holds the endpoint settings frozen at start; EndpointID is the row they came from.
	Endpoint      map[string]any `bun:"endpoint,type:jsonb"`
	EndpointID    *uuid.UUID     `bun:"endpointId,type:uuid"`
	SourceCommit  *string        `bun:"source_commit"`
	SourceSHA256  *string        `bun:"source_sha256"`
	FailureReason *string        `bun:"failure_reason"`
	CreatedOn     time.Time      `bun:"created_on"`
	StartedOn     *time.Time     `bun:"started_on"`
	EndedOn       *time.Time     `bun:"ended_on"`
	HeartbeatAt   *time.Time     `bun:"heartbeat_at"`
	// RunningMs counts time spent inside steps; waiting at a checkpoint is not counted.
	RunningMs  int64   `bun:"running_ms"`
	StopReason *string `bun:"stop_reason"`
	// StepAttempt counts claims of the step in flight; a worker whose claim was taken over stops.
	StepAttempt int        `bun:"step_attempt"`
	RequeuedAt  *time.Time `bun:"requeued_at"`
	// ProbeMs holds how long each model-driven step took, for the progress estimate.
	ProbeMs  []int64   `bun:"probe_ms,type:jsonb"`
	Progress *Progress `bun:"progress,type:jsonb"`
	// RecordDeletedAt is when the reaper deleted the record and source archive; the rows stay.
	RecordDeletedAt *time.Time `bun:"record_deleted_at"`
	// CostUSD is what a hosted scan has spent so far, from the price table frozen at start.
	CostUSD float64 `bun:"cost_usd"`
	// Pipeline is the pipeline's state between steps (pipeline.State as JSON).
	Pipeline json.RawMessage `bun:"pipeline,type:jsonb,nullzero"`
}

// Step names the work a step message runs; the pipeline defines every kind after the snapshot.
type Step = pipeline.Step

// Step kinds the runner handles itself; the pipeline defines the ones in between.
const (
	// StepSnapshot copies the analysis's checkout.
	StepSnapshot = "snapshot"
	StepFinish   = pipeline.StepFinish
	// StepStop wraps up a stopped scan: merge and citation check on the findings so far.
	StepStop = "stop"
)

// Checkpoint statuses.
const (
	CheckpointWaiting  = "waiting"
	CheckpointAnswered = "answered"
	// CheckpointUnanswered closes a checkpoint whose scan ended before anyone answered it.
	CheckpointUnanswered = "unanswered"
)

// Checkpoint is a row of ai_scan_checkpoint: a pause where a companion scan waits for a person.
type Checkpoint struct {
	bun.BaseModel `bun:"table:ai_scan_checkpoint,alias:c"`

	ID         uuid.UUID          `bun:"id,pk,type:uuid"`
	ScanID     uuid.UUID          `bun:"scanId,type:uuid"`
	Seq        int                `bun:"seq"`
	Kind       string             `bun:"kind"`
	Status     string             `bun:"status"`
	View       pipeline.View      `bun:"view,type:jsonb"`
	Decision   *pipeline.Decision `bun:"decision,type:jsonb"`
	AnsweredBy *uuid.UUID         `bun:"answeredById,type:uuid"`
	AnsweredOn *time.Time         `bun:"answered_on"`
	DecisionMs *int64             `bun:"decision_ms"`
	WhyCount   *int               `bun:"why_count"`
	CreatedOn  time.Time          `bun:"created_on"`
}

// Message is the body of an ai_scan_steps message.
type Message struct {
	ScanID uuid.UUID `json:"scanId"`
	Seq    int       `json:"seq"`
}

// Analysis is the part of an analysis row a snapshot needs.
type Analysis struct {
	bun.BaseModel `bun:"table:analysis,alias:a"`

	ID          uuid.UUID `bun:"id,pk,type:uuid"`
	Commit      *string   `bun:"commit_hash"`
	Branch      string    `bun:"branch"`
	ProjectType string    `bun:"project_type,scanonly"`
}
