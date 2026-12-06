// Package scan runs AI scans one step at a time: admission, steps, and the scan's rows.
package scan

import (
	"time"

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

	ID             uuid.UUID      `bun:"id,pk,type:uuid"`
	OrganizationID uuid.UUID      `bun:"organizationId,type:uuid"`
	ProjectID      uuid.UUID      `bun:"projectId,type:uuid"`
	AnalysisID     *uuid.UUID     `bun:"analysisId,type:uuid"`
	Mode           string         `bun:"mode"`
	Status         string         `bun:"status"`
	Stage          *string        `bun:"stage"`
	StepSeq        int            `bun:"step_seq"`
	NextStep       *Step          `bun:"next_step,type:jsonb"`
	StopRequested  bool           `bun:"stop_requested"`
	Endpoint       map[string]any `bun:"endpoint,type:jsonb"`
	SourceCommit   *string        `bun:"source_commit"`
	SourceSHA256   *string        `bun:"source_sha256"`
	FailureReason  *string        `bun:"failure_reason"`
	CreatedOn      time.Time      `bun:"created_on"`
	StartedOn      *time.Time     `bun:"started_on"`
	EndedOn        *time.Time     `bun:"ended_on"`
	HeartbeatAt    *time.Time     `bun:"heartbeat_at"`
	// RunningMs counts time spent inside steps; waiting at a checkpoint is not counted.
	RunningMs  int64   `bun:"running_ms"`
	StopReason *string `bun:"stop_reason"`
	// StepAttempt counts claims of the step in flight; a worker whose claim was taken over stops.
	StepAttempt int        `bun:"step_attempt"`
	RequeuedAt  *time.Time `bun:"requeued_at"`
	// ProbeMs holds how long each model-driven step took, for the progress estimate.
	ProbeMs  []int64   `bun:"probe_ms,type:jsonb"`
	Progress *Progress `bun:"progress,type:jsonb"`
}

// Step names the work a step message runs.
type Step struct {
	Kind string `json:"kind"`
}

// Step kinds.
const (
	StepSnapshot = "snapshot"
	StepProbe    = "probe"
	StepFinish   = "finish"
	// StepStop wraps up a stopped scan: merge and citation check on the findings so far.
	StepStop = "stop"
)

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
