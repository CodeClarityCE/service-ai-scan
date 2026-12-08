package scan

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/utility-boilerplates/testdeps"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// schema is the part of the API's tables the store touches (see api AddAiScans).
var schema = []string{
	`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`,
	`CREATE TABLE project ("id" uuid PRIMARY KEY, "type" varchar NOT NULL)`,
	`CREATE TABLE analysis ("id" uuid PRIMARY KEY, "projectId" uuid, "branch" varchar(25) NOT NULL, "commit_hash" varchar(64))`,
	`CREATE TABLE "ai_scan" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "mode" character varying(20) NOT NULL, "status" character varying(30) NOT NULL, "stage" character varying(30), "step_seq" integer NOT NULL DEFAULT '0', "next_step" jsonb, "stop_requested" boolean NOT NULL DEFAULT false, "endpoint" jsonb, "source_commit" character varying(64), "source_sha256" character(64), "progress" jsonb, "failure_reason" character varying(500), "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "started_on" TIMESTAMP WITH TIME ZONE, "ended_on" TIMESTAMP WITH TIME ZONE, "heartbeat_at" TIMESTAMP WITH TIME ZONE, "organizationId" uuid NOT NULL, "projectId" uuid NOT NULL, "analysisId" uuid, "createdById" uuid, PRIMARY KEY ("id"))`,
	// Recovery, stop and progress (see api AddAiScanRecovery).
	`ALTER TABLE "ai_scan" ADD "running_ms" bigint NOT NULL DEFAULT '0', ADD "stop_reason" character varying(200), ADD "step_attempt" integer NOT NULL DEFAULT '0', ADD "requeued_at" TIMESTAMP WITH TIME ZONE, ADD "probe_ms" jsonb NOT NULL DEFAULT '[]', ADD "stoppedById" uuid`,
	`CREATE TABLE IF NOT EXISTS "ai_scan_checkpoint" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "seq" integer NOT NULL, "kind" character varying(20) NOT NULL, "status" character varying(20) NOT NULL, "view" jsonb NOT NULL, "decision" jsonb, "answered_on" TIMESTAMP WITH TIME ZONE, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "scanId" uuid NOT NULL, "answeredById" uuid, PRIMARY KEY ("id"))`,
	// The companion pipeline's rows (see api AddAiScans and AddAiScanPipeline).
	`CREATE TABLE "ai_scan_slice" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "key" character varying(20) NOT NULL, "kind" character varying(10) NOT NULL, "title" character varying(200) NOT NULL, "summary" character varying(120), "exposure" character varying(20), "entry_points" jsonb NOT NULL DEFAULT '[]', "rank" integer, "kept" boolean NOT NULL DEFAULT true, "kept_reason" text, "source" character varying(10) NOT NULL, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "scanId" uuid NOT NULL, UNIQUE ("scanId", "key"), PRIMARY KEY ("id"))`,
	`CREATE TABLE "ai_scan_hypothesis" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "key" character varying(20) NOT NULL, "focus" character varying(40) NOT NULL, "summary" character varying(120), "likelihood" real, "severity" character varying(10), "overlap" jsonb NOT NULL DEFAULT '[]', "status" character varying(20) NOT NULL, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "scanId" uuid NOT NULL, "sliceId" uuid NOT NULL, UNIQUE ("scanId", "key"), PRIMARY KEY ("id"))`,
	`CREATE TABLE "ai_scan_finding" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "key" character varying(20) NOT NULL, "summary" character varying(120), "cwe" character varying(20), "severity" character varying(10), "confidence" character varying(10), "file" character varying(1000), "line" integer, "verdict" character varying(20), "detail" jsonb, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "scanId" uuid NOT NULL, "hypothesisId" uuid, "mergedIntoId" uuid, UNIQUE ("scanId", "key"), PRIMARY KEY ("id"))`,
	`ALTER TABLE "ai_scan" ADD "pipeline" jsonb`,
	`ALTER TABLE "ai_scan_hypothesis" ADD "detail" jsonb`,
	// Skipping a hypothesis (see api AddAiScanHypothesisSkip).
	`ALTER TABLE "ai_scan_hypothesis" ADD "skipped_on" TIMESTAMP WITH TIME ZONE, ADD "skippedById" uuid`,
	`ALTER TABLE "ai_scan_checkpoint" ADD "decision_ms" integer, ADD "why_count" integer`,
	// The audit log the API reads (see api CreateCodeclarityBetaBaseline and AddOrganizationTokens).
	`ALTER TABLE project ADD "name" varchar`,
	`CREATE TABLE "log" ("id" uuid DEFAULT uuid_generate_v4() NOT NULL, "action_severity" integer NOT NULL, "action_class" character varying(25) NOT NULL, "action" character varying(50) NOT NULL, "description" text NOT NULL, "blame_on_email" character varying(100), "created_on" timestamp with time zone NOT NULL, "organization_id" character varying NOT NULL, "blame_on" character varying, "organizationId" uuid, "blame_on_token_id" uuid, "blame_on_token_name" character varying(100))`,
	// Finding reviews (see api AddAiScanFindingReviews).
	`CREATE TABLE "ai_scan_finding_review" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "state" character varying(20) NOT NULL, "note" text, "expires_on" TIMESTAMP WITH TIME ZONE, "source" character varying(20) NOT NULL, "carried_from_scan_on" TIMESTAMP WITH TIME ZONE, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "findingId" uuid NOT NULL, "authorId" uuid, PRIMARY KEY ("id"))`,
	`ALTER TABLE "ai_scan_finding" ADD "review_state" character varying(20) NOT NULL DEFAULT 'unreviewed', ADD "review_expires_on" TIMESTAMP WITH TIME ZONE, ADD "is_new" boolean`,
	// Organization endpoints (see api AddAiScanEndpoints).
	`CREATE TABLE "ai_scan_endpoint" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(100) NOT NULL, "kind" character varying(20) NOT NULL, "model" character varying(200) NOT NULL, "base_url" character varying(500) NOT NULL, "context_length" integer, "max_concurrent_scans" integer NOT NULL DEFAULT '1', "status" character varying(20) NOT NULL DEFAULT 'unchecked', "status_error" character varying(500), "checked_at" TIMESTAMP WITH TIME ZONE, "removed" boolean NOT NULL DEFAULT false, "created_on" TIMESTAMP WITH TIME ZONE NOT NULL, "organizationId" uuid NOT NULL, PRIMARY KEY ("id"))`,
	`ALTER TABLE "ai_scan" ADD "endpointId" uuid REFERENCES "ai_scan_endpoint"("id") ON DELETE SET NULL`,
	// Hosted endpoints and scan cost (see api AddAnthropicAiScanEndpoints).
	`ALTER TABLE "ai_scan_endpoint" ADD "price_table" jsonb, ADD "max_cost_per_scan_usd" double precision, ADD "key_ciphertext" text, ADD "key_nonce" character varying(32), ADD "key_id" character varying(32), ADD "key_last4" character varying(4)`,
	`ALTER TABLE "ai_scan" ADD "cost_usd" double precision NOT NULL DEFAULT 0`,
	// Record retention (see api AddAiScanRecordDeletedAt).
	`ALTER TABLE "ai_scan" ADD "record_deleted_at" TIMESTAMP WITH TIME ZONE`,
	// In-app notifications (see api CreateCodeclarityBetaBaseline).
	`CREATE TABLE "notification" ("id" uuid DEFAULT uuid_generate_v4() NOT NULL PRIMARY KEY, "title" character varying(100) NOT NULL, "description" text NOT NULL, "content" jsonb NOT NULL, "type" character varying NOT NULL, "content_type" character varying NOT NULL)`,
	`CREATE TABLE "notification_users_user" ("notificationId" uuid NOT NULL REFERENCES notification(id) ON DELETE CASCADE, "userId" uuid NOT NULL, PRIMARY KEY ("notificationId", "userId"))`,
	// Hosted endpoint consent (see api AddAiScanEndpointConsent).
	`CREATE TABLE "ai_scan_endpoint_consent" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "given_on" TIMESTAMP WITH TIME ZONE NOT NULL, "provider" character varying(20) NOT NULL, "model" character varying(200) NOT NULL, "base_url" character varying(500) NOT NULL, "text_version" integer NOT NULL, "text_hash" character varying(64) NOT NULL, "withdrawn_on" TIMESTAMP WITH TIME ZONE, "endpointId" uuid NOT NULL, "givenById" uuid, "withdrawnById" uuid, PRIMARY KEY ("id"))`,
}

func testStore(t *testing.T) *DBStore {
	t.Helper()
	db := testdeps.Postgres(t)
	for _, q := range schema {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return &DBStore{DB: db, Now: time.Now}
}

func queue(t *testing.T, s *DBStore, n int) []uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	for i := 0; i < n; i++ {
		id := uuid.New()
		_, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId") VALUES (?, 'companion', 'queued', ?, ?, ?)`,
			id, time.Now().Add(time.Duration(i)*time.Second), uuid.New(), uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// seesStep is a publish that fails unless a worker reading the scan now would run the message's step.
func seesStep(s *DBStore) func(Message) error {
	return func(m Message) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sc, err := s.Get(ctx, m.ScanID)
		if err != nil {
			return err
		}
		if sc.Status != StatusRunning || sc.StepSeq != m.Seq {
			return fmt.Errorf("step %d published while the scan is %s at step %d", m.Seq, sc.Status, sc.StepSeq)
		}
		return nil
	}
}

func TestAdmitPublishesOnlyOnceTheScanIsSavedAsRunning(t *testing.T) {
	s := testStore(t)
	queue(t, s, 2)
	got, err := s.Admit(context.Background(), 2, nil, seesStep(s))
	if err != nil || len(got) != 2 {
		t.Fatalf("admitted %v: %v", got, err)
	}
}

func TestAdmitIsFIFOUpToTheLimit(t *testing.T) {
	s := testStore(t)
	ids := queue(t, s, 3)
	var sent []Message
	got, err := s.Admit(context.Background(), 2, nil, func(m Message) error { sent = append(sent, m); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != ids[0] || got[1] != ids[1] || len(sent) != 2 || sent[0].Seq != 1 {
		t.Fatalf("admitted %v, sent %v", got, sent)
	}
	// Both slots are taken, so nothing more is admitted.
	if got, _ := s.Admit(context.Background(), 2, nil, func(Message) error { return nil }); len(got) != 0 {
		t.Fatalf("admitted %v past the limit", got)
	}
	sc, _ := s.Get(context.Background(), ids[0])
	if sc.Status != StatusRunning || sc.StepSeq != 1 || sc.NextStep.Kind != StepSnapshot {
		t.Fatalf("got %+v", sc)
	}
}

func TestAdvanceAndFailCheckTheStep(t *testing.T) {
	s := testStore(t)
	ids := queue(t, s, 2)
	ctx := context.Background()
	if _, err := s.Admit(ctx, 2, nil, func(Message) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(ctx, ids[0], 1, &Step{Kind: pipeline.StepRecon}, StatusRunning); err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(ctx, ids[0], 1, &Step{Kind: pipeline.StepRecon}, StatusRunning); !errors.Is(err, ErrStale) {
		t.Fatalf("a second advance of the same step must be stale, got %v", err)
	}
	if err := s.Advance(ctx, ids[0], 2, nil, StatusFinished); err != nil {
		t.Fatal(err)
	}
	sc, _ := s.Get(ctx, ids[0])
	if sc.Status != StatusFinished || sc.EndedOn == nil || sc.NextStep != nil {
		t.Fatalf("got %+v", sc)
	}
	if err := s.Fail(ctx, ids[1], 1, "boom"); err != nil {
		t.Fatal(err)
	}
	if sc, _ := s.Get(ctx, ids[1]); sc.Status != StatusFailed || *sc.FailureReason != "boom" {
		t.Fatalf("got %+v", sc)
	}
}

func TestAnalysisJoinsProjectType(t *testing.T) {
	s := testStore(t)
	project, analysis := uuid.New(), uuid.New()
	if _, err := s.DB.Exec(`INSERT INTO project (id, type) VALUES (?, 'FILE')`, project); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO analysis (id, "projectId", branch, commit_hash) VALUES (?, ?, 'main', NULL)`, analysis, project); err != nil {
		t.Fatal(err)
	}
	a, err := s.Analysis(context.Background(), analysis)
	if err != nil || a.ProjectType != "FILE" || a.Branch != "main" || a.Commit != nil {
		t.Fatalf("got %+v, %v", a, err)
	}
}

func TestExistsIsFalseOnceTheScanRowIsDeleted(t *testing.T) {
	s := testStore(t)
	id := queue(t, s, 1)[0]
	if ok, err := s.Exists(context.Background(), id); err != nil || !ok {
		t.Fatalf("got %v, %v for a queued scan", ok, err)
	}
	if _, err := s.DB.Exec(`DELETE FROM ai_scan WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Exists(context.Background(), id); err != nil || ok {
		t.Fatalf("got %v, %v for a deleted scan", ok, err)
	}
}

// auditLog is the scan organization's audit log as action: description, oldest first.
func auditLog(t *testing.T, s *DBStore, id uuid.UUID) []string {
	t.Helper()
	var rows []struct {
		Action      string
		Class       string
		Severity    int
		Description string
	}
	err := s.DB.NewRaw(`SELECT l.action, l.action_class AS class, l.action_severity AS severity, l.description
		FROM log l JOIN ai_scan s ON l.organization_id = s."organizationId"::text AND l."organizationId" = s."organizationId"
		WHERE s.id = ? ORDER BY l.created_on`, id).Scan(context.Background(), &rows)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		if r.Class != "AiScan" || r.Severity != 0 {
			t.Fatalf("entry %+v must be class AiScan at Low", r)
		}
		got = append(got, r.Action+": "+r.Description)
	}
	return got
}

func TestFailuresAndServiceStopsAreAudited(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	ids := queue(t, s, 3)
	project := uuid.New()
	if _, err := s.DB.Exec(`INSERT INTO project (id, type, name) VALUES (?, 'FILE', 'shop')`, project); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE ai_scan SET "projectId" = ? WHERE id IN (?)`, project, bun.List(ids)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Admit(ctx, 3, nil, func(Message) error { return nil }); err != nil {
		t.Fatal(err)
	}

	if err := s.Fail(ctx, ids[0], 1, "model said: SELECT * FROM users"); err != nil {
		t.Fatal(err)
	}
	if got := auditLog(t, s, ids[0]); len(got) != 1 || got[0] != "AiScanFailed: An AI scan of project shop failed." {
		t.Fatalf("got %q", got)
	}

	// The service stops a scan on its own, with the reason it gave.
	if err := s.RequestStop(ctx, ids[1], ReasonTimeCap); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(ctx, ids[1], 1, nil, nil, StatusStopped); err != nil {
		t.Fatal(err)
	}
	want := "AiScanStopped: An AI scan of project shop was stopped: " + ReasonTimeCap
	if got := auditLog(t, s, ids[1]); len(got) != 1 || got[0] != want {
		t.Fatalf("got %q", got)
	}

	// A user's stop is audited by the API when asked, so ending it adds nothing.
	if _, err := s.DB.Exec(`UPDATE ai_scan SET stop_requested = true, stop_reason = 'Stopped by a user.', "stoppedById" = ? WHERE id = ?`, uuid.New(), ids[2]); err != nil {
		t.Fatal(err)
	}
	if err := s.Advance(ctx, ids[2], 1, nil, StatusStopped); err != nil {
		t.Fatal(err)
	}
	if got := auditLog(t, s, ids[2]); len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}

func TestTokensAddUpAndOutliveTheProgressRewrite(t *testing.T) {
	s := testStore(t)
	id := uuid.New()
	if _, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, started_on, "organizationId", "projectId")
		VALUES (?, 'companion', 'running', now(), now(), ?, ?)`, id, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	for _, u := range [][2]int{{1000, 20}, {3000, 40}} {
		now = now.Add(time.Minute)
		if err := s.AddTokens(ctx, id, u[0], u[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveProgress(ctx, id, nil, PipelineProgress{}); err != nil {
		t.Fatal(err)
	}
	sc, _ := s.Get(ctx, id)
	if sc.Progress == nil || sc.Progress.InputTokens != 4000 || sc.Progress.OutputTokens != 60 {
		t.Fatalf("progress %+v", sc.Progress)
	}
	if sc.Progress.LastResponseAt == nil || !sc.Progress.LastResponseAt.Equal(now) {
		t.Fatalf("last response %v, want %v", sc.Progress.LastResponseAt, now)
	}
}
