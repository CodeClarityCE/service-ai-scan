package scan

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/google/uuid"
)

// memStore is an in-memory Store for runner tests.
type memStore struct {
	mu       sync.Mutex
	scans    map[uuid.UUID]*Scan
	analyses map[uuid.UUID]*Analysis
}

func (m *memStore) Get(_ context.Context, id uuid.UUID) (*Scan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.scans[id]
	if !ok {
		return nil, sql.ErrNoRows
	}
	c := *s
	return &c, nil
}

func (m *memStore) Exists(_ context.Context, id uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.scans[id]
	return ok, nil
}

// remove deletes a scan row, as project or organization delete does.
func (m *memStore) remove(id uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scans, id)
}

func (m *memStore) Analysis(_ context.Context, id uuid.UUID) (*Analysis, error) {
	return m.analyses[id], nil
}

func (m *memStore) running(id uuid.UUID, seq int) (*Scan, error) {
	s, ok := m.scans[id]
	if !ok || s.StepSeq != seq || s.Status != StatusRunning {
		return nil, ErrStale
	}
	return s, nil
}

func (m *memStore) SetSource(_ context.Context, id uuid.UUID, seq int, commit, sha string, endpoint map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.running(id, seq)
	if err != nil {
		return err
	}
	s.SourceCommit, s.SourceSHA256, s.Endpoint = &commit, &sha, endpoint
	return nil
}

func (m *memStore) Advance(_ context.Context, id uuid.UUID, seq int, next *Step, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.running(id, seq)
	if err != nil {
		return err
	}
	s.StepSeq++
	s.NextStep, s.Status, s.StepAttempt = next, status, 0
	return nil
}

func (m *memStore) Fail(_ context.Context, id uuid.UUID, seq int, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.running(id, seq)
	if err != nil {
		return err
	}
	s.Status, s.FailureReason, s.NextStep = StatusFailed, &reason, nil
	return nil
}

func (m *memStore) Beat(_ context.Context, id uuid.UUID, seq, attempt int, elapsed time.Duration) (Beat, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.running(id, seq)
	if err != nil || s.StepAttempt != attempt {
		return Beat{}, ErrStale
	}
	s.RunningMs += elapsed.Milliseconds()
	return Beat{StopRequested: s.StopRequested, RunningMs: s.RunningMs}, nil
}

func (m *memStore) RequestStop(_ context.Context, id uuid.UUID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.scans[id]; s.Status == StatusRunning {
		s.StopRequested = true
		if s.StopReason == nil {
			s.StopReason = &reason
		}
	}
	return nil
}

func (m *memStore) Admit(_ context.Context, limit int, publish func(Message) error) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := 0
	for _, s := range m.scans {
		if s.Status == StatusRunning {
			running++
		}
	}
	var out []uuid.UUID
	for id, s := range m.scans {
		if running >= limit {
			break
		}
		if s.Status == StatusQueued {
			s.Status, s.StepSeq, s.NextStep = StatusRunning, 1, &Step{Kind: StepSnapshot}
			running++
			out = append(out, id)
			if err := publish(Message{ScanID: id, Seq: 1}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (m *memStore) Claim(_ context.Context, id uuid.UUID, seq int, _ time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.running(id, seq)
	if err != nil {
		return 0, err
	}
	s.StepAttempt++
	return s.StepAttempt, nil
}

func (m *memStore) Requeue(context.Context, time.Time, func(Message) error) ([]uuid.UUID, error) {
	return nil, nil
}

func (m *memStore) SaveProgress(context.Context, uuid.UUID, *time.Duration, PipelineProgress) error {
	return nil
}
