package scan

import (
	"context"
	"sync"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/sirupsen/logrus"
)

// Admitter starts queued scans while the endpoint is healthy and replicas are free.
type Admitter struct {
	Store    Store
	Checker  model.Checker
	Publish  func(Message) error
	Log      logrus.FieldLogger
	Replicas int
	// Consumers reports how many workers listen on the step queue.
	Consumers func() (int, error)
	// CheckEvery is how often the endpoint is checked again.
	CheckEvery time.Duration
	Now        func() time.Time

	mu        sync.Mutex
	checkedAt time.Time
	healthy   bool
}

// endpointHealthy checks the endpoint at most once per CheckEvery and logs changes.
func (a *Admitter) endpointHealthy(ctx context.Context) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.checkedAt.IsZero() && a.Now().Sub(a.checkedAt) < a.CheckEvery {
		return a.healthy
	}
	a.checkedAt = a.Now()
	err := a.Checker.Check(ctx)
	if err != nil {
		a.Log.WithError(err).Warn("model endpoint check failed; no scan is admitted until it passes")
	} else if !a.healthy {
		a.Log.Info("model endpoint check passed")
	}
	a.healthy = err == nil
	return a.healthy
}

// Once admits what fits now.
func (a *Admitter) Once(ctx context.Context) {
	if !a.endpointHealthy(ctx) {
		return
	}
	limit := a.Replicas
	if n, err := a.Consumers(); err != nil {
		a.Log.WithError(err).Warn("could not count step queue consumers")
		return
	} else if n < limit {
		limit = n
	}
	ids, err := a.Store.Admit(ctx, limit, a.Publish)
	if err != nil {
		a.Log.WithError(err).Warn("admission failed")
		return
	}
	for _, id := range ids {
		a.Log.WithField("scan_id", id).Info("scan admitted")
	}
}

// Run admits on every tick until ctx ends.
func (a *Admitter) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		a.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
