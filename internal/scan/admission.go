package scan

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// Admitter starts queued scans whose endpoint passes its preflight while replicas are free.
type Admitter struct {
	Store Store
	// Endpoints lists the endpoints queued scans wait for; nil admits every scan (the fake endpoint).
	Endpoints EndpointStore
	// Preflight checks an endpoint before its scans start; needed with Endpoints.
	Preflight *Preflight
	Publish   func(Message) error
	Log       logrus.FieldLogger
	Replicas  int
	// Consumers reports how many workers listen on the step queue.
	Consumers func() (int, error)
	Now       func() time.Time

	// seen is the consumer count last compared with Replicas.
	seen     int
	seenOnce bool
}

// checkConsumers warns when AI_SCAN_REPLICAS differs from the step queue's consumers, once per change.
// Zero is skipped: this worker starts consuming just after its admitter.
func (a *Admitter) checkConsumers(n int) {
	if n == 0 || (a.seenOnce && n == a.seen) {
		return
	}
	a.seen, a.seenOnce = n, true
	if n != a.Replicas {
		a.Log.WithFields(logrus.Fields{"replicas": a.Replicas, "consumers": n}).
			Warn("AI_SCAN_REPLICAS differs from the workers consuming ai_scan_steps; set it to the number of worker replicas")
	}
}

// ready lists the endpoints whose queued scans may start now.
func (a *Admitter) ready(ctx context.Context) (func(*uuid.UUID) bool, error) {
	if a.Endpoints == nil {
		return nil, nil
	}
	rows, err := a.Endpoints.QueuedEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	ok := map[uuid.UUID]bool{}
	for _, e := range rows {
		if a.Preflight.Ready(ctx, e) {
			ok[e.ID] = true
		}
	}
	return func(id *uuid.UUID) bool { return id != nil && ok[*id] }, nil
}

// Once admits what fits now.
func (a *Admitter) Once(ctx context.Context) {
	limit := a.Replicas
	if n, err := a.Consumers(); err != nil {
		a.Log.WithError(err).Warn("could not count step queue consumers")
		return
	} else {
		a.checkConsumers(n)
		limit = min(limit, n)
	}
	allow, err := a.ready(ctx)
	if err != nil {
		a.Log.WithError(err).Warn("could not list the endpoints of queued scans")
		return
	}
	ids, err := a.Store.Admit(ctx, limit, allow, a.Publish)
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
