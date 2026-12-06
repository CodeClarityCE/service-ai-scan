package scan

import (
	"context"
	"time"

	"github.com/sirupsen/logrus"
)

// HeartbeatReaper hands out again the steps of running scans whose worker went quiet.
type HeartbeatReaper struct {
	Store   Store
	Publish func(Message) error
	Log     logrus.FieldLogger
	Now     func() time.Time
}

// Once republishes every step whose heartbeat is older than StaleAfter.
func (p *HeartbeatReaper) Once(ctx context.Context) {
	ids, err := p.Store.Requeue(ctx, p.Now().Add(-StaleAfter), p.Publish)
	if err != nil {
		p.Log.WithError(err).Warn("heartbeat reaper failed")
		return
	}
	for _, id := range ids {
		p.Log.WithField("scan_id", id).Warn("scan step went quiet; republished it")
	}
}

// Run reaps on every tick until ctx ends.
func (p *HeartbeatReaper) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
