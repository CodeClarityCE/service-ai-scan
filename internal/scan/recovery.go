package scan

import (
	"context"
	"errors"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

const (
	// StaleAfter is how old a running scan's heartbeat gets before its step is handed out again.
	StaleAfter = 10 * time.Minute
	// MaxRunning caps a scan's running time; waiting at a checkpoint does not count.
	MaxRunning = 48 * time.Hour
	// MaxWaiting is how long a scan waits at one checkpoint before it is stopped.
	MaxWaiting = 30 * 24 * time.Hour
)

// ReasonTimeCap is the stop reason when a scan reaches MaxRunning.
const ReasonTimeCap = "Time cap reached: 48 hours of running."

// ReasonNoAnswer is the stop reason when a checkpoint waited MaxWaiting.
const ReasonNoAnswer = "No answer for 30 days."

var (
	// errStopRequested ends the current probe; the scan goes on to the stop step.
	errStopRequested = errors.New("stop requested")
	// errSuperseded means another worker took the step over, or the scan row is gone: write nothing more.
	errSuperseded = errors.New("step taken over by another worker")
)

// Beat is what a heartbeat reads back from the scan row.
type Beat struct {
	StopRequested bool
	RunningMs     int64
}

// stepRun is the step in flight, carried in the handler's context.
type stepRun struct {
	scan    uuid.UUID
	seq     int
	attempt int
	kind    string
	mark    time.Time
	turns   int
	// cost is the hosted scan's price table and cap (nil otherwise); spent is its running cost.
	cost  *scanCost
	spent float64
	// events counts the record's events once the step opened it.
	events func() int
}

type stepKey struct{}

func withStep(ctx context.Context, run *stepRun) context.Context {
	return context.WithValue(ctx, stepKey{}, run)
}

func stepOf(ctx context.Context) *stepRun {
	run, _ := ctx.Value(stepKey{}).(*stepRun)
	return run
}

// beat adds the time since the last beat to the scan's running time and reads the stop flag.
func (r *Runner) beat(ctx context.Context, run *stepRun) (Beat, error) {
	now := r.Now()
	elapsed := now.Sub(run.mark)
	run.mark = now
	b, err := r.Store.Beat(ctx, run.scan, run.seq, run.attempt, elapsed)
	if errors.Is(err, ErrStale) {
		return b, errSuperseded
	}
	return b, err
}

// shouldStop says whether the step must end now, asking for a stop when the time cap is reached.
func (r *Runner) shouldStop(ctx context.Context, run *stepRun, b Beat) (bool, error) {
	if run.kind == StepStop {
		return false, nil
	}
	if b.RunningMs >= MaxRunning.Milliseconds() && !b.StopRequested {
		if err := r.Store.RequestStop(ctx, run.scan, ReasonTimeCap); err != nil {
			return false, err
		}
		return true, nil
	}
	return b.StopRequested, nil
}

// turnDone runs after each model turn, before the exchange is written. errSuperseded means write
// nothing; errStopRequested means write the exchange and end the probe.
func (r *Runner) turnDone(ctx context.Context, u model.Usage) error {
	run := stepOf(ctx)
	if run == nil {
		return nil
	}
	run.turns++
	b, err := r.beat(ctx, run)
	if errors.Is(err, errSuperseded) {
		return err
	}
	if err != nil {
		// A missed heartbeat is not worth failing the scan over.
		r.Log.WithError(err).WithField("scan_id", run.scan).Warn("heartbeat failed")
		return nil
	}
	if err := r.Store.AddTokens(ctx, run.scan, u.InputTokens, u.OutputTokens); err != nil {
		r.Log.WithError(err).WithField("scan_id", run.scan).Warn("could not add the turn's tokens")
	}
	stop, err := r.shouldStop(ctx, run, b)
	if err != nil {
		r.Log.WithError(err).WithField("scan_id", run.scan).Warn("could not record the time cap")
	}
	if stop {
		return errStopRequested
	}
	return r.chargeTurn(ctx, run, u)
}

// stop is the stop step: wrap up the findings so far and end the scan stopped.
func (r *Runner) stop(ctx context.Context, sc *Scan, log logrus.FieldLogger) error {
	if r.WrapUp != nil {
		if err := r.WrapUp(ctx, sc, log); err != nil {
			return err
		}
	}
	reason := ""
	if sc.StopReason != nil {
		reason = *sc.StopReason
	}
	log.WithField("stop_reason", reason).Info("scan stopped")
	return r.appendIfRecorded(ctx, sc, "scan.stopped", map[string]any{"status": StatusStopped, "reason": reason})
}
