package scan

import (
	"context"
	"fmt"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
)

// CostReserve is the share of the cap that must remain for a probe to start.
const CostReserve = 0.10

// PriceTable is what an endpoint charges in USD per million tokens, as frozen at the scan's start.
type PriceTable struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheWrite float64 `json:"cache_write"`
	CacheRead  float64 `json:"cache_read"`
}

// Cost is what one model turn costs; cached tokens are part of InputTokens.
func (p PriceTable) Cost(u model.Usage) float64 {
	uncached := max(u.InputTokens-u.CacheWriteTokens-u.CacheReadTokens, 0)
	return (float64(uncached)*p.Input + float64(u.OutputTokens)*p.Output +
		float64(u.CacheWriteTokens)*p.CacheWrite + float64(u.CacheReadTokens)*p.CacheRead) / 1e6
}

// scanCost is a hosted scan's price table and cap.
type scanCost struct {
	prices PriceTable
	cap    float64
}

// costOf reads the price table and cap the scan froze at start; nil when it has none (Ollama).
func costOf(sc *Scan) *scanCost {
	limit, ok := sc.Endpoint["maxCostPerScanUsd"].(float64)
	table, okTable := sc.Endpoint["priceTable"].(map[string]any)
	if !ok || !okTable || limit <= 0 {
		return nil
	}
	num := func(k string) float64 { v, _ := table[k].(float64); return v }
	return &scanCost{cap: limit, prices: PriceTable{Input: num("input"), Output: num("output"), CacheWrite: num("cache_write"), CacheRead: num("cache_read")}}
}

// ReasonCostCap is the stop reason when a hosted scan reaches its cost cap.
func ReasonCostCap(capUSD float64) string {
	return fmt.Sprintf("Cost cap reached ($%.2f).", capUSD)
}

// chargeTurn adds a model turn's cost to the scan and asks for a stop at the cap. The stop step
// itself is never stopped again.
func (r *Runner) chargeTurn(ctx context.Context, run *stepRun, u model.Usage) error {
	if run.cost == nil {
		return nil
	}
	total, err := r.Store.AddCost(ctx, run.scan, run.cost.prices.Cost(u))
	if err != nil {
		r.Log.WithError(err).WithField("scan_id", run.scan).Warn("could not add the turn's cost")
		return nil
	}
	run.spent = total
	if total < run.cost.cap || run.kind == StepStop {
		return nil
	}
	if err := r.Store.RequestStop(ctx, run.scan, ReasonCostCap(run.cost.cap)); err != nil {
		r.Log.WithError(err).WithField("scan_id", run.scan).Warn("could not record the cost cap")
	}
	r.Log.WithFields(map[string]any{"scan_id": run.scan, "cost_usd": total}).Info("cost cap reached")
	return errStopRequested
}

// beforeProbe lets a probe start only while the reserve remains; in the stop step, only under the cap.
func (r *Runner) beforeProbe(ctx context.Context) error {
	run := stepOf(ctx)
	if run == nil || run.cost == nil {
		return nil
	}
	if run.kind == StepStop {
		if run.spent >= run.cost.cap {
			return pipeline.ErrSkipProbe
		}
		return nil
	}
	if run.cost.cap-run.spent >= CostReserve*run.cost.cap {
		return nil
	}
	if err := r.Store.RequestStop(ctx, run.scan, ReasonCostCap(run.cost.cap)); err != nil {
		return err
	}
	r.Log.WithFields(map[string]any{"scan_id": run.scan, "cost_usd": run.spent}).Info("cost reserve reached; no probe starts")
	return fmt.Errorf("%w: %w", pipeline.ErrStopped, errStopRequested)
}
