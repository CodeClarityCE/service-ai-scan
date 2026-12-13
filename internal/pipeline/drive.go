package pipeline

import (
	"context"
	"fmt"
)

// Drive runs a whole scan in one process from its first step, answering each checkpoint with
// decide. The fixture records and replay use it; the service runs steps one message at a time.
func Drive(ctx context.Context, e *Engine, st *State, mode string, decide func(View) (Answer, error)) error {
	step := Start(st, mode)
	var answer *Answer
	for {
		out, err := e.Run(ctx, st, step, answer)
		if err != nil {
			return fmt.Errorf("%s step: %w", step.Kind, err)
		}
		answer = nil
		switch {
		case out.Done:
			return nil
		case out.Wait != nil:
			a, err := decide(*out.Wait)
			if err != nil {
				return err
			}
			a.View = *out.Wait
			answer = &a
			step = Step{Kind: StepApply, CheckpointID: a.CheckpointID}
		default:
			step = *out.Next
		}
	}
}
