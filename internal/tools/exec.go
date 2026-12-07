package tools

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

type runResult struct {
	stdout   string
	stderr   string
	status   int
	capped   bool
	timedOut bool
}

// cappedWriter keeps at most limit bytes and kills the process once more arrive.
type cappedWriter struct {
	buf    bytes.Buffer
	limit  int
	capped bool
	kill   func()
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	room := w.limit - w.buf.Len()
	if len(p) > room {
		w.buf.Write(p[:max(room, 0)])
		if !w.capped {
			w.capped = true
			w.kill()
		}
		return len(p), nil
	}
	return w.buf.Write(p)
}

// run starts argv with an empty environment (plus env), in its own process group,
// and kills the group on timeout or when stdout passes maxStdout.
func run(ctx context.Context, argv []string, env []string, dir string, maxStdout int, timeout time.Duration) (runResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // argv[0] is a configured tool binary; model input only fills flag values, with no shell
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	killGroup := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	stdout := &cappedWriter{limit: maxStdout, kill: killGroup}
	stderr := &cappedWriter{limit: 64 << 10, kill: func() {}}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return runResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	timedOut := false
	select {
	case err = <-done:
	case <-ctx.Done():
		timedOut = true
		killGroup()
		err = <-done
	}
	res := runResult{stdout: stdout.buf.String(), stderr: stderr.buf.String(), capped: stdout.capped, timedOut: timedOut}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.status = exitErr.ExitCode()
	case errors.Is(err, io.ErrClosedPipe):
	default:
		return res, err
	}
	return res, nil
}
