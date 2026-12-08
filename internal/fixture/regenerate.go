package fixture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// Records lists the committed fixture records, by folder name under testdata/records.
var Records = []string{"companion"}

// local calls the tools server in process, without a socket.
type local struct{ srv *tools.Server }

func (l local) Call(ctx context.Context, tool string, input json.RawMessage) tools.Response {
	return l.srv.Call(ctx, tools.Request{Tool: tool, Input: input, MaxBytes: 64 << 10})
}

// clock moves one second per reading, so a regenerated record is byte for byte the same.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Second)
	return c.t
}

// treeSHA256 hashes every file's path and bytes, in path order.
func treeSHA256(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	fsys := root.FS()
	var paths []string
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			paths = append(paths, p)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, rel := range paths {
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", rel, len(b))
		_, _ = h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Regenerate writes the fixture record name into recordsDir, scanning the fixture app in appDir.
func Regenerate(ctx context.Context, appDir, recordsDir, name string) error {
	if name != "companion" {
		return fmt.Errorf("unknown fixture record %q", name)
	}
	return Write(ctx, appDir, filepath.Join(recordsDir, name), 0, nil)
}

// errStop ends the scripted scan at its stop checkpoint.
var errStop = errors.New("stopped at a checkpoint")

// Write scans the fixture app into a record in dir. With stopAt above zero the person stops the
// scan at that checkpoint instead of answering it, as the runner's stop step does. skipped is the
// engine's Skipped.
func Write(ctx context.Context, appDir, dir string, stopAt int, skipped func(string, int) (bool, error)) error {
	tree, err := treeSHA256(appDir)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	fake := &model.Fake{Replies: Script}
	clk := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	header := map[string]any{
		"scanId": "00000000-0000-4000-8000-000000000529", "mode": "companion",
		"sourceState": map[string]any{"fixture": "testdata/fixture-app", "treeSha256": tree},
		"endpoint":    fake.Settings(), "prompts": pipeline.DefaultPrompts().Hashes(),
		"configuration": pipeline.Configuration(),
	}
	w, err := record.Create(dir, header, clk.now)
	if err != nil {
		return err
	}
	log := logrus.New()
	log.SetOutput(io.Discard)
	e := &pipeline.Engine{
		Endpoint: fake, Tools: Tools{Next: local{&tools.Server{Root: appDir}}},
		Record: writer{w}, Now: clk.now, Log: log, Skipped: skipped,
	}
	d := &Driver{}
	n := 0
	st := &pipeline.State{}
	err = pipeline.Drive(ctx, e, st, "companion", func(v pipeline.View) (pipeline.Answer, error) {
		n++
		if n == stopAt {
			return pipeline.Answer{}, errStop
		}
		return pipeline.Answer{CheckpointID: fmt.Sprintf("fixture-checkpoint-%d", n), Decision: d.Decide(v), DecidedBy: "fixture-driver", DecisionMs: 1000}, nil
	})
	if !errors.Is(err, errStop) {
		return err
	}
	if err := e.WrapUp(ctx, st); err != nil {
		return err
	}
	_, err = w.Append("scan.stopped", map[string]any{"status": "stopped", "reason": "Stopped by a user."})
	return err
}

type writer struct{ w *record.Writer }

func (w writer) Append(t string, data any) error {
	_, err := w.w.Append(t, data)
	return err
}
