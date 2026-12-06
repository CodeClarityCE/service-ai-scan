// Command service-ai-scan runs AI scans. With no argument it is the worker; with
// "tools-server" it serves the read-only tools from the no-network tools container.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/CodeClarityCE/utility-boilerplates"
	"github.com/sirupsen/logrus"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/queue"
	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
	"github.com/CodeClarityCE/service-ai-scan/internal/source"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	if len(os.Args) > 1 && os.Args[1] == "tools-server" {
		err = runToolsServer(ctx)
	} else {
		err = runWorker(ctx)
	}
	if err != nil {
		logrus.WithError(err).Fatal("service-ai-scan stopped")
	}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return n, nil
}

// Paths inside the image.
const (
	toolsDir  = "/opt/ai-scan"
	pinsFile  = toolsDir + "/pins.json"
	rulesDir  = toolsDir + "/rules"
	ripgrep   = toolsDir + "/bin/rg"
	semgrep   = toolsDir + "/semgrep/osemgrep"
	defSocket = "/run/ai-scan-tools/tools.sock"
)

func runToolsServer(ctx context.Context) error {
	logrus.SetFormatter(&logrus.JSONFormatter{})
	sock := env("AI_SCAN_TOOLS_SOCKET", defSocket)
	srv := &tools.Server{
		Root:    source.Root(env("AI_SCAN_SCRATCH_DIR", "/scratch")),
		Ripgrep: env("AI_SCAN_RIPGREP", ripgrep),
		Semgrep: env("AI_SCAN_SEMGREP", semgrep),
		Rules:   env("AI_SCAN_SEMGREP_RULES", rulesDir),
	}
	_ = os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	// The worker runs as the same user, so the socket needs no wider access.
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	logrus.Info("tools server listening")
	return srv.Serve(ctx, l)
}

func endpointFromEnv() (model.Endpoint, model.Checker, error) {
	switch kind := env("AI_SCAN_ENDPOINT", "fake"); kind {
	case "fake":
		f := &model.Fake{Replies: model.ListThenFinish}
		return f, f, nil
	case "ollama":
		ctxLen, err := envInt("AI_SCAN_OLLAMA_CONTEXT_LENGTH", model.MinContextLength)
		if err != nil {
			return nil, nil, err
		}
		o := &model.Ollama{BaseURL: os.Getenv("AI_SCAN_OLLAMA_BASE_URL"), Model: os.Getenv("AI_SCAN_OLLAMA_MODEL"), ContextLength: ctxLen}
		if o.BaseURL == "" || o.Model == "" {
			return nil, nil, errors.New("AI_SCAN_OLLAMA_BASE_URL and AI_SCAN_OLLAMA_MODEL are required for the ollama endpoint")
		}
		return o, o, nil
	default:
		return nil, nil, fmt.Errorf("AI_SCAN_ENDPOINT %q is not supported; use ollama or fake", kind)
	}
}

// header holds what every record pins besides the scan: version, tool pins and configuration.
func header(cfg map[string]any) map[string]any {
	h := map[string]any{"configuration": cfg}
	if b, err := os.ReadFile("config.json"); err == nil {
		var c struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &c) == nil {
			h["service"] = map[string]string{"name": "service-ai-scan", "version": c.Version}
		}
	}
	if b, err := os.ReadFile(pinsFile); err == nil {
		var pins map[string]any
		if json.Unmarshal(b, &pins) == nil {
			h["tools"] = pins
		}
	}
	return h
}

// waitForTools blocks until the tools container answers, so a worker never takes steps without it.
func waitForTools(ctx context.Context, c *tools.Client, log logrus.FieldLogger) error {
	for {
		r := c.Call(ctx, tools.ListDirectory, json.RawMessage(`{"path":"."}`))
		if !tools.IsUnavailable(r) {
			return nil
		}
		log.Info("waiting for the tools container")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func runWorker(ctx context.Context) error {
	replicas, err := envInt("AI_SCAN_REPLICAS", 1)
	if err != nil {
		return err
	}
	maxTurns, err := envInt("AI_SCAN_MAX_TOOL_TURNS", 25)
	if err != nil {
		return err
	}
	endpoint, checker, err := endpointFromEnv()
	if err != nil {
		return err
	}
	base, err := boilerplates.CreateServiceBaseWithName("service-ai-scan")
	if err != nil {
		return err
	}
	defer func() { _ = base.Close() }()
	log := base.Logger.WithField("service", "service-ai-scan")

	const toolResultMaxBytes = 64 << 10
	toolsClient := &tools.Client{Socket: env("AI_SCAN_TOOLS_SOCKET", defSocket), MaxBytes: toolResultMaxBytes}
	if err := waitForTools(ctx, toolsClient, log); err != nil {
		return err
	}
	broker := &queue.Broker{URL: base.ConfigSvc.AMQP.URL, Log: log}
	defer broker.Close()
	store := &scan.DBStore{DB: base.DB.CodeClarity, Now: time.Now}
	runner := &scan.Runner{
		Store: store, Endpoint: endpoint, Tools: toolsClient,
		RecordsDir:   env("AI_SCAN_RECORDS_DIR", "/records"),
		ScratchDir:   env("AI_SCAN_SCRATCH_DIR", "/scratch"),
		DownloadPath: env("DOWNLOAD_PATH", "/private"),
		Publish:      broker.Publish, Log: log, Now: time.Now,
		Header: header(map[string]any{
			"maxToolTurnsPerProbe": maxTurns, "toolResultMaxBytes": toolResultMaxBytes,
			"maxRunningHours": int(scan.MaxRunning.Hours()), "heartbeatStaleMinutes": int(scan.StaleAfter.Minutes()),
		}),
		MaxToolTurns: maxTurns, ToolResultMaxBytes: toolResultMaxBytes,
	}
	admitter := &scan.Admitter{
		Store: store, Checker: checker, Publish: broker.Publish, Log: log,
		Replicas: replicas, Consumers: broker.Consumers, CheckEvery: 10 * time.Minute, Now: time.Now,
	}
	go admitter.Run(ctx, 5*time.Second)
	reaper := &scan.Reaper{Store: store, RecordsDir: runner.RecordsDir, Log: log}
	go reaper.Run(ctx, time.Minute)
	heartbeats := &scan.HeartbeatReaper{Store: store, Publish: broker.Publish, Log: log, Now: time.Now}
	go heartbeats.Run(ctx, 30*time.Second)
	log.WithField("replicas", replicas).Info("worker started")
	queue.Consume(ctx, base.ConfigSvc.AMQP.URL, log, runner.Handle)
	return nil
}
