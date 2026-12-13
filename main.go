// Command service-ai-scan runs AI scans. With no argument it is the worker; with
// "tools-server" it serves the read-only tools from the no-network tools container.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/CodeClarityCE/utility-boilerplates"
	"github.com/sirupsen/logrus"

	"github.com/CodeClarityCE/service-ai-scan/internal/fixture"
	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/netguard"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/queue"
	"github.com/CodeClarityCE/service-ai-scan/internal/records"
	"github.com/CodeClarityCE/service-ai-scan/internal/replay"
	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
	"github.com/CodeClarityCE/service-ai-scan/internal/secretkey"
	"github.com/CodeClarityCE/service-ai-scan/internal/source"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "tools-server":
		err = runToolsServer(ctx)
	case len(os.Args) > 1 && os.Args[1] == "replay":
		os.Exit(runReplay(ctx, os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "regenerate-fixtures":
		err = regenerateFixtures(ctx)
	default:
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

// scratchDir is where the tools container and the worker share the scan's source.
func scratchDir() string { return env("AI_SCAN_SCRATCH_DIR", "/scratch") }

// Paths inside the image.
const (
	toolsDir  = "/opt/ai-scan"
	pinsFile  = toolsDir + "/pins.json"
	rulesDir  = toolsDir + "/rules"
	edgeRules = toolsDir + "/edge-rules/edge.yaml"
	ripgrep   = toolsDir + "/bin/rg"
	semgrep   = toolsDir + "/semgrep/osemgrep"
	defSocket = "/run/ai-scan-tools/tools.sock"
)

func runToolsServer(ctx context.Context) error {
	logrus.SetFormatter(&logrus.JSONFormatter{})
	sock := env("AI_SCAN_TOOLS_SOCKET", defSocket)
	srv := &tools.Server{
		Root:      source.Root(scratchDir()),
		Ripgrep:   env("AI_SCAN_RIPGREP", ripgrep),
		Semgrep:   env("AI_SCAN_SEMGREP", semgrep),
		Rules:     env("AI_SCAN_SEMGREP_RULES", rulesDir),
		EdgeRules: env("AI_SCAN_EDGE_RULES", edgeRules),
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

// fakeEndpoint returns the scripted endpoint when AI_SCAN_ENDPOINT=fake (tests and CI);
// otherwise each scan runs on the organization endpoint it was started on.
func fakeEndpoint() (*model.Fake, error) {
	switch kind := env("AI_SCAN_ENDPOINT", ""); kind {
	case "fake":
		return &model.Fake{Replies: model.ListThenFinish}, nil
	case "":
		return nil, nil
	default:
		return nil, fmt.Errorf("AI_SCAN_ENDPOINT %q is not supported; leave it unset, or use fake", kind)
	}
}

// header holds what every record pins besides the scan: version, tool pins, prompts and configuration.
func header(cfg map[string]any) map[string]any {
	cfg["pipeline"] = pipeline.Configuration()
	h := map[string]any{"configuration": cfg, "prompts": pipeline.DefaultPrompts().Hashes()}
	if b, err := os.ReadFile("config.json"); err == nil {
		var c struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &c) == nil {
			h["service"] = map[string]string{"name": "service-ai-scan", "version": c.Version}
		}
	}
	if b, err := os.ReadFile(edgeRules); err == nil {
		sum := sha256.Sum256(b)
		h["edgeRulesSha256"] = hex.EncodeToString(sum[:])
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
	fake, err := fakeEndpoint()
	if err != nil {
		return err
	}
	policy := netguard.Policy{AllowedPrivateHosts: netguard.ParseHosts(os.Getenv("AI_SCAN_ALLOWED_PRIVATE_HOSTS")), Timeout: 60 * time.Second}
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
	// Without the secrets key, hosted endpoints fail and record downloads are off; Ollama is unaffected.
	secrets, err := secretkey.Load(os.Getenv)
	if err != nil {
		log.WithError(err).Warn("hosted endpoint keys cannot be decrypted and record downloads are off")
	}
	endpointKey := store.EndpointKey(secrets)
	runner := &scan.Runner{
		Store: store, EndpointFor: scan.EndpointFor(policy, endpointKey), Tools: toolsClient,
		RecordsDir:   env("AI_SCAN_RECORDS_DIR", "/records"),
		ScratchDir:   scratchDir(),
		DownloadPath: env("DOWNLOAD_PATH", "/private"),
		Publish:      broker.Publish, Log: log, Now: time.Now,
		Header: header(map[string]any{
			"toolResultMaxBytes": toolResultMaxBytes,
			"maxRunningHours":    int(scan.MaxRunning.Hours()), "heartbeatStaleMinutes": int(scan.StaleAfter.Minutes()),
		}),
		PipelineProgress: scan.PipelineCounts,
	}
	preflight := &scan.Preflight{Store: store, Check: scan.EndpointCheck(policy, endpointKey), Log: log, Now: time.Now, RecheckAfter: time.Minute}
	admitter := &scan.Admitter{
		Store: store, Endpoints: store, Preflight: preflight, Publish: broker.Publish, Log: log,
		Replicas: replicas, Consumers: broker.Consumers, Now: time.Now,
	}
	if fake != nil {
		// Every scan runs on the scripted endpoint, and endpoint rows count as ready.
		runner.Endpoint = fake
		preflight.Check = func(context.Context, scan.EndpointRow) error { return nil }
		admitter.Endpoints = nil
	}
	go preflight.Run(ctx, 10*time.Minute)
	go admitter.Run(ctx, 5*time.Second)
	retentionDays := scan.RetentionDays(os.Getenv("AI_SCAN_RECORD_RETENTION_DAYS"), log)
	reaper := &scan.Reaper{
		Store: store, RecordsDir: runner.RecordsDir, Log: log,
		Retention: time.Duration(retentionDays) * 24 * time.Hour, Now: time.Now,
	}
	go reaper.Run(ctx, time.Minute)
	serveRecords(ctx, store, runner.RecordsDir, secrets, log)
	heartbeats := &scan.HeartbeatReaper{Store: store, Publish: broker.Publish, Log: log, Now: time.Now}
	go heartbeats.Run(ctx, 30*time.Second)
	log.WithField("replicas", replicas).Info("worker started")
	queue.Consume(ctx, base.ConfigSvc.AMQP.URL, log, runner.Handle)
	return nil
}

// serveRecords streams records to the API on the internal network; with no secrets key it stays off.
func serveRecords(ctx context.Context, store records.Scans, dir string, key []byte, log logrus.FieldLogger) {
	if key == nil {
		return
	}
	srv := &http.Server{
		Addr:              env("AI_SCAN_RECORDS_ADDR", ":8090"),
		Handler:           &records.Server{Store: store, RecordsDir: dir, Key: key, Log: log, Now: time.Now},
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Error("record server stopped")
		}
	}()
}

// runReplay replays one scan record and prints what it fed back; the exit code says whether it matched.
func runReplay(ctx context.Context, args []string) int {
	allow, dir := false, ""
	for _, a := range args {
		if a == "--allow-prompt-drift" {
			allow = true
		} else {
			dir = a
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "usage: service-ai-scan replay <record folder> [--allow-prompt-drift]")
		return 2
	}
	rep, err := replay.Run(ctx, dir, allow)
	fmt.Printf("replayed %d model exchanges, %d tool calls and %d checkpoints\n", rep.Exchanges, rep.ToolCalls, rep.Checkpoints)
	for _, d := range rep.Drift {
		fmt.Println("prompt drift: " + d)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "replay failed: "+err.Error())
		return 1
	}
	fmt.Println("the replay matches the record")
	return 0
}

// regenerateFixtures rewrites the committed fixture records from the scripted scan; run it from the
// service folder after an intended change to the pipeline or its prompts.
func regenerateFixtures(ctx context.Context) error {
	for _, name := range fixture.Records {
		if err := fixture.Regenerate(ctx, "testdata/fixture-app", "testdata/records", name); err != nil {
			return err
		}
		fmt.Println("wrote testdata/records/" + name)
	}
	return nil
}
