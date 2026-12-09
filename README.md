# service-ai-scan

Runs AI scans (preview) for CodeClarity: a model reads a project's source through
read-only tools and reports suspected flaws. The API queues a scan; this service
admits it, copies the source of a finished analysis, and runs it one step at a time
over the `ai_scan_steps` queue.

One image, two containers per replica pair:

- the worker (`service-ai-scan`): talks to Postgres, RabbitMQ and the model endpoint,
  and writes the scan record;
- the tools container (`service-ai-scan tools-server`): no network, no secrets, the
  scan's source mounted read-only; it runs `read_file`, `list_directory`, ripgrep and
  Semgrep for the worker over a Unix socket.

A step checks that its scan row still exists before each write and ends quietly once
it is gone. Records sit at `<records>/<organization>/<scan>/`; every minute the reaper
removes the folders of scans whose row was deleted with their project or organization,
and deletes the record and source archive of scans that ended more than
`AI_SCAN_RECORD_RETENTION_DAYS` ago, setting `record_deleted_at` (rows, findings and
reviews stay). The cutoff is worked out on every run, so a lowered value applies to
existing records.

The API has no access to the records volume. To download a record it calls the
worker's record server (`GET /records/<organization>/<scan>` on
`AI_SCAN_RECORDS_ADDR`, internal network only) with a token that is valid for one
scan for at most 5 minutes: `<unix expiry>.<hex HMAC-SHA256>` over
`<organization>.<scan>.<unix expiry>`, keyed by HMAC-SHA256 of
`codeclarity ai-scan record download v1` under `SECRETS_ENCRYPTION_KEY`. The answer
is a `.tar.zst` of the record and `source.tar.gz`. Without the key the server stays off.

Logs carry ids, step, token counts, timings and outcomes only; an endpoint's error
message is cut to its status and first 200 characters (`model.ErrorDetail`).

## Settings

| Variable                        | Default                             | Meaning                                                              |
| ------------------------------- | ----------------------------------- | -------------------------------------------------------------------- |
| `AI_SCAN_ENDPOINT`              |                                     | Unset: each scan runs on its organization endpoint. `fake`: scripted |
| `AI_SCAN_ALLOWED_PRIVATE_HOSTS` |                                     | Endpoint hosts allowed on private addresses, comma-separated         |
| `AI_SCAN_REPLICAS`              | `1`                                 | Scans at once; capped by the workers listening, warns if unequal     |
| `AI_SCAN_RECORDS_DIR`           | `/records`                          | Scan records and source archives                                     |
| `AI_SCAN_SCRATCH_DIR`           | `/scratch`                          | This pair's unpacked source                                          |
| `AI_SCAN_TOOLS_SOCKET`          | `/run/ai-scan-tools/tools.sock`     | The tools socket                                                     |
| `AI_SCAN_RECORD_RETENTION_DAYS` | `90`                                | Days a record is kept after its scan ends                            |
| `AI_SCAN_RECORDS_ADDR`          | `:8090`                             | Where the record server listens for the API                          |
| `SECRETS_ENCRYPTION_KEY`        |                                     | 64 hex characters, shared with the API; signs downloads              |
| `DOWNLOAD_PATH`                 | `/private`                          | Analysis checkouts, mounted read-only                                |
| `AI_SCAN_EDGE_RULES`            | `/opt/ai-scan/edge-rules/edge.yaml` | Semgrep rules of the harness's edge scan (tools container)           |

## Endpoints

Each organization adds its model endpoints in organization settings (`ai_scan_endpoint` rows,
managed through the API). A scan freezes its endpoint's settings into `ai_scan.endpoint` when it
starts, so edits apply to new scans only, and the record header pins them with the sampling
settings fixed in code.

- Preflight: on start and every 10 minutes the service checks every endpoint not removed, and
  stores `status` (`ok` or `failing`), `status_error` and `checked_at` on the row. For Ollama it
  calls `/api/version`, `/api/tags` (the tag must exist) and `/api/show` (`num_ctx` of at least
  131072 and of the configured context length). The API's Verify and Test connection run the same
  checks.
- Admission: a queued scan starts only when its endpoint passed a check in the last minute; the
  admitter checks it again first otherwise. Scans on a failing endpoint stay queued.
- Capacity: the oldest queued scan whose endpoint has room starts first, so a scan on a free
  endpoint passes older ones on a full endpoint. Ollama endpoints share capacity per normalized
  base URL across organizations, at the smallest `max_concurrent_scans` among their rows; other
  kinds count per endpoint row. Running scans count; scans waiting at a checkpoint do not, and an
  answered checkpoint queues its scan again until a slot is free.
- Consent: a new scan on a hosted endpoint starts only under the endpoint's latest consent, given
  for its model and base URL, not withdrawn, at the current text version (`ConsentTextVersion`,
  kept in step with the API's `CONSENT_TEXT_VERSION`); the scan pins that consent at admission.
- Private hosts: every connection to an endpoint checks the resolved address and refuses private,
  loopback and link-local destinations (cloud metadata included) unless the URL's host is listed in
  `AI_SCAN_ALLOWED_PRIVATE_HOSTS`. Proxies and redirects are not followed.
- With `AI_SCAN_ENDPOINT=fake` every scan runs on the scripted endpoint and every endpoint row
  counts as ready; tests and CI use it. The dev stack runs on organization endpoint rows.

## Companion pipeline

The steps of a companion scan, each one message on `ai_scan_steps`; the pipeline state
sits in `ai_scan.pipeline` and is copied into the slice, hypothesis and finding rows
after each step.

1. `recon`: one probe (35 turns) reports slices and an inventory. The harness runs its
   edge scan (`rules/edge.yaml`) first and asks for an edge slice for every listener
   file; it keeps at most 30 non-edge slices, adds an edge slice for a listener still
   uncovered, and lists coverage gaps. Then the recon checkpoint.
2. `triage`: one probe per kept slice (25 turns) proposes hypotheses from the attack
   focus catalog, with the model's overlaps (`~`). The triage checkpoint suggests accepting
   the pick (10 at most, best per edge slice first, no two overlapping) and rejecting what
   looks like the same issue as a picked one. An answer with `"exact": true` investigates
   only the accepted and added hypotheses; without it the scan fills the free places.
3. `pass`: each picked hypothesis is probed 6 to 12 times; findings get `F<n>` ids,
   and a new one is checked by the verifier (`verify`), which adds advice to one it
   confirms: who can attack, the impact, a fix and a test. The queue runs without a
   question until the stop rules end each hypothesis. A person can skip one through the
   API (`skipped_on` on its row): the service reads it before a hypothesis starts and
   after each pass, and ends it as `user-skipped`.
4. `merge` and `citations`: findings at the same place merge, then each citation is
   checked against the source. A quote found within 10 lines of its cited lines gets the
   right line numbers; any other mismatch is flagged. The findings checkpoint follows.

Each finding row's `verdict` is `accepted`, `refuted` or null (no verdict), and its
`detail` holds the explanation, source to sink, citations, verifier, advice and overlaps in the
shape the API reads (`testdata/finding-rows.json` is the fixture scan's rows). An answer
at the findings checkpoint sets the review: accept Confirmed, reject False positive,
with a `checkpoint` row in `ai_scan_finding_review` by the person who answered.

Every probe offers only the report tool on its last turn, and reports early once its
input reaches 96K tokens. A report the model cannot shape is retried once; a summary
still too long (120 characters, 25 words for a verdict) is cut and marked
`summaryFallback` (`summary-fallback` on the probe). Recon still missing a listener's edge
slice gets one from the harness (`edge-fallback`); an edge slice's triage still missing a
likelihood for some focus goes on without it (`focus-fallback`). The record holds every
model exchange, tool call and answer.

At a checkpoint the scan waits (`waiting_for_user`) with a row in
`ai_scan_checkpoint`. The API checks and stores the answer (with a `suggested` or `typed`
mark for each decided item, added entry `add:<i>` and note `guidance:<i>`), then
queues the scan with the `apply` step next; admission resumes it when its endpoint has room:

```sh
curl -X POST "https://localhost/api/org/$ORG/projects/$PROJECT/ai_scans/$SCAN/checkpoints/$CHECKPOINT/answer" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"decision":{"kind":"triage","exact":true,"accept":["H1"],"marks":{"H1":"suggested"}},"decision_ms":4200,"why_count":1}'
```

## Unattended mode

The mode is chosen at start. An unattended scan runs the same steps and stores the same
checkpoint rows, but the service answers each one itself with the pass decision and
the scan never waits: no slice edits, no hypothesis accepted or rejected (the pick
rules choose) and no finding reviewed. No suggestion is applied. The rows have no
`answeredById`, and the record's answers say `"decidedBy": "service"`.

## Replay and fixtures

`service-ai-scan replay <record>` runs the pipeline again on a record's model
responses, tool results and answers, and fails when it produces different events. It
also fails when a prompt or tool schema changed since the record was made; pass
`--allow-prompt-drift` to replay anyway. An abandoned step's cut-off attempt is skipped
(its `step.abandoned` says where it began), and a scan stopped at a checkpoint replays up
to it and then its wrap-up. Records of a failure, of a probe cut short by a stop or the
cost cap, or of a stop between steps are refused or fail to match.

`make fixtures` regenerates `testdata/records/` by scanning `testdata/fixture-app`
with a scripted model; run it after an intended prompt or pipeline change, and commit
the result. The tests replay every fixture record.

## Recovery, stop and caps

- After each model turn a step writes `heartbeat_at` and adds its time to `running_ms`.
  Every 30 seconds the heartbeat reaper republishes the step of a running scan whose heartbeat
  is older than 10 minutes. The cut-off step reruns from its start; its partial events
  stay in the record, followed by a `step.abandoned` event.
- A step message is claimed before it runs (`step_attempt`). A duplicate is dropped
  while the claim's heartbeat is fresh, and a worker whose claim was taken over, or
  whose scan row was deleted, stops without writing more.
- Stop: the API sets `stop_requested` on a running scan; the worker ends the current
  probe after its model turn, then runs the `stop` step (merge and citation check on
  the findings so far) and ends the scan `stopped`. A scan waiting at a checkpoint gets
  the `stop` step at once from the API.
- A scan stops with "Time cap reached: 48 hours of running." once `running_ms` reaches
  48 hours. Waiting at a checkpoint does not count.
- A checkpoint that starts waiting sends its scan's starter an in-app notification
  (`ai_scan_checkpoint`), in the same transaction. The API deletes it with the answer;
  when the scan ends unanswered, its checkpoint becomes `unanswered` and the notification
  goes too.
- The heartbeat reaper gives the `stop` step to a scan whose checkpoint has waited 30 days,
  with the reason "No answer for 30 days."; the API tells the starter when the scan ends.
- After each step the scan row's `progress` holds the progress line: stage, probes done,
  elapsed, running and driver time, and, once the pipeline reports them, the slices triaged
  and the current one, the hypotheses found and left, current pass and the estimate (median
  probe time times the probes left). Tokens and the time of the last model response are
  updated after every model turn.

## Tests

```sh
go test ./...
```

Store tests use a throwaway Postgres database (`PG_DB_*`), and the queue test a
RabbitMQ (`AMQP_*`); locally they skip when those are unreachable.

## Licence

AGPL-3.0.
