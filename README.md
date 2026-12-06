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
removes the folders of scans whose row was deleted with their project or organization.

## Settings

| Variable                        | Default                         | Meaning                                                     |
| ------------------------------- | ------------------------------- | ----------------------------------------------------------- |
| `AI_SCAN_ENDPOINT`              | `fake`                          | `ollama`, or `fake` (scripted, for tests and the dev stack) |
| `AI_SCAN_OLLAMA_BASE_URL`       |                                 | Ollama URL, for `ollama`                                    |
| `AI_SCAN_OLLAMA_MODEL`          |                                 | Model tag, for `ollama`; it must set `num_ctx`              |
| `AI_SCAN_OLLAMA_CONTEXT_LENGTH` | `131072`                        | At least 131072                                             |
| `AI_SCAN_REPLICAS`              | `1`                             | Scans that run at once; capped by the workers listening     |
| `AI_SCAN_MAX_TOOL_TURNS`        | `25`                            | Model turns per probe                                       |
| `AI_SCAN_RECORDS_DIR`           | `/records`                      | Scan records and source archives                            |
| `AI_SCAN_SCRATCH_DIR`           | `/scratch`                      | This pair's unpacked source                                 |
| `AI_SCAN_TOOLS_SOCKET`          | `/run/ai-scan-tools/tools.sock` | The tools socket                                            |
| `DOWNLOAD_PATH`                 | `/private`                      | Analysis checkouts, mounted read-only                       |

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
- After each step the scan row's `progress` holds the progress line: stage, probes done,
  elapsed, running and driver time, and, once the pipeline reports them, hypotheses
  left, current pass and the estimate (median probe time times the probes left).

## Tests

```sh
go test ./...
```

Store tests use a throwaway Postgres database (`PG_DB_*`), and the queue test a
RabbitMQ (`AMQP_*`); locally they skip when those are unreachable.

## Licence

AGPL-3.0.
