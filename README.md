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

## Tests

```sh
go test ./...
```

Store tests use a throwaway Postgres database (`PG_DB_*`), and the queue test a
RabbitMQ (`AMQP_*`); locally they skip when those are unreachable.

## Licence

AGPL-3.0.
