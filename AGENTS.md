# AGENTS.md — AI-Agent Playbook for `keel-driver-tck`

This repository is the standalone Driver Technology Compatibility Kit (TCK) for Keel (`http`, `pg`, `redis`, `mysql`, `kafka`, `sqlite`). Every command, flag, exit code, count, and JSON field below is verified against `tck/cli.py`, `tck/diff.py`, `tck/models.py`, `tck/runner_bridge.py`, `tck/targets.py`, `runners/kova/src/audit.kova`, and `tck.targets.json`.

## 1. Repository & Driver Topology

- **TCK Repo**: `<workspace>/keel-driver-tck`
- **Coverage**: **120 scenarios** (`63 l1`, `42 l2`, `11 crosstalk`, `4 soak`) + **44 deterministic wire twins** (`wire_twins/`)
- **Unit Suites**: `61` Python tests (`tests/`), `57` wire-twin tests (`wire_twins/`), `8` Go test packages (`runners/go/`)
- **First-Party Keel Drivers** (in `../kova`, all 6 **`active`** on `kova-x`):
  - `std.http` (27), `x.pg` (25), `x.redis` (22), `x.mysql` (17), `x.kafka` (15), `x.sqlite` (14)
- **Target Bindings (`tck.targets.json`)**:
  - `kova-x` *(default)*: binds `http -> std.http`, `pg -> x.pg`, `redis -> x.redis`, `mysql -> x.mysql`, `kafka -> x.kafka`, `sqlite -> x.sqlite`
  - `kova-data` uses the same bindings, with `kova` and `std` from `../kova` and `x` from `../kova-data/x`.
  - `kova-stdlib-compat` *(legacy compat)*: binds `http -> std.http`, `pg -> std.pg`, `redis -> std.redis`
  - Override target via `--driver-target <name>` or env `TCK_DRIVER_TARGET=<name>` (plus `TCK_KOVA_ROOT`, `TCK_KOVA_BIN`, `TCK_KEEL_RUNNER`, `TCK_GO_RUNNER`, `TCK_TARGETS_FILE`, `KEELC`).
  - Set `TCK_KOVA_DATA_ROOT` to the directory containing the standalone `x/` tree. Custom target bindings can set `package_roots.std` or `package_roots.x` with `${keel_root}` and `${keel_data_root}` substitutions. These explicit paths take precedence over checkout-derived roots. `env --format json` reports the resolved `package_roots`.

## 2. Exit Codes (Strict)

| Code | Meaning | Action |
| ---: | --- | --- |
| `0` | All selected scenarios passed (or skipped only when explicitly allowed with `--allow-not-implemented`, or OOM sweep without `--strict-runtime-audit`) | Proceed |
| `1` | Real driver failure (`observation_mismatch`, `sentinel_desync`, `audit_leak`, `wire_assertion`, `not_implemented` without `--allow-not-implemented`) | Inspect `minimal_diff` & artifacts |
| `2` | Infrastructure / environment / compile / Docker / runner crash (`infrastructure`, `audit_unavailable`) | Fix toolchain or fixtures |
| `3` | Invalid CLI flags or scenario/schema validation error (`schema_or_cli`) | Fix CLI args or YAML |

## 3. Standard AI-Agent Workflow

### Step 1: Discover Scenarios & Check Environment
```bash
# Check Python >= 3.14, PyYAML, kova, Go, Docker, and driver package availability
./bin/tck env --format json
./bin/tck env --driver-target kova-x --format json
./bin/tck env --driver-target kova-data --format json

# Validate all 120 scenario YAML files and 44 wire-twin registrations
./bin/tck validate --format json

# List scenarios (filter by --protocol and/or --tier {l1,l2,crosstalk,soak})
./bin/tck discover --format json
./bin/tck discover --protocol pg --tier l1 --format json
python3 -m wire_twins.cli list --json
```

### Step 2: Start L2 Fixtures (Only Needed for `--tier l2`)
L1 (`wire_twins` and local `fixture.kind: "sqlite"` temp file/WAL/memory DBs), `crosstalk`, and `sqlite` soak run in-process with zero Docker containers.
```bash
# Core services: http (nginx:18080/18443), pg (15432), redis (16379/16380), toxiproxy (8474, 28080, 28443, 25432, 26379, 26380)
./bin/tck up --profiles core

# All services: adds mysql (13306 / proxy 23306) and 2-broker Redpanda kafka/kafka2 (19092/19093 / proxies 29092/29093/39192/39193)
./bin/tck up --profiles all

# Tear down all Docker fixtures
./bin/tck down
```

### Step 3: Targeted Single-Scenario & CI-Parity Runs
```bash
# Fast L1 wire-twin or local SQLite loop (Keel only, or both Keel + Go oracle)
./bin/tck run --scenario pg.extended_error_recovery.01 --runner keel --format json
./bin/tck run --scenario pg.prefix_truncation_sweep.01 --runner both --format json
./bin/tck run --scenario sqlite.wal_concurrent_read_write.01 --driver-target kova-x --runner both --format json
./bin/tck run --driver-target kova-data --scenario sqlite.memory_crud_and_sentinel.01 --runner both --strict-runtime-audit --format json

# L1 + Cross-Talk across all 6 active protocols with strict runtime heap/handle audit
./bin/tck run --driver-target kova-x --tier l1,crosstalk --protocol http,pg,redis,mysql,kafka,sqlite --strict-runtime-audit --format json

# L2 + Soak across all active protocols (after `./bin/tck up --profiles all`)
./bin/tck run --driver-target kova-x --tier l2 --protocol http,pg,redis,mysql,kafka --strict-runtime-audit --format json
./bin/tck run --driver-target kova-x --tier soak --protocol http,pg,redis,sqlite --strict-runtime-audit --format json
```

### Step 4: Reading Compact Failure Packets (`<= 4KB`)
Every failed entry in `tck run --format json` is bounded to `<= 4096` bytes (`PACKET_LIMIT` in `tck/diff.py`) and contains:
- `scenario_id`, `protocol`, `tier`, `status` (`"failed"`)
- `failure_kind`: `observation_mismatch` | `sentinel_desync` | `audit_leak` | `audit_unavailable` | `wire_assertion` | `not_implemented` | `infrastructure`
- `suspected_layer`: e.g. `http`, `pg`, `redis`, `mysql`, `kafka`, `sqlite`, `session`, `observer`, `resource_lifetime`, `wire_twin`, `driver`, `runner`, `harness`
- `minimal_diff`: first diverging `step`, `runner`, `reference` (`"fixture"`, `"go"`, or `"post_check"`), `path`, `expected`, `actual` (plus `worker` / `round` / `truncate_at` / `oom_after` when applicable)
- `repro_cmd`: exact command to re-run that single scenario
- `artifacts`: paths to `request.json`, `keel.result.json`, `go.result.json`, `twin.trace.json`, `go.result.post_check.json`, `rss.json`, and build logs under `--artifacts-dir` (or `.tck-artifacts/<run_id>`).

## 4. Non-Negotiable Driver & Runner Invariants

1. **Single Physical Connection**: Standard steps in each `--execute` run share one physical connection from `connect` through `close`. Explicit `*.pool_*` operations open and close their own bounded pool within the step. Strict auditing verifies `fd_delta == 0` for both runners and `live_handles_delta == 0` and `live_bytes_delta == 0` for Keel across the run, including those pool steps. Never use implicit connection pooling or transparent retries inside the TCK runner adapter.
2. **Same-Connection Sentinel (`*.sentinel`)**: After errors, failed transactions, pipelines, or malformed frames, `http.sentinel`, `pg.sentinel`, `redis.sentinel`, `mysql.sentinel`, `kafka.sentinel`, and `sqlite.sentinel` must succeed on the **exact same connection**.
3. **Zero Resource Leaks & Universal FD Audit (`runners/kova/src/audit.kova`, `tck/diff.py`)**:
   - `tck/diff.py` enforces `fd_delta == 0` universally across **both** Keel AND Go runners (including `post_check` independent observers; `managed_heap=True` exempts Go from `live_alloc_delta`).
   - Keel additionally scans POSIX open FDs (`0..1023` via `fcntl(fd, 1)`), runner-owned handle balance (`live_alloc_delta == 0`), RSS (`rss_kb_after` via `/bin/ps`), and `std.internal.rt` heap/handle counters (`runtime_audit: true`, `live_bytes_delta == 0`, `live_handles_delta == 0`, `oom_injected`), including Keel HTTP cross-talk servers (`--http-server --audit-file` / `server_runtime_audit`).
4. **v2 P0 Engine Guarantees**:
   - **Independent Observer (`post_check`)**: Verifies actual committed/persisted state via a clean Go oracle session (with `fd_delta == 0` enforced) after disconnect/deadlock/ACK-loss faults or SQLite file/WAL commit & rollback (`sqlite.file_wal_persistence_observer.01`, `sqlite.file_rollback_observer.01`).
   - **Per-Exchange Prefix-Truncation Sweep (`prefix_truncation`)**: Sweeps `--truncate-at` + `--truncate-step` across wire-twin response byte offsets; earlier steps must match baseline, the affected exchange step must report `transport_error`, `protocol_violation`, or `tls_error`, and subsequent steps may only report truncation/`closed`.
   - **Deterministic OOM Sweep (`oom_alloc`)**: Sweeps `--oom-fail-after N` on Keel (across wire-twin protocols and SQLite); requires `oom_injected == 1`, `error_category == "oom"` with `conn_alive_after: false`, and every subsequent non-`close` step reporting `error_category == "closed"` (`close` stays `ok`), with zero leaked bytes, handles, or FDs. Pass `--strict-runtime-audit` to fail (`audit_unavailable`) if runtime OOM instrumentation is absent.
   - **Concurrency & Persistent Single-Process Soak (`concurrency` / `soak`)**: Synchronizes `identical` or `roles` workers via `threading.Barrier` (plus `kafka.rebalance_sync` barrier files and `sqlite` WAL/busy-contention sync dirs); `soak` runs `soak_rounds` inside a persistent runner process (`--soak-rounds N --soak-control stdin`) and enforces bounded RSS growth across rounds.
5. **Canonical Observation Schema (`schema/observation.schema.json`)**:
   - `error_category`: `none`, `server_rejected`, `auth_failed`, `protocol_violation`, `frame_too_large`, `transport_error`, `tls_error`, `timeout`, `closed`, `oom`, `not_implemented`.
   - `tx_status`: `none`, `idle`, `in_tx`, `failed_tx`.
   - `value.kind`: `void`, `null`, `bool`, `int`, `text`, `bytes_b64`, `double`, `bignum`, `error`, `http_response`, `rows`, `array`, `pipeline`, `kafka_records`.

## 5. Adding a New Driver

1. Implement the driver in `../kova/x/<driver>/<driver>.kova` (`package x.<driver>`).
2. Add the runner adapter in `runners/kova/src/` and wire its ops in `runners/kova/src/execute.kova` + `--capabilities` in `runners/kova/src/main.kova`.
3. Register the driver in `tck.targets.json` (`kova-x`) and `tck/targets.py` when ready, then verify against the full suite:
   ```bash
   ./bin/tck env --driver-target kova-x --format json
   ./bin/tck run --driver-target kova-x --protocol <driver> --tier l1 --runner both --strict-runtime-audit --format json
   ./bin/tck up --profiles all && ./bin/tck run --driver-target kova-x --protocol <driver> --tier l2 --runner both --strict-runtime-audit --format json
   ```

<!-- BEGIN KOVA-ORG-GOVERNANCE v1 -->
## Org Governance & Contribution Contract
- **License**: Outbound `Apache-2.0 OR MIT` (inbound `Apache-2.0 AND MIT`); brand assets excluded (`TRADEMARK.md`).
- **IP Hygiene**: Never copy confidential, proprietary, or incompatible copyleft (GPL/AGPL/LGPL/MPL) code; identify permissive third-party material before merge.
- **Accountability & Provenance**: Every PR requires an accountable human submitter/reviewer before merge. Never emit `Signed-off-by:` for any `[bot]` or model; record agent tooling via `Co-authored-by: <agent>[bot] <...>` or `Assisted-by: <tool>`.
- **Canonical Policy**: https://github.com/kova-pl/.github (`GOVERNANCE.md`, `AI_POLICY.md`, `CONTRIBUTING.md`, `TRADEMARK.md`).
<!-- END KOVA-ORG-GOVERNANCE v1 -->
