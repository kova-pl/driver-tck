# AGENTS.md — AI-Agent Playbook for `keel-driver-tck`

This repository is the standalone Driver Technology Compatibility Kit (TCK) for Keel (`http`, `pg`, `redis`, `mysql`, `kafka`). Every command, flag, exit code, count, and JSON field below is verified against `tck/cli.py`, `tck/diff.py`, `tck/models.py`, `tck/runner_bridge.py`, `tck/targets.py`, `runners/keel/src/audit.keel`, and `tck.targets.json`.

## 1. Repository & Driver Topology

- **TCK Repo**: `/Users/jihuayu/code/keel-driver-tck`
- **Coverage**: **106 scenarios** (`50 l1`, `42 l2`, `11 crosstalk`, `3 soak`) + **44 deterministic wire twins** (`wire_twins/`)
- **Unit Suites**: `49` Python tests (`tests/`), `57` wire-twin tests (`wire_twins/`), `7` Go test packages (`runners/go/`)
- **First-Party Keel Drivers** (in `/Users/jihuayu/code/keel`):
  - Active (`keel` + `go`): `std.http` (27), `x.pg` (25), `x.redis` (22)
  - Spec-ready TDD exam (`go` baseline + `keel` target): `x.mysql` (17), `x.kafka` (15)
- **Target Bindings (`tck.targets.json`)**:
  - `keel-x` *(default)*: binds `http -> std.http`, `pg -> x.pg`, `redis -> x.redis`, `mysql -> x.mysql`, `kafka -> x.kafka`
  - `keel-stdlib-compat` *(legacy compat)*: binds `http -> std.http`, `pg -> std.pg`, `redis -> std.redis`
  - Override target via `--driver-target <name>` or env `TCK_DRIVER_TARGET=<name>` (plus `TCK_KEEL_ROOT`, `TCK_KEELC`, `TCK_KEEL_RUNNER`, `TCK_GO_RUNNER`, `TCK_TARGETS_FILE`, `KEELC`).

## 2. Exit Codes (Strict)

| Code | Meaning | Action |
| ---: | --- | --- |
| `0` | All selected scenarios passed (or skipped only when allowed, e.g. `--allow-not-implemented` for `spec_ready`, or OOM sweep without `--strict-runtime-audit`) | Proceed |
| `1` | Real driver failure (`observation_mismatch`, `sentinel_desync`, `audit_leak`, `wire_assertion`, `not_implemented` without `--allow-not-implemented`) | Inspect `minimal_diff` & artifacts |
| `2` | Infrastructure / environment / compile / Docker / runner crash (`infrastructure`, `audit_unavailable`) | Fix toolchain or fixtures |
| `3` | Invalid CLI flags or scenario/schema validation error (`schema_or_cli`) | Fix CLI args or YAML |

## 3. Standard AI-Agent Workflow

### Step 1: Discover Scenarios & Check Environment
```bash
# Check Python >= 3.14, PyYAML, keelc, Go, Docker, and driver package availability
./bin/tck env --format json
./bin/tck env --driver-target keel-x --format json

# Validate all 106 scenario YAML files and 44 wire-twin registrations
./bin/tck validate --format json

# List scenarios (filter by --protocol and/or --tier {l1,l2,crosstalk,soak})
./bin/tck discover --format json
./bin/tck discover --protocol pg --tier l1 --format json
python3 -m wire_twins.cli list --json
```

### Step 2: Start L2 Fixtures (Only Needed for `--tier l2` or `--tier soak`)
L1 (`wire_twins`) and `crosstalk` run in-process with zero Docker containers.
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
# Fast L1 wire-twin loop (Keel only, or both Keel + Go oracle)
./bin/tck run --scenario pg.extended_error_recovery.01 --runner keel --format json
./bin/tck run --scenario pg.prefix_truncation_sweep.01 --runner both --format json

# L1 + Cross-Talk with strict runtime heap/handle audit enforced for Keel OOM sweeps
./bin/tck run --tier l1,crosstalk --protocol http,pg,redis --strict-runtime-audit --format json

# L2 + Soak against real Docker engines + Toxiproxy
./bin/tck run --tier l2 --protocol http,pg,redis --format json
./bin/tck run --tier soak --protocol http,pg,redis --format json

# P2 TDD exam for x.mysql / x.kafka (Go oracle baseline, or Keel target during driver development)
./bin/tck run --tier l1,l2 --protocol mysql,kafka --runner go --format json
./bin/tck run --driver-target keel-x --protocol mysql --tier l1 --runner both --allow-not-implemented --format json
```

### Step 4: Reading Compact Failure Packets (`<= 4KB`)
Every failed entry in `tck run --format json` is bounded to `<= 4096` bytes (`PACKET_LIMIT` in `tck/diff.py`) and contains:
- `scenario_id`, `protocol`, `tier`, `status` (`"failed"`)
- `failure_kind`: `observation_mismatch` | `sentinel_desync` | `audit_leak` | `audit_unavailable` | `wire_assertion` | `not_implemented` | `infrastructure`
- `suspected_layer`: e.g. `http`, `pg`, `redis`, `mysql`, `kafka`, `session`, `observer`, `resource_lifetime`, `wire_twin`, `driver`, `runner`, `harness`
- `minimal_diff`: first diverging `step`, `runner`, `reference` (`"fixture"`, `"go"`, or `"post_check"`), `path`, `expected`, `actual` (plus `worker` / `round` / `truncate_at` / `oom_after` when applicable)
- `repro_cmd`: exact command to re-run that single scenario
- `artifacts`: paths to `request.json`, `keel.result.json`, `go.result.json`, `twin.trace.json`, `go.result.post_check.json`, `rss.json`, and build logs under `--artifacts-dir` (or `.tck-artifacts/<run_id>`).

## 4. Non-Negotiable Driver & Runner Invariants

1. **Single Physical Connection**: Each `--execute` run opens one physical connection (`connect`) and closes it (`close`). Never use implicit connection pooling or transparent retries inside the TCK runner adapter.
2. **Same-Connection Sentinel (`*.sentinel`)**: After errors, failed transactions, pipelines, or malformed frames, `http.sentinel`, `pg.sentinel`, `redis.sentinel`, `mysql.sentinel`, and `kafka.sentinel` must succeed on the **exact same connection**.
3. **Zero Resource Leaks & Universal FD Audit (`runners/keel/src/audit.keel`, `tck/diff.py`)**:
   - `tck/diff.py` enforces `fd_delta == 0` universally across **both** Keel AND Go runners (including `post_check` independent observers; `managed_heap=True` exempts Go from `live_alloc_delta`).
   - Keel additionally scans POSIX open FDs (`0..1023` via `fcntl(fd, 1)`), runner-owned handle balance (`live_alloc_delta == 0`), RSS (`rss_kb_after` via `/bin/ps`), and `std.internal.rt` heap/handle counters (`runtime_audit: true`, `live_bytes_delta == 0`, `live_handles_delta == 0`, `oom_injected`).
4. **v2 P0 Engine Guarantees**:
   - **Independent Observer (`post_check`)**: Verifies actual committed/persisted state via a clean Go oracle session (with `fd_delta == 0` enforced) after disconnect/deadlock/ACK-loss faults.
   - **Per-Exchange Prefix-Truncation Sweep (`prefix_truncation`)**: Sweeps `--truncate-at` + `--truncate-step` across wire-twin response byte offsets; earlier steps must match baseline, the affected exchange step must report `transport_error`, `protocol_violation`, or `tls_error`, and subsequent steps may only report truncation/`closed`.
   - **Deterministic OOM Sweep (`oom_alloc`)**: Sweeps `--oom-fail-after N` on Keel; requires `oom_injected == 1`, `error_category == "oom"` with `conn_alive_after: false`, and every subsequent non-`close` step reporting `error_category == "closed"` (`close` stays `ok`), with zero leaked bytes, handles, or FDs. Pass `--strict-runtime-audit` to fail (`audit_unavailable`) if runtime OOM instrumentation is absent.
   - **Concurrency & Persistent Single-Process Soak (`concurrency` / `soak`)**: Synchronizes `identical` or `roles` workers via `threading.Barrier` (and `kafka.rebalance_sync` barrier files); `soak` runs `soak_rounds` inside a persistent runner process (`--soak-rounds N --soak-control stdin`) and enforces bounded RSS growth across rounds.
5. **Canonical Observation Schema (`schema/observation.schema.json`)**:
   - `error_category`: `none`, `server_rejected`, `auth_failed`, `protocol_violation`, `frame_too_large`, `transport_error`, `tls_error`, `timeout`, `closed`, `oom`, `not_implemented`.
   - `tx_status`: `none`, `idle`, `in_tx`, `failed_tx`.
   - `value.kind`: `void`, `null`, `bool`, `int`, `text`, `bytes_b64`, `double`, `bignum`, `error`, `http_response`, `rows`, `array`, `pipeline`, `kafka_records`.

## 5. Adding a New Driver (`x.mysql` / `x.kafka`)

1. Implement the driver in `/Users/jihuayu/code/keel/x/<driver>/<driver>.keel` (`package x.<driver>`).
2. Add the runner adapter in `runners/keel/src/` and wire its ops in `runners/keel/src/execute.keel` + `--capabilities` in `runners/keel/src/main.keel`.
3. Update `ACTIVE_KEEL_DRIVERS` in `tck/targets.py` when ready, then verify against the full P2 TDD exam:
   ```bash
   ./bin/tck env --driver-target keel-x --format json
   ./bin/tck run --driver-target keel-x --protocol <driver> --tier l1 --runner both --format json
   ./bin/tck up --profiles all && ./bin/tck run --driver-target keel-x --protocol <driver> --tier l2 --runner both --format json
   ```
