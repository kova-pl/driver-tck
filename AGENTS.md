# AGENTS.md — AI-Agent Playbook for `keel-driver-tck`

This repository is the standalone Driver Technology Compatibility Kit (TCK) for Keel (`http`, `pg`, `redis`, `mysql`, `kafka`). Every command, flag, exit code, and JSON field below is machine-verified against `tck/cli.py`, `tck/diff.py`, `tck/targets.py`, and `tck.targets.json`.

## 1. Repository & Driver Topology

- **TCK Repo**: `/Users/jihuayu/code/keel-driver-tck`
- **First-Party Keel Drivers** (in `/Users/jihuayu/code/keel`):
  - `x/pg` (`package x.pg`), `x/redis` (`package x.redis`), `x/mysql` (`package x.mysql`), `x/kafka` (`package x.kafka`)
  - HTTP remains in `std.http`
- **Target Bindings (`tck.targets.json`)**:
  - `keel-x` *(default)*: binds `http -> std.http`, `pg -> x.pg`, `redis -> x.redis`, `mysql -> x.mysql`, `kafka -> x.kafka`
  - `keel-stdlib-compat` *(legacy compat)*: binds `http -> std.http`, `pg -> std.pg`, `redis -> std.redis`
  - Override target via `--driver-target <name>` or env `TCK_DRIVER_TARGET=<name>` (plus `TCK_KEEL_ROOT`, `TCK_KEELC`, `TCK_KEEL_RUNNER`, `TCK_GO_RUNNER`, `TCK_TARGETS_FILE`).

## 2. Exit Codes (Strict)

| Code | Meaning | Action |
| ---: | --- | --- |
| `0` | All selected scenarios passed (or skipped only when `--allow-not-implemented` is set) | Proceed |
| `1` | Real driver failure (`observation_mismatch`, `sentinel_desync`, `audit_leak`, wire assertion failure, `not_implemented` without `--allow-not-implemented`) | Inspect `minimal_diff` & artifacts |
| `2` | Infrastructure / environment / compile / Docker / runner crash (`infrastructure`, `audit_unavailable`) | Fix toolchain or fixtures |
| `3` | Invalid CLI flags or scenario/schema validation error (`schema_or_cli`) | Fix CLI args or YAML |

## 3. Standard AI-Agent Workflow

### Step 1: Discover Scenarios & Check Environment
```bash
# Check toolchain, compiler, Go oracle, Docker, and driver package availability
./bin/tck env --format json
./bin/tck env --driver-target keel-x --format json

# Validate all 43 scenario YAML files and wire-twin metadata
./bin/tck validate --format json

# List scenarios (filter by --protocol and/or --tier)
./bin/tck discover --format json
./bin/tck discover --protocol pg --tier l1 --format json
```

### Step 2: Start L2 Fixtures (Only Needed for `--tier l2`)
L1 (`wire_twins`) and `crosstalk` run in-process with zero Docker containers.
```bash
# Core services: http (nginx:18080), pg (15432), redis (16379), toxiproxy (8474, 28080, 25432, 26379)
./bin/tck up --profiles core

# All services: adds mysql (13306 / proxy 23306) and kafka/redpanda (19092 / proxy 29092)
./bin/tck up --profiles all

# Tear down all Docker fixtures
./bin/tck down
```

### Step 3: Targeted Single-Scenario TDD Loop
Run a single scenario or protocol slice with `--format json` to get structured diagnostics:
```bash
# Fast L1 wire-twin loop (Keel only, or both Keel + Go oracle)
./bin/tck run --scenario pg.extended_error_recovery.01 --runner keel --format json
./bin/tck run --scenario pg.extended_error_recovery.01 --runner both --format json

# Test against first-party x.<driver> packages
./bin/tck run --driver-target keel-x --protocol mysql --tier l1 --runner keel --format json

# Allow spec_ready scenarios (mysql/kafka) to skip on keel while testing active protocols
./bin/tck run --tier l1,crosstalk --protocol http,pg,redis --format json
./bin/tck run --tier l1 --protocol mysql,kafka --runner go --allow-not-implemented --format json
```

### Step 4: Reading Compact Failure Packets (`<= 4KB`)
Every failed entry in `tck run --format json` is bounded to `<= 4096` bytes (`tck/diff.py`) and contains:
- `scenario_id`, `protocol`, `tier`, `status` (`"failed"`)
- `failure_kind`: `observation_mismatch` | `sentinel_desync` | `audit_leak` | `audit_unavailable` | `not_implemented` | `infrastructure`
- `suspected_layer`: e.g. `pg`, `redis`, `http`, `mysql`, `kafka`, `session`, `resource_lifetime`, `driver`, `harness`
- `minimal_diff`: first diverging `step`, `runner`, `reference` (`"fixture"` or `"go"`), `path`, `expected`, `actual`
- `repro_cmd`: exact command to re-run that single scenario
- `artifacts`: paths to `request.json`, `keel.result.json`, `go.result.json`, `twin.trace.json`, and runner/build logs under `--artifacts-dir` (or the generated run directory).

## 4. Non-Negotiable Driver & Runner Invariants

1. **Single Physical Connection**: Each `--execute` run opens one physical connection (`connect`) and closes it (`close`). Never use implicit connection pooling or transparent retries inside the TCK runner adapter.
2. **Same-Connection Sentinel (`*.sentinel`)**: After errors, failed transactions, pipelines, or malformed frames, `http.sentinel`, `pg.sentinel`, `redis.sentinel`, `mysql.sentinel`, and `kafka.sentinel` must succeed on the **exact same connection**.
3. **Zero Resource Leaks (`audit`)**: `runners/keel/src/audit.keel` measures POSIX open file descriptors (`0..1023` via `fcntl`) and owned handle balance. Both `fd_delta == 0` and `live_alloc_delta == 0` are strictly enforced.
4. **Canonical Observation Schema (`schema/observation.schema.json`)**:
   - `error_category` must be one of: `none`, `server_rejected`, `auth_failed`, `protocol_violation`, `frame_too_large`, `transport_error`, `tls_error`, `timeout`, `closed`, `oom`, `not_implemented`.
   - `tx_status` must be one of: `none`, `idle`, `in_tx`, `failed_tx`.
   - `value.kind` must match canonical shapes (`void`, `null`, `bool`, `int`, `text`, `bytes_b64`, `double`, `bignum`, `error`, `http_response`, `rows`, `array`, `pipeline`, `kafka_records`).

## 5. Adding a New Driver (`x.mysql` / `x.kafka`)

1. Implement the driver in `/Users/jihuayu/code/keel/x/<driver>/<driver>.keel` (`package x.<driver>`).
2. Add the runner adapter in `runners/keel/src/` and wire its ops in `runners/keel/src/execute.keel` + `--capabilities` in `runners/keel/src/main.keel`.
3. Update `ACTIVE_KEEL_DRIVERS` in `tck/targets.py` when ready, then verify with:
   ```bash
   ./bin/tck env --driver-target keel-x --format json
   ./bin/tck run --driver-target keel-x --protocol <driver> --tier l1 --runner both --format json
   ```
