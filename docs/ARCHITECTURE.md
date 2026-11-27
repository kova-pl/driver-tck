# `keel-driver-tck` Architecture

This document describes the architecture, contracts, v2 adversarial engines, and invariants of `keel-driver-tck` (120 scenarios across 6 active protocols, 44 wire twins).

## 1. 4-Tier Sandwich & Soak Architecture

`keel-driver-tck` validates protocol drivers across four complementary tiers:

```text
+-----------------------------------------------------------------------+
|  tck CLI (bin/tck -> python3 -m tck)                                  |
|  - Scenario loader & validator (tck/models.py, tck/validator.py)      |
|  - Target resolver & stager (tck/targets.py, tck.targets.json)        |
|  - Dual-oracle differential & audit engine (tck/diff.py)              |
|  - Sweep / Barrier / Observer / Soak orchestrator (tck/runner_bridge) |
+-----------------------------------------------------------------------+
    |                   |                       |                   |
    v                   v                       v                   v
+---------------+  +-----------------+  +--------------------+  +----------+
| L1: Twins &   |  | L2: Compose     |  | Cross-Talk         |  | Soak     |
| SQLite (63)   |  | 42 scenes       |  | 11 scenes          |  | 4 scenes |
| 44 twins+WAL  |  | Docker+Toxi+Obs |  | HTTP/HTTPS/WS/SSE  |  | Multi-rd |
+---------------+  +-----------------+  +--------------------+  +----------+
    \                   |                       |                   /
     +------------------+-----------------------+------------------+
                        |
                        v
            Locked Runner CLI Contract
            runners/keel/   runners/go/
            (--capabilities, --execute, --http-server)
```

### Layer 1: Deterministic Wire Twins & Local SQLite (`wire_twins/`, `fixture.kind: "sqlite"`) — 63 Scenarios
- **Wire Twins (`wire_twins/`, 44 twins, 50 scenarios)**: Scripted TCP/TLS protocol peers in Python (`http_twin.py`, `pg_twin.py`, `redis_twin.py`, `mysql_twin.py`, `kafka_twin.py`, driven by `tcp_fault.py` and `wire_twins/cli.py`).
  - Supports deterministic outbound TCP fragmentation (`--fragment-pattern 1,2,3`), arbitrary byte truncation (`--truncate-at`), TLS / `--bad-cert` SNI mismatch, and `--go-oracle` adaptations.
  - Records byte counts (`bytes_rx`, `bytes_tx`) and wire-level assertions to `twin.trace.json` and exits `0` on pass or `1` on peer protocol violation.
- **Local SQLite (`fixture.kind: "sqlite"`, 13 L1 scenarios)**: Runs in-process against isolated temporary file, WAL, or `:memory:` databases with zero Docker containers, covering concurrent WAL reader/writer sessions, `SQLITE_BUSY` lock contention, nested `SAVEPOINT`, type/null/UTF-8/BLOB matrices, `prepare`/`close` loops, OOM sweeps, and `post_check` persistence/rollback observers.

### Layer 2: Real Engines + Toxiproxy + Observer (`docker/`) — 42 Scenarios
- `docker/docker-compose.yml` defines isolated local services:
  - `core` profile: `http` (`nginx:1.28-alpine` on `18080` / TLS `18443`), `pg` (`postgres:17-alpine` on `15432` with SCRAM + TLS), `redis` (`redis:7.4-alpine` on `16379` / TLS `16380` + `docker/redis.acl` with `default`, `tck_rw`, `tck_ro`), `toxiproxy` (`2.9.0` admin `8474`, proxy ports `28080`, `28443`, `25432`, `26379`, `26380`, `23306`, `29092`, `29093`, `39192`, `39193`).
  - `all` profile: adds `mysql` (`mysql:8.4` on `13306` with `caching_sha2_password` + TLS + `64M` max packet) and 2-broker Redpanda (`redpandadata/redpanda:v24.3.1`: `kafka` on `19092` and `kafka2` on `19093`).
- Supports Toxiproxy fault injection (`latency`, `timeout`, `reset_peer`, `limit_data`, `bandwidth`, `slow_close`) and step-triggered downstream resets (`fault_after_step` via `tck/step_fault.py` for `pg.commit`, `mysql.commit`, `kafka.produce`).
- Uses `${namespace}` substitution in L2 steps and Kafka topic/group prefixes to keep runs isolated.

### Cross-Talk: Bidirectional HTTP/HTTPS/WS/SSE (`--http-server`) — 11 Scenarios
- Both `keel-runner` and `go-runner` implement `--http-server --port 0 --ready-file <ready.json>` (plus optional `--tls-cert` / `--tls-key`) serving routes including `/healthz`, `/echo`, `/echo-body`, `/chunked`, `/head-check`, `/status/204`, `/status/404`, `/close`, `/shutdown`, `/slow-drain` (`ServerShutdown`), WebSocket, and SSE.
- `keel-runner --http-server` also accepts `--audit-file <audit.json>` (advertised via `server_runtime_audit` in `--capabilities`), emitting `runtime_audit: true`, `fd_delta == 0`, `live_bytes_delta == 0`, and `live_handles_delta == 0` when the server shuts down.
- Scenarios pair `keel` client against `go` server and `go` client against `keel` server across HTTP/1.1, HTTPS TLS, WebSocket, SSE, and graceful shutdown drain.

### Soak: Persistent Single-Process Leak Detection — 4 Scenarios
- Spawns a persistent runner process per worker (`--soak-rounds N --soak-control stdin`) and executes `soak_rounds` iterations (`round-0001`, ...) inside the same OS process across HTTP, PG, Redis, and SQLite WAL (`sqlite.soak_file_wal_leak.01`), optionally with concurrent `identical` workers (`http.soak_keepalive_leak.01` with 4 workers).
- Tracks in-process `rss_kb_after` across rounds (`runner_pids`, `final_rss_kb_after` in `rss.json`) and fails with `audit_leak` if any worker's RSS exceeds `baseline + max(8192 KB, baseline // 4)`.

## 2. v2 P0 Adversarial & Verification Engines (`tck/runner_bridge.py`)

1. **Independent Observer (`fixture.post_check` / `post_check_expected`)**:
   - After a compose or SQLite session (such as `pg.real_commit_disconnect_observer`, `mysql.real_commit_disconnect_observer`, `mysql.real_concurrent_deadlock`, `kafka.real_idempotent_ack_loss_observer`, `sqlite.file_wal_persistence_observer.01`, or `sqlite.file_rollback_observer.01`), the harness runs a clean Go oracle session (with universal `fd_delta == 0` audit enforced) against the direct service endpoint or SQLite file.
   - Verifies actual committed/persisted database or broker state regardless of client-side error ambiguity; failures are reported under `suspected_layer: "observer"` with `reference: "post_check"`.
2. **Per-Exchange Prefix-Truncation Sweep (`fixture.sweep: prefix_truncation`)**:
   - Runs a baseline twin session to record `bytes_tx` and per-exchange response ranges, then sweeps `--truncate-at` + `--truncate-step` across `sweep_points` (default `12`) offsets (`1, 2, 3, 5, 16, bytes_tx - 1` plus equidistant points).
   - Earlier steps must match baseline, the affected exchange step must fail with `transport_error`, `protocol_violation`, or `tls_error`, subsequent steps may only report truncation/`closed`/`none`, `twin.trace.json` must confirm `truncation: {offset, step_index}`, and resource audits must pass.
3. **Deterministic OOM Sweep (`fixture.sweep: oom_alloc`)**:
   - Invokes `keel-runner` with `--oom-fail-after N` across `range(sweep_points)` (default `12`) across wire-twin protocols and SQLite (`sqlite.oom_alloc_sweep.01`), arming `keel_rt_audit_oom_arm(N)` in `runners/keel/src/audit.keel`.
   - Requires at least one `oom_injected == 1` hit across the sweep, `error_category == "oom"` with `conn_alive_after: false` on the faulted step, `error_category == "closed"` (`conn_alive_after: false`) on every subsequent non-`close` step (`close` reports `outcome: "ok"`, `error_category: "none"`), and zero leaked bytes/handles/FDs. With `--strict-runtime-audit`, missing runtime instrumentation fails with `audit_unavailable` (exit `2`).
4. **Concurrency Barriers (`concurrency.mode: identical | roles`)**:
   - Synchronizes parallel worker threads via `threading.Barrier` (`_parallel`).
   - `roles` mode assigns distinct step/expectation scripts per worker (`workers == len(roles)`), creates multi-partition Kafka topics when applicable, supports `kafka.rebalance_sync` barrier files for deterministic 2-consumer Cooperative Sticky Rebalance (`kafka.real_two_consumer_sticky_rebalance.01`), and coordinates SQLite concurrent WAL reader/writer and `SQLITE_BUSY` contention (`sqlite.wal_concurrent_read_write.01`, `sqlite.busy_timeout_contention.01`) via `sqlite_sync_dir`.

## 3. Locked Runner Contract & Canonical Observation Schema

Both `runners/keel` and `runners/go` (using pure-Go `modernc.org/sqlite` with `CGO_ENABLED=0` for SQLite) implement the identical CLI contract:
1. `<bin> --capabilities`: prints supported protocols and feature tags as JSON.
2. `<bin> --execute <request.json> --output <result.json> [--soak-rounds N [--soak-control stdin]] [--oom-fail-after N]`: executes all scenario steps on a **single physical connection** (no implicit pooling or retries) and writes the canonical observation JSON.
3. `<bin> --http-server ...`: runs the cross-talk HTTP/HTTPS/WS/SSE server (with `--audit-file <audit.json>` on `keel-runner` for server-side runtime auditing).

### Canonical Observation (`schema/observation.schema.json`)
Each step produces a normalized observation record:
- `outcome`: `"ok"` | `"err"`
- `error_category`: `"none"` | `"server_rejected"` | `"auth_failed"` | `"protocol_violation"` | `"frame_too_large"` | `"transport_error"` | `"tls_error"` | `"timeout"` | `"closed"` | `"oom"` | `"not_implemented"`
- `protocol_code`: wire/SQLSTATE/protocol error code string
- `tx_status`: `"none"` | `"idle"` | `"in_tx"` | `"failed_tx"`
- `conn_alive_after`: boolean
- `value`: typed canonical payload (`void`, `null`, `bool`, `int`, `text`, `bytes_b64`, `double`, `bignum`, `error`, `http_response`, `rows`, `array`, `pipeline`, `kafka_records`)
- `pushes`: array of out-of-band push values (e.g. RESP3)

### Differential Comparison & `<= 4KB` Failure Packets (`tck/diff.py`)
`compare()` checks observations in strict priority order:
1. Universal resource & runtime audit (`check_audit(audit, managed_heap=runner == "go")`): `fd_delta == 0` and `supported == true` are enforced across **both** Keel and Go (including `post_check` independent observers); `live_alloc_delta == 0` is enforced for Keel (`managed_heap=False`), and when `runtime_audit == true`: `live_bytes_delta == 0`, `live_handles_delta == 0`.
2. Step-by-step `*.sentinel` outcome (`"ok"` required).
3. Step-by-step scenario `expected` fixture assertions (including `http_response` route/media-type checks).
4. Step-by-step Keel vs Go oracle equality across `outcome`, `value`, `error_category`, `protocol_code`, `tx_status`, `conn_alive_after`, and `pushes`.

`failure_packet()` bounds every failed scenario entry in `tck run --format json` to `PACKET_LIMIT = 4096` bytes (`schema/report.schema.json`).

## 4. Same-Connection Sentinel Invariant

Every protocol defines a sentinel operation (`http.sentinel`, `pg.sentinel`, `redis.sentinel`, `mysql.sentinel`, `kafka.sentinel`, `sqlite.sentinel`).
After an injected error, failed transaction, pipeline error, or boundary condition, the scenario executes a sentinel step on the **same physical connection**.
If the driver failed to drain unread bytes, reset parser/framing state, or track `tx_status`, the sentinel fails or mismatches and `tck/diff.py` classifies the failure as `sentinel_desync` (`suspected_layer: "session"`).

## 5. Keel-Native Resource & Runtime Audit (`runners/keel/src/audit.keel`)

The Keel runner captures both OS-level and runtime-level baselines before and after scenario execution (and across `--http-server --audit-file` cross-talk server runs):
- `open_fds()`: scans file descriptors `0..1023` via POSIX `fcntl(fd, 1)` (`F_GETFD`) to compute `fd_before`, `fd_after`, and `fd_delta`.
- `ResourceAudit`: tracks runner-owned driver handles/buffers (`live_alloc_delta`).
- `RuntimeAudit` (`std.internal.rt`): snapshots `keel_rt_audit_live_bytes()`, `keel_rt_audit_live_handles()`, and `keel_rt_audit_oom_hits()`, emitting `runtime_audit: true`, `live_bytes_delta`, `live_handles_delta`, and `oom_injected`.
- `resident_kb()`: queries `/bin/ps -o rss= -p <pid>` for `rss_kb_after`.

Any non-zero `fd_delta`, `live_alloc_delta`, `live_bytes_delta`, or `live_handles_delta` immediately fails the scenario with `failure_kind: "audit_leak"` (`suspected_layer: "resource_lifetime"`).

## 6. First-Party `x.<driver>` Topology & Target Staging

First-party Keel drivers live in `/Users/jihuayu/code/keel/x/` under the `x.<driver>` namespace:
- `x/pg` -> `package x.pg`
- `x/redis` -> `package x.redis`
- `x/mysql` -> `package x.mysql`
- `x/kafka` -> `package x.kafka`
- `x/sqlite` -> `package x.sqlite` (dynamically loads `libsqlite3` via `dlopen`/`LoadLibrary` with zero compile-time link dependency, plus WASM `BackendUnavailable` stubs)
- `std/http` -> `package std.http`

`tck.targets.json` defines two targets:
- `keel-x` (default): maps `http -> std.http`, `pg -> x.pg`, `redis -> x.redis`, `mysql -> x.mysql`, `kafka -> x.kafka`, `sqlite -> x.sqlite` (all 6 `active`).
- `keel-stdlib-compat` (legacy compat): maps `http -> std.http`, `pg -> std.pg`, `redis -> std.redis`.

When building `runners/keel/src/main.keel`, `tck/targets.py` (`Target.stage_keel_runner`) symlinks `std` and `x` from `keel_root` into a staged build directory, rewrites `import`/`package std.(pg|redis)` declarations to match the selected target's `driver_packages`, and adapts `pg_state.keel` / `redis_state.keel` for `x.*` `std.mem.UnsafeCell` state access (`client.state.get().wire`).
