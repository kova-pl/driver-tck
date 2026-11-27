# `keel-driver-tck` Architecture

This document describes the architecture, contracts, and invariants of `keel-driver-tck`.

## 1. 3-Layer Sandwich Architecture

`keel-driver-tck` validates protocol drivers across three complementary tiers:

```text
+-------------------------------------------------------------------+
|  tck CLI (bin/tck -> python3 -m tck)                              |
|  - Scenario loader & validator (tck/models.py, tck/validator.py)  |
|  - Target resolver & stager (tck/targets.py, tck.targets.json)    |
|  - Dual-oracle differential engine (tck/diff.py)                  |
+-------------------------------------------------------------------+
        |                       |                       |
        v                       v                       v
+---------------+     +-------------------+     +-------------------+
|  L1: Twins    |     |  L2: Compose      |     |  Cross-Talk       |
|  wire_twins/  |     |  docker-compose   |     |  HTTP/1.1 Server  |
|  (TCP/TLS +   |     |  + Toxiproxy      |     |  keel <-> go      |
|  fragmentation|     |  (real engines +  |     |  bidirectional    |
|  + trace.json)|     |   fault inject)   |     |  interoperability |
+---------------+     +-------------------+     +-------------------+
        \                       |                       /
         \                      v                      /
          +-----> Locked Runner CLI Contract <--------+
                  runners/keel/   runners/go/
                  (--capabilities, --execute, --http-server)
```

### Layer 1: Deterministic Wire Twins (`wire_twins/`)
- Scripted TCP/TLS protocol peers in Python (`http_twin.py`, `pg_twin.py`, `redis_twin.py`, `mysql_twin.py`, `kafka_twin.py`, driven by `tcp_fault.py` and `wire_twins/cli.py`).
- Supports deterministic outbound TCP fragmentation (`--fragment-pattern 1,2,3` or `single-byte`) to expose partial-read and frame-reassembly bugs.
- Records byte counts and wire-level assertions to `<trace.json>` and exits `0` on pass or `1` on peer protocol violation.

### Layer 2: Real Engines + Toxiproxy (`docker/`)
- `docker/docker-compose.yml` defines isolated local services:
  - `core` profile: `http` (`nginx:1.28-alpine` on `18080`), `pg` (`postgres:17-alpine` on `15432`), `redis` (`redis:7.4-alpine` on `16379`), `toxiproxy` (`2.9.0` admin `8474`, proxy ports `28080`, `25432`, `26379`, `23306`, `29092`).
  - `all` profile: adds `mysql` (`mysql:8.4` on `13306`) and `kafka` (`redpandadata/redpanda:v24.3.1` on `19092`).
- Supports Toxiproxy fault injection (`latency`, `timeout`, `reset_peer`, `limit_data`, `bandwidth`, `slow_close`) on `upstream` or `downstream` streams.
- Uses `${namespace}` substitution in L2 steps and Kafka topic/group prefixes to keep runs isolated.

### Cross-Talk: Bidirectional HTTP/1.1 (`--http-server`)
- Both `keel-runner` and `go-runner` implement `--http-server --port 0 --ready-file <ready.json>` serving standard routes:
  `/healthz`, `/echo`, `/echo-body`, `/chunked`, `/head-check`, `/status/204`, `/status/404`, `/close`, `/shutdown`.
- Scenarios pair `keel` client against `go` server and `go` client against `keel` server.

## 2. Locked Runner Contract & Canonical Observation Schema

Both `runners/keel` and `runners/go` implement the identical CLI contract:
1. `<bin> --capabilities`: prints supported protocols and feature tags as JSON.
2. `<bin> --execute <request.json> --output <result.json>`: executes all scenario steps on a **single physical connection** (no implicit pooling or retries) and writes the canonical observation JSON.
3. `<bin> --http-server ...`: runs the cross-talk HTTP server.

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
1. Keel resource audit (`fd_delta == 0`, `live_alloc_delta == 0`, `audit.supported == true`).
2. Step-by-step `*.sentinel` outcome (`"ok"` required).
3. Step-by-step scenario `expected` fixture assertions.
4. Step-by-step Keel vs Go oracle equality across `outcome`, `value`, `error_category`, `protocol_code`, `tx_status`, `conn_alive_after`, and `pushes`.

`failure_packet()` bounds every failed scenario entry in `tck run --format json` to `PACKET_LIMIT = 4096` bytes (`schema/report.schema.json`).

## 3. Same-Connection Sentinel Invariant

Every protocol defines a sentinel operation (`http.sentinel`, `pg.sentinel`, `redis.sentinel`, `mysql.sentinel`, `kafka.sentinel`).
After an injected error, failed transaction, pipeline error, or boundary condition, the scenario executes a sentinel step on the **same physical connection**.
If the driver failed to drain unread bytes, reset parser/framing state, or track `tx_status`, the sentinel fails or mismatches and `tck/diff.py` classifies the failure as `sentinel_desync` (`suspected_layer: "session"`).

## 4. Keel-Native Resource Leak Audit (`runners/keel/src/audit.keel`)

The Keel runner captures resource baselines before and after scenario execution:
- `open_fds()`: scans file descriptors `0..1023` via POSIX `fcntl(fd, 1)` (`F_GETFD`) to compute `fd_before`, `fd_after`, and `fd_delta`.
- `ResourceAudit`: tracks runner-owned driver handles/buffers (`live_alloc_delta`).
- `resident_kb()`: queries `/bin/ps -o rss= -p <pid>` for `rss_kb_after`.

Any non-zero `fd_delta` or `live_alloc_delta` immediately fails the scenario with `failure_kind: "audit_leak"` (`suspected_layer: "resource_lifetime"`).

## 5. First-Party `x.<driver>` Topology & Target Staging

First-party Keel drivers live in `/Users/jihuayu/code/keel/x/` under the `x.<driver>` namespace:
- `x/pg` -> `package x.pg`
- `x/redis` -> `package x.redis`
- `x/mysql` -> `package x.mysql`
- `x/kafka` -> `package x.kafka`
- `std/http` -> `package std.http`

`tck.targets.json` defines two targets:
- `keel-x` (default): maps `http -> std.http`, `pg -> x.pg`, `redis -> x.redis`, `mysql -> x.mysql`, `kafka -> x.kafka`.
- `keel-stdlib-compat` (legacy compat): maps `http -> std.http`, `pg -> std.pg`, `redis -> std.redis`.

When building `runners/keel/src/main.keel`, `tck/targets.py` (`Target.stage_keel_runner`) symlinks `std` and `x` from `keel_root` into a staged build directory, rewrites `import`/`package std.(pg|redis)` declarations to match the selected target's `driver_packages`, and adapts `pg_state.keel` / `redis_state.keel` for `x.*` `std.mem.UnsafeCell` state access (`client.state.get().wire`).
