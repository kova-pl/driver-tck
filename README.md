# Keel Driver TCK (`keel-driver-tck`)

**`keel-driver-tck`** 是面向 Keel 生态协议驱动（`http`、`pg`、`redis`、`mysql`、`kafka`、`sqlite`）的独立**三明治架构兼容性测试套件（Technology Compatibility Kit）**，同时服务于人工开发者、CI 门禁与 AI Coding Agent（参见 [`AGENTS.md`](AGENTS.md)）。

> 架构深潜、Canonical Observation Schema、同连接哨兵（Same-Connection Sentinel）、P0 对抗/审计引擎与 `<= 4KB` 紧凑故障包规范，请阅读 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 核心特性

- **四维测试矩阵（120 场景 + 44 Wire-Twin）**：
  - **L1（Wire-Twin 对抗层与本地 SQLite · 63 场景）**：零容器依赖的确定性 TCP/TLS 协议孪生体（`wire_twins/`，共 44 个 twin）与本地临时文件/WAL/内存 `fixture.kind: "sqlite"` 测试，支持可控 TCP 分片（如 `1,2,3`）、SCRAM/压缩异常、超限帧、畸形响应、断连恢复、**逐轮次精确前缀截断扫描（`prefix_truncation` + `--truncate-step`）**与**确定性 OOM 注入及断连不变量扫描（`oom_alloc`）**。
  - **L2（真实服务端 + Toxiproxy + Independent Observer · 42 场景）**：基于 `docker/docker-compose.yml` 拉起真实 Nginx、PostgreSQL 17、Redis 7.4、MySQL 8.4、双节点 Redpanda（`kafka` + `kafka2`）与 Toxiproxy，支持 `roles` 并发屏障协作与**独立观察者（`post_check`）**校验持久化状态。
  - **Cross-Talk（HTTP/HTTPS/WS/SSE 双向互通层 · 11 场景）**：`keel-runner --http-server`（带 `--audit-file` 运行时审计）与 `go-runner --http-server` 交叉互测，覆盖 HTTP/1.1 Keep-Alive、分块传输、HTTPS TLS 2x2 互通、WebSocket、SSE 与优雅关闭（`ServerShutdown` `/slow-drain`）。
  - **Soak（常驻单进程多轮并发耐久层 · 4 场景）**：通过 `--soak-rounds N --soak-control stdin` 在**同一常驻 Runner 进程**内连续执行多轮并发会话（覆盖 HTTP、PG、Redis 与 SQLite WAL），精确追踪进程内 RSS 增长上限，防隐性内存/句柄慢泄漏。
- **双预言机差分比对（Dual-Oracle Differential）**：以 Go 1.27 标准库及主流驱动（`net/http`、`pgx/v5`、`go-redis/v9`、`go-sql-driver/mysql`、`franz-go`、纯 Go `modernc.org/sqlite` `CGO_ENABLED=0`）作为参考基线，结合场景 `expected` 与 `post_check` 断言进行逐步骤比对。
- **全双端 FD 审计 + Keel 原生运行时堆/句柄审计**：`tck/diff.py` 对 **Keel（含客户端会话与 HTTP Cross-Talk 服务端 `--audit-file`）与 Go（含 `post_check` 独立观察者）** 统一强制执行 `fd_delta == 0` 否决；`runners/keel/src/audit.keel` 接入 `std.internal.rt`（`keel_rt_audit_*`）与 POSIX `fcntl`（`0..1023`），实测 `runtime_audit: true`、`live_bytes_delta == 0`、`live_handles_delta == 0`、`fd_delta == 0`、`live_alloc_delta == 0` 及 `oom_injected`。
- **AI-Agent-First 诊断输出**：`--format json` 为每个失败场景生成不超过 `4KB`（`4096` 字节）的紧凑故障包（含 `failure_kind`、`suspected_layer`、`minimal_diff`、`repro_cmd` 与完整证据文件索引）。

## 场景覆盖矩阵（共 120 个场景）

| 协议 | L1 (Wire-Twin / 本地) | L2 (Docker + Toxiproxy) | Cross-Talk (双向互通) | Soak (并发耐久) | 合计 | 目标包绑定 (`keel-x`、`keel-data` / `keel-stdlib-compat`) |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `http` | 11 | 4 | 11 | 1 | **27** | `std.http` / `std.http`（*active*） |
| `pg` | 12 | 12 | — | 1 | **25** | `x.pg` / `std.pg`（*active*） |
| `redis` | 11 | 10 | — | 1 | **22** | `x.redis` / `std.redis`（*active*） |
| `mysql` | 8 | 9 | — | — | **17** | `x.mysql` / —（*active*） |
| `kafka` | 8 | 7 | — | — | **15** | `x.kafka` / —（*active*） |
| `sqlite` | 13 | — | — | 1 | **14** | `x.sqlite` / —（*active*） |
| **总计** | **63** | **42** | **11** | **4** | **120** | — |

### 协议深度覆盖摘要（全 6 协议 Active）

- **`std.http`（27 场景，*active*）**：WebSocket 帧分片与 Ping 交错、SSE UTF-8/CRLF 跨包切割、HTTPS TLS 2x2 Cross-Talk 与坏证书/SNI 校验、多 `Set-Cookie` 与无包体 `304`、`100-continue`、基于 `ServerShutdown` 的 `/slow-drain` 优雅排空、`4-Worker` Keep-Alive 耐久压测及服务端运行时审计。
- **`x.pg`（25 场景，*active*）**：TLS/`SSLRequest` 握手与拒绝、全类型矩阵与 `NULL` vs 空串、嵌套 `SAVEPOINT`、`LISTEN/NOTIFY` 与 Notice 交错、扩展协议批量管线错误恢复、双角色并发死锁（`40P01`）、`COMMIT` 断连 + Independent Observer 校验。
- **`x.redis`（22 场景，*active*）**：TLS 通信、ACL 多角色权限（`tck_rw` / `tck_ro` 的 `NOPERM` 与 `WRONGPASS`）、Toxiproxy 超时注入、`WATCH/MULTI/EXEC` 并发竞态、`BLPOP` 超时与 Push、Lua `EVAL` 与大块数据、RESP3 `CLIENT TRACKING` 实时推送与 1024 管线边界。
- **`x.mysql`（17 场景，*active*）**：`caching_sha2_password` + TLS、多结果集（`SERVER_MORE_RESULTS_EXISTS`）、预处理参数轮转（`NULL`/空串/`blob`/`uint64`）与 prepare/close 循环、`16MB-1`（`0xFFFFFF`）分包边界、`COMMIT` 断连歧义 + Observer、双角色并发死锁（`1213`）+ Observer。
- **`x.kafka`（15 场景，*active*）**：`gzip`/`snappy`/`lz4`/`zstd` 四压缩编解码矩阵、`null` 值 Tombstone、部分分区 `NotLeaderForPartition` 重试、幂等 ACK 丢失重放 + Observer、双节点 Redpanda（`kafka` + `kafka2`）与双消费者 Cooperative Sticky Rebalance。
- **`x.sqlite`（14 场景，*active*）**：动态库按需加载（`dlopen`/`LoadLibrary`，零 `libsqlite3` 编译期链接依赖；WASM 提供 `BackendUnavailable` 桩），零容器 `fixture.kind: "sqlite"` 覆盖内存/文件/WAL 模式、并发读写（`WAL` reader/writer）、`SQLITE_BUSY` 竞争与超时、嵌套 `SAVEPOINT`、类型矩阵（`NULL`/UTF-8/`BLOB`）、`prepare`/`close` 循环、Independent Observer（`post_check`）持久化/回滚校验、OOM 注入扫描及文件 WAL Soak。

## 快速开始

### 1. 环境预检与目录校验

```bash
# 检查 Python >= 3.14、PyYAML、keelc、Go、Docker 与目标驱动包是否就绪
./bin/tck env
./bin/tck env --driver-target keel-x --format json
./bin/tck env --driver-target keel-data --format json

# 校验全部 120 个场景 YAML 与 44 个 Wire-Twin 注册元数据
./bin/tck validate
python3 -m wire_twins.cli list --json

# 列出可用场景（支持 --protocol 与 --tier {l1,l2,crosstalk,soak}）
./bin/tck discover --protocol pg --tier l1
```

### 2. 运行 L1、SQLite 与 HTTP Cross-Talk（无需 Docker）

```bash
# 运行全 6 协议的 L1 与 Cross-Talk 场景（并强制校验运行时 OOM 与服务端审计）
./bin/tck run --driver-target keel-x --tier l1,crosstalk --protocol http,pg,redis,mysql,kafka,sqlite --strict-runtime-audit

# 单场景快速调试（输出 <=4KB 紧凑 JSON）
./bin/tck run --scenario pg.extended_error_recovery.01 --runner keel --format json
./bin/tck run --scenario sqlite.wal_concurrent_read_write.01 --driver-target keel-x --runner both --format json
```

### 3. 运行 L2 真实服务端与 Soak 测试（Docker Compose）

```bash
# 启动核心容器（http, pg, redis, toxiproxy）或全部容器（含 mysql, 双节点 redpanda）
./bin/tck up --profiles all
# ./bin/tck up --profiles core

# 运行 L2 与 Soak 场景（SQLite Soak 无需容器）
./bin/tck run --driver-target keel-x --tier l2 --protocol http,pg,redis,mysql,kafka --strict-runtime-audit
./bin/tck run --driver-target keel-x --tier soak --protocol http,pg,redis,sqlite --strict-runtime-audit

# 停止并清理容器
./bin/tck down
```

### 4. 运行 TCK 自身单元测试（61 Python + 57 Wire-Twin + 8 Go 测试包）

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s wire_twins -v
(cd runners/go && go test ./...)
```

## CLI 退出码契约

| 退出码 | 含义 |
| ---: | --- |
| `0` | 所有选中场景通过（仅在显式允许时跳过，如配合 `--allow-not-implemented`） |
| `1` | 驱动测试失败（`observation_mismatch`、`sentinel_desync`、`wire_assertion`、`audit_leak`、`not_implemented`） |
| `2` | 环境 / 工具链 / 编译 / Docker / Runner 崩溃或 `audit_unavailable` 等基础设施错误 |
| `3` | CLI 参数错误或场景 / Schema 校验失败（`schema_or_cli`） |

## 目标绑定（`tck.targets.json`）

- **`keel-x`**（默认）：绑定第一方驱动拓扑 `x.pg`、`x.redis`、`x.mysql`、`x.kafka`、`x.sqlite`（位于 `/Users/jihuayu/code/keel/x/<driver>`）与 `std.http`，全部 6 项协议均为 `active`。
- **`keel-data`** 使用相同的六项包绑定，从 `/Users/jihuayu/code/keel` 加载 `keelc` 和 `std/`，从 `/Users/jihuayu/code/keel-data` 加载 `x/`。通过 `--driver-target keel-data` 或 `TCK_DRIVER_TARGET=keel-data` 选择此目标。
- **`keel-stdlib-compat`**（历史兼容）：绑定 `/Users/jihuayu/code/keel` 下的 `std.http`、`std.pg`、`std.redis`。可通过 `--driver-target keel-stdlib-compat` 或环境变量 `TCK_DRIVER_TARGET=keel-stdlib-compat` 切换。

设置 `TCK_KEEL_DATA_ROOT` 可将 `x/` 指向另一个独立检出目录。自定义目标可在 `package_roots.std` 或 `package_roots.x` 中直接指定包根目录，支持 `${keel_root}` 和 `${keel_data_root}` 替换，优先于从检出目录推导的路径。`env --format json` 的 `package_roots` 字段显示实际使用的目录。

```bash
TCK_KEEL_DATA_ROOT=/path/to/keel-data ./bin/tck env --driver-target keel-data --format json
./bin/tck run --driver-target keel-data --scenario sqlite.memory_crud_and_sentinel.01 --runner both --strict-runtime-audit --format json
```

## CI 工作流

[`.github/workflows/tck.yml`](.github/workflows/tck.yml) 自动构建并缓存固定版本的 `keelc` SDK，并分三个矩阵任务执行：
- **L1 and HTTP cross-talk**：校验场景库、运行 Python/Wire-Twin/Go 单元测试，并执行 L1 + Cross-Talk（启用 `--strict-runtime-audit`）门禁。
- **L2 Docker Compose**：拉起 `--profiles all` 全量容器，执行 L2 真实服务端与 Toxiproxy 故障注入门禁。
- **Soak and concurrent sessions**：拉起 `--profiles all` 容器，执行 `soak` 耐久与并发泄漏门禁，并归档 JSON、JUnit XML 与执行产物。
