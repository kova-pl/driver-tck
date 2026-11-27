# Keel Driver TCK (`keel-driver-tck`)

**`keel-driver-tck`** 是面向 Keel 生态协议驱动（`http`、`pg`、`redis`、`mysql`、`kafka`）的独立**三明治架构兼容性测试套件（Technology Compatibility Kit）**，同时服务于人工开发者、CI 门禁与 AI Coding Agent（参见 [`AGENTS.md`](AGENTS.md)）。

> 架构深潜、Canonical Observation Schema、同连接哨兵（Same-Connection Sentinel）与 `fd_delta` 泄漏审计详情，请阅读 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 核心特性

- **三层测试矩阵（3-Layer Sandwich）**：
  - **L1（Wire-Twin 对抗层）**：零容器依赖的确定性 TCP/TLS 协议孪生体（`wire_twins/`），支持可控 TCP 分片（如 `1,2,3` / `single-byte`）、SCRAM 异常签名、超限帧、畸形响应与断连恢复校验。
  - **L2（真实服务端 + Toxiproxy 故障注入）**：基于 `docker/docker-compose.yml` 拉起真实 Nginx、PostgreSQL 17、Redis 7.4、MySQL 8.4、Redpanda（Kafka）与 Toxiproxy，验证真实协议语义与网络抖动/超时/断连恢复。
  - **Cross-Talk（双向互通层）**：`keel-runner --http-server` 与 `go-runner --http-server` 交叉互测，验证 HTTP/1.1 Keep-Alive、分块传输（chunked）、`HEAD`、`204`/`404` 与优雅关闭。
- **双预言机差分比对（Dual-Oracle Differential）**：以 Go 1.27 标准库及主流驱动（`net/http`、`pgx/v5`、`go-redis/v9`、`go-sql-driver/mysql`、`franz-go`）作为参考基线，结合场景 `expected` 断言进行逐步骤比对。
- **Keel 原生资源泄漏审计**：`runners/keel/src/audit.keel` 在每次执行前后统计 POSIX 文件描述符与句柄计数，强制要求 `fd_delta == 0` 且 `live_alloc_delta == 0`。
- **AI-Agent-First 诊断输出**：`--format json` 为每个失败场景生成不超过 `4KB` 的紧凑故障包（含 `failure_kind`、`suspected_layer`、`minimal_diff`、`repro_cmd` 与完整证据文件索引）。

## 场景覆盖矩阵（共 43 个场景）

| 协议 | L1 (Wire-Twin) | L2 (Docker + Toxiproxy) | Cross-Talk (HTTP 双向) | 合计 | 目标包绑定 (`keel-x` / `keel-stdlib-compat`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `http` | 4 | 2 | 4 | **10** | `std.http` / `std.http` |
| `pg` | 5 | 5 | — | **10** | `x.pg` / `std.pg` |
| `redis` | 5 | 3 | — | **8** | `x.redis` / `std.redis` |
| `mysql` | 5 | 3 | — | **8** | `x.mysql` / *spec_ready* |
| `kafka` | 4 | 3 | — | **7** | `x.kafka` / *spec_ready* |
| **总计** | **23** | **16** | **4** | **43** | — |

## 快速开始

### 1. 环境预检与目录校验

```bash
# 检查 Python 3.14、PyYAML、keelc、Go、Docker 与目标驱动包是否就绪
./bin/tck env
./bin/tck env --driver-target keel-x --format json

# 校验全部 43 个场景 YAML 与 Wire-Twin 注册元数据
./bin/tck validate

# 列出可用场景
./bin/tck discover --protocol pg --tier l1
```

### 2. 运行 L1 与 HTTP Cross-Talk（无需 Docker）

```bash
# 运行 HTTP / PG / Redis 的 L1 与 Cross-Talk 场景
./bin/tck run --tier l1,crosstalk --protocol http,pg,redis

# 单场景快速调试（输出 <=4KB 紧凑 JSON）
./bin/tck run --scenario pg.extended_error_recovery.01 --runner keel --format json

# 仅运行 Go Oracle 验证 spec_ready 协议（MySQL / Kafka）
./bin/tck run --tier l1 --protocol mysql,kafka --runner go --allow-not-implemented
```

### 3. 运行 L2 真实服务端测试（Docker Compose）

```bash
# 启动核心容器（http, pg, redis, toxiproxy）或全部容器（含 mysql, kafka）
./bin/tck up --profiles core
# ./bin/tck up --profiles all

# 运行 L2 场景
./bin/tck run --tier l2 --protocol http,pg,redis

# 停止并清理容器
./bin/tck down
```

### 4. 运行 TCK 自身单元测试

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s wire_twins -v
(cd runners/go && go test ./...)
```

## CLI 退出码契约

| 退出码 | 含义 |
| ---: | --- |
| `0` | 所有选中场景通过（仅在显式传入 `--allow-not-implemented` 时允许跳过 `spec_ready` 场景） |
| `1` | 驱动测试失败（观测值不一致、哨兵失步、Wire-Twin 断言失败、`fd_delta`/`live_alloc_delta` 泄漏或未实现） |
| `2` | 环境 / 工具链 / 编译 / Docker / Runner 崩溃等基础设施错误 |
| `3` | CLI 参数错误或场景 / Schema 校验失败 |

## 目标绑定（`tck.targets.json`）

- **`keel-x`**（默认）：绑定第一方驱动拓扑 `x.pg`、`x.redis`、`x.mysql`、`x.kafka`（位于 `/Users/jihuayu/code/keel/x/<driver>`）与 `std.http`。
- **`keel-stdlib-compat`**（历史兼容）：绑定 `/Users/jihuayu/code/keel` 下的 `std.http`、`std.pg`、`std.redis`。可通过 `--driver-target keel-stdlib-compat` 或环境变量 `TCK_DRIVER_TARGET=keel-stdlib-compat` 切换。

## CI 工作流

[`.github/workflows/tck.yml`](.github/workflows/tck.yml) 自动构建并缓存固定版本的 `keelc` SDK，并分两个矩阵任务执行：
- **L1 and HTTP cross-talk**：校验场景库、运行 Python/Wire-Twin/Go 单元测试，并执行 L1 + Cross-Talk + Go spec-ready 门禁。
- **L2 Docker Compose**：拉起 `--profiles all` 全量容器，执行 L2 真实服务端与 Toxiproxy 故障注入门禁，并归档 JSON、JUnit XML 与执行产物。
