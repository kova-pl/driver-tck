# Third-Party Notices

This repository contains original TCK source code, tests, and fixtures. It does not vendor third-party library source code. External Go modules are fetched at build time, and external container images are pulled at test runtime; each remains governed by its own license.

## Go Modules

The Go differential oracle under `runners/go` builds against the following direct modules, pinned in `runners/go/go.mod`.

### Mozilla Public License 2.0

- `github.com/go-sql-driver/mysql v1.10.2` is licensed under Mozilla Public License 2.0 (`MPL-2.0`).

`MPL-2.0` is a weak, file-level copyleft license. It is compatible with distributing this repository's original source under `Apache-2.0 OR MIT` because obligations attach to covered MPL files rather than to the larger work. Source files from `go-sql-driver/mysql` must never be vendored into this repository. If compiled Go TCK runner binaries are ever distributed, the source-availability notice requirements in `MPL-2.0` Section 3.2 apply.

### Other Direct Dependencies

| Module | Pinned version | SPDX license |
| --- | --- | --- |
| `github.com/jackc/pgx/v5` | `v5.13.0` | `MIT` |
| `github.com/redis/go-redis/v9` | `v9.24.0` | `BSD-2-Clause` |
| `github.com/twmb/franz-go` | `v1.22.3` | `BSD-3-Clause` |
| `github.com/twmb/franz-go/pkg/kmsg` | `v1.15.1` | `BSD-3-Clause` |
| `github.com/coder/websocket` | `v1.8.14` | `ISC` |
| `modernc.org/sqlite` | `v1.63.0` | `BSD-3-Clause` |
| `modernc.org/libc` | `v1.80.1` | `BSD-3-Clause` |
| `golang.org/x/sys` | `v0.50.0` | `BSD-3-Clause` |

Transitive Go module dependencies are resolved by Go module tooling from `runners/go/go.mod` and `runners/go/go.sum`, and retain their own licenses.

## Container Images

`docker/docker-compose.yml` pulls external container images strictly as local test services. This repository does not redistribute them. The default images are:

- `nginx:1.28-alpine`
- `postgres:17-alpine`
- `redis:7.4-alpine`
- `ghcr.io/shopify/toxiproxy:2.9.0`
- `mysql:8.4`
- `redpandadata/redpanda:v24.3.1`

These tags can be overridden through the image environment variables defined in `docker/docker-compose.yml`.
