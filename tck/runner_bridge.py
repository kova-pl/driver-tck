"""Build runners, manage fixtures, and record run artifacts for CI."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import replace
from datetime import datetime, timezone
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4
from xml.etree import ElementTree as ET

from .diff import FIELDS, Failure, check_audit, compact_json, compare, failure_packet
from .models import ROOT
from .step_fault import KafkaProduce, MySQLCommit, PostgresCommit, RedisBLPop, relay_fault
from .validator import SchemaError, require_json, validate

COMPOSE = ["docker", "compose", "-f", str(ROOT / "docker/docker-compose.yml")]
PORTS = {"http": 18080, "https": 18443, "pg": 15432, "redis": 16379, "redis_tls": 16380,
         "mysql": 13306, "kafka": 19092}
PROXY_PORTS = {"http": 28080, "https": 28443, "pg": 25432, "redis": 26379, "redis_tls": 26380,
               "mysql": 23306, "kafka": 29092, "kafka_fault": 39192, "kafka2_fault": 39193}
TOXIPROXY = "http://127.0.0.1:8474"
TLS_DIR = ROOT / "docker/tls"
TRUNCATION_ERRORS = {"transport_error", "protocol_violation", "tls_error"}
RSS_TOLERANCE_KB = 8192


class InfraError(RuntimeError):
    """A build, runner, or fixture could not complete the test."""


def _json_file(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        require_json(data)
        return data
    except (OSError, ValueError, RecursionError) as exc:
        raise InfraError(f"cannot read {path.name}: {exc}") from exc


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def write_json(path, data):
    with path.open("x", encoding="utf-8") as handle:
        handle.write(compact_json(data) + "\n")


def _execute(command, *, cwd=ROOT, directory=None, name=None, timeout=120, env=None):
    try:
        if directory is None:
            return subprocess.run(command, cwd=cwd, env=env, capture_output=True,
                                  text=True, encoding="utf-8", errors="replace", timeout=timeout)
        with (directory / f"{name}.stdout").open("xb") as out, (
            directory / f"{name}.stderr"
        ).open("xb") as err:
            return subprocess.run(command, cwd=cwd, env=env, stdout=out, stderr=err, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InfraError(f"{name or command[0]}: {exc}") from exc


def _require_success(result, name, log=None):
    if result.returncode:
        output = (result.stderr or result.stdout or "").strip()
        if not output and log:
            with log.open("rb") as handle:
                handle.seek(max(0, log.stat().st_size - 1000))
                output = handle.read().decode("utf-8", errors="replace").strip()
        raise InfraError(f"{name} exited {result.returncode}" + (f": {output[-1000:]}" if output else ""))


def _output_json(result, name):
    _require_success(result, name)
    try:
        data = json.loads(result.stdout, object_pairs_hook=_unique_object)
        require_json(data)
        return data
    except (ValueError, RecursionError) as exc:
        raise InfraError(f"{name} wrote invalid JSON: {exc}") from exc


def discover_twins():
    command = [sys.executable, "-m", "wire_twins.cli", "list", "--json"]
    entries = _output_json(_execute(command, timeout=15), "wire twin discovery")
    if not isinstance(entries, list):
        raise InfraError("wire twin discovery did not return an array")
    indexed = {}
    for item in entries:
        if (not isinstance(item, dict) or not isinstance(item.get("twin_id"), str)
                or item["twin_id"] in indexed or not isinstance(item.get("description"), str)
                or type(item.get("tls")) is not bool or type(item.get("supports_go_oracle")) is not bool
                or item.get("status", "active") not in ("active", "spec_ready")):
            raise InfraError("wire twin discovery returned invalid or duplicate metadata")
        indexed[item["twin_id"]] = item
    return indexed


def check_twin_metadata(scenario, twins):
    twin_id = scenario.fixture["twin_id"]
    if twin_id not in twins:
        raise SchemaError(f"{scenario.id}: wire twin {twin_id!r} is not registered")
    info = twins[twin_id]
    if info.get("protocol") != scenario.protocol:
        raise SchemaError(f"{scenario.id}: wire twin {twin_id!r} protocol does not match scenario")
    tls = info.get("tls", False) or scenario.fixture.get("bad_cert", False)
    if scenario.fixture.get("tls", tls) != tls:
        raise SchemaError(f"{scenario.id}: fixture.tls does not match wire twin {twin_id!r}")
    if info.get("status") == "spec_ready":
        if scenario.data["driver_maturity"] != "spec_ready":
            raise SchemaError(f"{scenario.id}: active scenario requires an executable twin")
    elif ("go" in scenario.runners and not info["supports_go_oracle"]
          and scenario.data["driver_maturity"] != "spec_ready"):
        raise SchemaError(f"{scenario.id}: wire twin {twin_id!r} does not support the Go oracle")
    return info


def _certificates():
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    with (TLS_DIR / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not all((TLS_DIR / name).is_file() and (TLS_DIR / name).stat().st_size
                   for name in ("ca.pem", "server.crt", "server.key")):
            _require_success(_execute([str(ROOT / "docker/gen-certs.sh"), str(TLS_DIR)], timeout=30),
                             "test certificate generation")
    return TLS_DIR


def compose_action(action, profiles="core", directory=None, services=()):
    profile = "all" if action == "down" else profiles
    command = [*COMPOSE, "--profile", profile, action]
    if action == "up":
        _certificates()
        command += ["--detach", "--wait", "--wait-timeout", "120", *services]
    _require_success(_execute(command, directory=directory, name=f"compose-{action}", timeout=300),
                     f"docker compose {action}", directory / f"compose-{action}.stderr" if directory else None)


@contextmanager
def _background(command, directory, name, *, stdin=None):
    with (directory / f"{name}.stdout").open("xb") as out, (
        directory / f"{name}.stderr"
    ).open("xb") as err:
        try:
            process = subprocess.Popen(command, cwd=ROOT, stdin=stdin, stdout=out, stderr=err, start_new_session=True)
        except OSError as exc:
            raise InfraError(f"cannot start {name}: {exc}") from exc
        try:
            yield process
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()


def _ready(process, path):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if path.is_file():
            result = _json_file(path)
            if (isinstance(result, dict) and result.get("host") == "127.0.0.1"
                    and type(result.get("port")) is int and 0 < result["port"] < 65536):
                return result
            raise InfraError("fixture wrote an invalid ready endpoint")
        if process.poll() is not None:
            raise InfraError(f"fixture exited {process.returncode} before readiness")
        time.sleep(0.02)
    raise InfraError("fixture did not become ready within 10 seconds")


def _wait(process, name, timeout=5):
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise InfraError(f"{name} did not finish within {timeout:g} seconds") from exc


def _shutdown_http(endpoint, timeout):
    address = (endpoint["host"], endpoint["port"])
    if endpoint["tls"]:
        trust = ssl.create_default_context(cafile=endpoint["ca_file"])
        connection = http.client.HTTPSConnection(*address, timeout=timeout, context=trust)
    else:
        connection = http.client.HTTPConnection(*address, timeout=timeout)
    try:
        connection.request("POST", "/shutdown", body=b"")
        response = connection.getresponse()
        if response.status != 200 or response.read(64) != b"stopping":
            raise InfraError("HTTP server did not acknowledge shutdown")
    except (OSError, http.client.HTTPException) as exc:
        raise InfraError(f"HTTP server shutdown: {exc}") from exc
    finally:
        connection.close()


def _toxiproxy(method, path, data=None):
    request = Request(
        TOXIPROXY + path, data=None if data is None else compact_json(data).encode(),
        headers={"Content-Type": "application/json"}, method=method,
    )
    try:
        with urlopen(request, timeout=5) as response:
            return response.read()
    except (URLError, OSError, ValueError) as exc:
        if isinstance(exc, HTTPError):
            exc.close()
            if method == "DELETE" and exc.code == 404:
                return
        raise InfraError(f"Toxiproxy {method} {path}: {exc}") from exc


@contextmanager
def _proxy_toxic(service, definition):
    # Static published proxy listeners are shared by local runs.
    import tempfile

    lock = Path(tempfile.gettempdir()) / f"keel-tck-toxiproxy-{service}.lock"
    with lock.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        name = f"tck-{uuid4().hex}"
        path = f"/proxies/{service}/toxics"
        attempted = False

        def install():
            nonlocal attempted
            attempted = True
            _toxiproxy("POST", path, {"name": name, "toxicity": 1.0, **definition})

        try:
            yield {"host": "127.0.0.1", "port": PROXY_PORTS[service]}, install
        finally:
            if attempted:
                _toxiproxy("DELETE", f"{path}/{name}")


@contextmanager
def _fault(service, definition, delay=None):
    if not definition:
        yield {"host": "127.0.0.1", "port": PORTS[service]}
        return

    with _proxy_toxic(service, definition) as (endpoint, install):
        if delay is None:
            install()
            yield endpoint
            return
        cancelled = Event()
        finished = Event()
        errors = []

        def install_later():
            if not cancelled.wait(delay):
                try:
                    install()
                    finished.set()
                except InfraError as exc:
                    errors.append(exc)

        timer = Thread(target=install_later)
        timer.start()
        try:
            yield endpoint
        finally:
            cancelled.set()
            timer.join()
        if errors:
            raise errors[0]
        if not finished.is_set():
            raise InfraError("session ended before the scheduled Toxiproxy fault")


def _observation(path, runner, request):
    data = _json_file(path)
    try:
        validate(data, "observation")
    except (SchemaError, RecursionError) as exc:
        raise InfraError(f"{runner} observation schema: {exc}") from exc
    if any(data[key] != expected for key, expected in {
        "runner": runner, "scenario_id": request["scenario_id"], "protocol": request["protocol"],
    }.items()):
        raise InfraError(f"{runner} observation identity does not match request")
    if data["status"] == "harness_error":
        raise InfraError(f"{runner} reported harness_error")
    if data["status"] == "completed":
        seen = [(step["id"], step["op"]) for step in data["steps"]]
        requested = [(step["id"], step["op"]) for step in request["steps"]]
        if seen != requested:
            raise InfraError(f"{runner} observation steps do not match request "
                             f"({len(seen)} received, {len(requested)} requested)")
        for step in data["steps"]:
            if (step["outcome"] == "ok") != (step["error_category"] == "none"):
                raise InfraError(f"{runner} step {step['id']} has inconsistent outcome and error_category")
    return data


def _trace_document(path, twin_id, code):
    trace = _json_file(path)
    if (not isinstance(trace, dict) or trace.get("twin_id") != twin_id
            or type(trace.get("ok")) is not bool or code != int(not trace["ok"])
            or not isinstance(trace.get("assertions"), list)
            or any(not isinstance(item, dict) or type(item.get("ok")) is not bool
                   or not isinstance(item.get("name"), str) or not isinstance(item.get("detail"), str)
                   for item in trace["assertions"])
            or any(type(trace.get(key)) is not int or trace[key] < 0 for key in ("bytes_rx", "bytes_tx"))
            or trace["ok"] != all(item["ok"] for item in trace["assertions"])):
        raise InfraError(f"{twin_id} wrote an invalid trace or exited {code}")
    return trace


def _trace(path, twin_id, code):
    trace = _trace_document(path, twin_id, code)
    return next((item for item in trace["assertions"] if not item["ok"]), None)


def _sweep_offsets(total, points):
    # Small prefixes exercise frame headers. Fill the remaining budget with
    # equidistant samples and always include the last possible cut.
    last = total - 1
    fixed = {point for point in (1, 2, 3, 5, 16, last) if 0 < point <= last}
    available = last - len(fixed)
    extra = min(available, max(0, points - len(fixed)))
    samples = set()
    for index in range(1, extra + 1):
        point = index * (available + 1) // (extra + 1)
        for reserved in sorted(fixed):
            if reserved <= point:
                point += 1
        samples.add(point)
    return sorted(fixed | samples)


def _response_ranges(trace, steps):
    ranges = []
    end = 0
    for frame in trace.get("frames", []):
        if frame.get("direction") != "tx":
            continue
        step = frame.get("step_index")
        stop = frame.get("end_offset")
        if (frame.get("start_offset") != end or type(stop) is not int or stop <= end
                or type(step) is not int or not 0 <= step < len(steps) - 1
                or ranges and step < ranges[-1][2]):
            raise InfraError("invalid response offsets or step index in wire twin trace")
        ranges.append((end, stop, step))
        end = stop
    if end != trace["bytes_tx"]:
        raise InfraError("wire twin trace does not assign all response bytes to steps")
    return ranges


def _parallel(items, action):
    if len(items) == 1:
        return [action(*items[0])]
    start = Barrier(len(items))

    def worker(item):
        start.wait(timeout=10)
        return action(*item)

    with ThreadPoolExecutor(max_workers=len(items)) as workers:
        futures = [workers.submit(worker, item) for item in items]
        return [future.result() for future in futures]


def _rss_growth(samples):
    for runner, workers in samples[-1].items():
        for index, current in enumerate(workers):
            if current <= 0:
                return Failure("audit_unavailable", "runner", {
                    "runner": runner, "worker": index + 1, "path": "audit.rss_kb_after",
                    "actual": current,
                })
            baseline = samples[0][runner][index]
            ceiling = baseline + max(RSS_TOLERANCE_KB, baseline // 4)
            if current > ceiling:
                return Failure("audit_leak", "resource_lifetime", {
                    "runner": runner, "worker": index + 1, "path": "audit.rss_kb_after",
                    "expected": {"maximum": ceiling, "baseline": baseline}, "actual": current,
                })
    return None


class SoakRunner:
    def __init__(self, process, directory, runner):
        self.process = process
        self.request = directory / "request.json"
        self.result = directory / "result.json"
        self.log = directory / f"{runner}.stderr"

    @classmethod
    @contextmanager
    def start(cls, binary, directory, runner, rounds):
        directory.mkdir()
        command = [str(binary), "--execute", str(directory / "request.json"),
                   "--output", str(directory / "result.json"), "--soak-rounds", str(rounds),
                   "--soak-control", "stdin"]
        with _background(command, directory, runner, stdin=subprocess.PIPE) as process:
            try:
                yield cls(process, directory, runner)
            finally:
                with suppress(BrokenPipeError):
                    process.stdin.close()
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1)

    def execute(self, request_file, result_file, timeout):
        self.result.unlink(missing_ok=True)
        shutil.copyfile(request_file, self.request)
        try:
            self.process.stdin.write(b"\n")
            self.process.stdin.flush()
        except BrokenPipeError as exc:
            self.finish()
            raise InfraError("soak runner closed its input before the next round") from exc
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            exited = self.process.poll() is not None
            if self.result.is_file():
                shutil.copyfile(self.result, result_file)
                return
            if exited:
                self.finish()
                raise InfraError("soak runner exited without a round observation")
            time.sleep(0.01)
        raise InfraError(f"soak runner did not publish a round observation within {timeout:g} seconds")

    def finish(self):
        _wait(self.process, "soak runner")
        _require_success(self.process, "soak runner", self.log)



def _normalize_staged_x_for_kova(kova_bin: Path, build_dir: Path) -> None:
    x_dir = build_dir / "x"
    if not x_dir.exists():
        return
    if x_dir.is_symlink():
        target = x_dir.resolve()
        x_dir.unlink()
        shutil.copytree(target, x_dir)
    else:
        for child in list(x_dir.iterdir()):
            if child.is_symlink():
                target = child.resolve()
                child.unlink()
                if target.is_dir():
                    shutil.copytree(target, child)
                else:
                    shutil.copy2(target, child)

    if not any(x_dir.rglob("*.keel")) and not any(x_dir.rglob("keel.mod")):
        return

    if (x_dir / "columnar/keel.mod").is_file() and not (x_dir / "columnar/mod.kova").is_file():
        (x_dir / "columnar/mod.kova").write_text(
            'import std.build.{Build}\npub const mod_info = Mod {\n    name: "columnar",\n    version: "0.4.0",\n    kova: "0.4.5",\n    capabilities: [.ffi],\n    links_native: None,\n}\npub fn build(mut b: Build) -> void {\n    let target = b.standard_target()\n    let columnar = b.add_lib(name: "columnar", root: b.path("columnar.kova"), target: target)\n    columnar.add_c_source_files([b.path("native/columnar.c"), b.path("native/arrow.c")], ["-std=c11", "-Os", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden"])\n}\n',
            encoding="utf-8",
        )
        (x_dir / "columnar/keel.mod").unlink(missing_ok=True)
        (x_dir / "columnar/build.keel").unlink(missing_ok=True)
    if (x_dir / "sql/keel.mod").is_file() and not (x_dir / "sql/mod.kova").is_file():
        (x_dir / "sql/mod.kova").write_text(
            'import std.build.{Build}\npub const mod_info = Mod {\n    name: "kova_data_sql",\n    version: "0.4.0",\n    kova: "0.4.5",\n    capabilities: [.ffi],\n}\npub fn build(mut b: Build) -> void {\n    let target = b.standard_target()\n    let sql = b.add_lib(name: "sql", root: b.path("sql.kova"), target: target)\n    sql.add_c_source_files([b.path("native/uuid.c")], ["-std=c11", "-O2"])\n}\n',
            encoding="utf-8",
        )
        (x_dir / "sql/keel.mod").unlink(missing_ok=True)
        (x_dir / "sql/build.keel").unlink(missing_ok=True)
    if (x_dir / "sqlite/keel.mod").is_file() and not (x_dir / "sqlite/mod.kova").is_file():
        (x_dir / "sqlite/mod.kova").write_text(
            'import std.build.{Build}\npub const mod_info = Mod {\n    name: "sqlite",\n    version: "0.4.0",\n    fingerprint: 0x82ce9308470c1b85,\n    kova: "0.4.5",\n    capabilities: [.ffi],\n    links_native: None,\n}\npub fn build(mut b: Build) -> void {\n    let target = b.standard_target()\n    let sqlite = b.add_lib(name: "sqlite", root: b.path("sqlite.kova"), target: target)\n    sqlite.add_c_source_files([b.path("native/rt_sqlite_dyn.c")], ["-std=gnu11", "-O2", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden"])\n}\n',
            encoding="utf-8",
        )
        (x_dir / "sqlite/keel.mod").unlink(missing_ok=True)
        (x_dir / "sqlite/build.keel").unlink(missing_ok=True)
    if (x_dir / "pg/keel.mod").is_file() and not (x_dir / "pg/mod.kova").is_file():
        (x_dir / "pg/mod.kova").write_text(
            'import std.build.{Build}\npub const mod_info = Mod {\n    name: "pg",\n    version: "0.4.0",\n    kova: "0.4.5",\n    capabilities: [.ffi],\n    links_native: None,\n}\npub fn build(mut b: Build) -> void {\n    let target = b.standard_target()\n    let pg = b.add_lib(name: "pg", root: b.path("pg.kova"), target: target)\n    pg.add_c_source_files([b.path("native/batch_copy.c")], ["-std=c11", "-O3", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden"])\n}\n',
            encoding="utf-8",
        )
        (x_dir / "pg/keel.mod").unlink(missing_ok=True)
        (x_dir / "pg/build.keel").unlink(missing_ok=True)

    for kp in list(x_dir.rglob("*.keel")):
        if kp.name == "build.keel":
            continue
        vp = kp.with_suffix(".kova")
        if not vp.exists():
            shutil.copy2(kp, vp)

    def _blank_imports(data: bytes) -> bytes:
        out = bytearray(data)
        i, n = 0, len(out)
        while i < n:
            while i < n and out[i] in (32, 9):
                i += 1
            if i + 1 < n and out[i] == 47 and out[i + 1] == 47:
                while i < n and out[i] != 10:
                    i += 1
                i += 1
                continue
            if out[i:i + 6] == b"import" and i + 6 < n and out[i + 6] in (32, 9):
                d = 0
                while i < n:
                    if out[i] == 123: d += 1
                    elif out[i] == 125 and d > 0: d -= 1
                    elif out[i] == 10 and d == 0: break
                    if out[i] not in (10, 13): out[i] = 32
                    i += 1
            while i < n and out[i] != 10:
                i += 1
            i += 1
        return bytes(out)

    def _scan_end(data: bytes, start: int) -> int:
        i, n, d = start, len(data), 0
        while i < n:
            b = data[i]
            if b in (34, 39):
                q = b; i += 1
                while i < n:
                    if data[i] == 92: i += 2; continue
                    if data[i] == q: i += 1; break
                    i += 1
                continue
            if i + 1 < n and b == 47 and data[i + 1] == 47 and d == 0: break
            if b in (40, 91, 123): d += 1
            elif b in (41, 93, 125):
                if d == 0: break
                d -= 1
            elif d == 0 and b in (10, 13, 59, 44): break
            i += 1
        while i > start and data[i - 1] in (32, 9): i -= 1
        return i

    import re, tempfile
    with tempfile.TemporaryDirectory() as td:
        probe = Path(td) / "p.kova"
        for vp in sorted(x_dir.rglob("*.kova")):
            if vp.name == "mod.kova":
                continue
            data = vp.read_bytes()
            for _ in range(5):
                probe.write_bytes(_blank_imports(data))
                r = subprocess.run([str(kova_bin), "check", "--syntax-only", "--format=json", str(probe)], cwd=td, capture_output=True, text=True)
                if not r.stdout.strip().startswith("{"):
                    break
                diags = json.loads(r.stdout).get("diagnostics", [])
                e920 = {d["offset"]: d for d in diags if d.get("code") == "E0920"}
                e921 = [d for d in diags if d.get("code") == "E0921"]
                if e920:
                    buf = bytearray(data)
                    for off in sorted(e920.keys(), reverse=True):
                        msg = e920[off]["message"]
                        if "`++`" in msg and buf[off:off + 2] == b"++":
                            buf[off:off + 2] = b"+"
                        elif "`::`" in msg and buf[off:off + 2] == b"::":
                            buf[off:off + 2] = b"."
                        elif "`orelse`" in msg and buf[off:off + 6] == b"orelse":
                            j = off + 6
                            while j < len(buf) and buf[j] in (32, 9): j += 1
                            if re.match(rb"^(return|break|continue)\b", bytes(buf[j:j + 16])):
                                end = _scan_end(bytes(buf), j)
                                buf[off:end] = b"?? { " + bytes(buf[j:end]).strip() + b" }"
                            else:
                                buf[off:off + 6] = b"??"
                        elif "`catch |error|`" in msg and buf[off:off + 5] == b"catch":
                            j = off + 5
                            while j < len(buf) and buf[j] in (32, 9, 10, 13): j += 1
                            if j < len(buf) and buf[j] == 124:
                                j += 1
                                while j < len(buf) and buf[j] in (32, 9): j += 1
                                s = j
                                while j < len(buf) and (chr(buf[j]).isalnum() or buf[j] == 95): j += 1
                                ident = bytes(buf[s:j]).decode()
                                while j < len(buf) and buf[j] != 124: j += 1
                                j += 1
                                while j < len(buf) and buf[j] in (32, 9, 10, 13): j += 1
                                if j < len(buf) and buf[j] == 123:
                                    buf[off:j] = b"catch " if ident == "_" else f"catch {ident} ".encode()
                                else:
                                    end = _scan_end(bytes(buf), j)
                                    ex = bytes(buf[j:end]).strip()
                                    pre = b"catch { " if ident == "_" else f"catch {ident} {{ ".encode()
                                    buf[off:end] = pre + ex + b" }"
                    data = bytes(buf)
                    continue
                if e921:
                    rf = subprocess.run([str(kova_bin), "fmt", "--stdin"], input=data, capture_output=True)
                    if rf.returncode == 0 and rf.stdout != data:
                        data = rf.stdout
                        continue
                break
            if vp.name == "db_pool.kova" and b"_sql_query_cgu_anchor" not in data:
                data += b'\nfn _sql_query_cgu_anchor() -> SqlQuery { return sql"SELECT 1" }\n'
            vp.write_bytes(data)
            shutil.copy2(vp, vp.with_suffix(".keel"))


class Suite:
    def __init__(self, target, args):
        self.soak_requests = {}
        self.target = target
        self.args = args
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid4().hex[:12]
        self.root = (Path(args.artifacts_dir).expanduser() if args.artifacts_dir
                     else ROOT / ".tck-artifacts" / self.run_id).resolve()
        if args.junit and Path(args.junit).expanduser().resolve() == self.root / "report.json":
            raise SchemaError("--junit must differ from the run's report.json path")
        self.build_dir = self.root / "build"
        # Existing directories may contain other CI files. Each run still claims
        # its own output paths exclusively and preserves previous run evidence.
        self.root.mkdir(parents=True, exist_ok=True)
        self.build_dir.mkdir()
        self.binaries = {}
        self.capabilities = {}
        self.build_errors = {}
        self.compose_started = set()
        self.compose_errors = {}
        self.twins = None

    def build(self, runner):
        if runner in self.build_errors:
            raise InfraError(self.build_errors[runner])
        if runner in self.binaries:
            return self.binaries[runner]
        output = self.build_dir / f"{runner}-runner"
        if runner == "keel":
            missing = self.target.missing_packages()
            if missing:
                roots = self.target.resolved_package_roots
                locations = [f"{package} in {roots[package.partition('.')[0]]}" for package in missing]
                raise InfraError(f"{self.target.name} is missing {', '.join(locations)}")
            try:
                entry = self.target.stage_kova_runner(self.build_dir)
                if entry.parent == self.build_dir / "src" and self.target.driver_packages.get("pg") == "std.pg":
                    shutil.copy2(ROOT / "runners/kova/unbound/pg_production.kova", entry.parent / "pg_production.kova")
                    shutil.copy2(ROOT / "runners/kova/unbound/pg_production.kova", entry.parent / "pg_production.keel")
            except OSError as exc:
                message = f"cannot stage Kova runner: {exc}"
                self.build_errors[runner] = message
                raise InfraError(message) from exc
            _normalize_staged_x_for_kova(self.target.kova, self.build_dir)
            libc_flags = ["--libc=gnu"] if sys.platform.startswith("linux") else []
            command = [str(self.target.kova), "build", *libc_flags, str(entry),
                       "-o", str(output), f"--global-cache-dir={self.build_dir / 'kova-cache'}"]
            cwd = self.build_dir
            cache_dir = str(self.build_dir / "kova-cache")
            env = os.environ | {
                "KOVA_CACHE_DIR": cache_dir,
                "KEEL_CACHE_DIR": cache_dir,
                "KEEL_LOCAL_CACHE_DIR": cache_dir,
                "KEEL_GLOBAL_CACHE_DIR": cache_dir,
                "KEEL_CGU_COUNT": "1",
            }
        else:
            command = ["go", "build", "-mod=readonly", "-o", str(output), "./cmd/go-runner"]
            cwd = self.target.go_runner
            env = None
        try:
            write_json(self.build_dir / f"{runner}.command.json", {"argv": command, "cwd": str(cwd)})
            result = _execute(command, cwd=cwd, directory=self.build_dir, name=runner, timeout=600, env=env)
            _require_success(result, f"{runner} build", self.build_dir / f"{runner}.stderr")
            caps_result = _execute([str(output), "--capabilities"], timeout=15)
            (self.build_dir / f"{runner}.capabilities.stdout").write_text(caps_result.stdout, encoding="utf-8")
            (self.build_dir / f"{runner}.capabilities.stderr").write_text(caps_result.stderr, encoding="utf-8")
            caps = _output_json(caps_result, f"{runner} --capabilities")
            if (not isinstance(caps, dict) or caps.get("runner") != runner
                    or caps.get("schema_version") != "1.0" or not isinstance(caps.get("version"), str)
                    or not isinstance(caps.get("protocols"), dict)):
                raise InfraError(f"invalid {runner} capabilities")
        except InfraError as exc:
            self.build_errors[runner] = str(exc)
            raise
        self.binaries[runner] = output
        self.capabilities[runner] = caps["protocols"]
        return output

    def check_capabilities(self, runner, protocol):
        self.build(runner)
        metadata = self.capabilities[runner].get(protocol)
        if (not isinstance(metadata, dict) or metadata.get("status") not in ("active", "not_implemented")
                or not isinstance(metadata.get("features"), list)
                or any(not isinstance(feature, str) for feature in metadata["features"])):
            raise InfraError(f"{runner} capabilities lack a valid {protocol} entry")
        return metadata["status"] == "active"

    def _start_service(self, service, fault, profile):
        required = {service}
        if service == "kafka":
            required.add("kafka2")
        if fault:
            required.add("toxiproxy")
        if required <= self.compose_started:
            return
        key = tuple(sorted(required))
        if key in self.compose_errors:
            raise InfraError(self.compose_errors[key])
        logs = self.root / ("compose-" + "-".join(key))
        logs.mkdir()
        try:
            compose_action("up", profile, logs, key)
        except InfraError as exc:
            self.compose_errors[key] = str(exc)
            raise
        self.compose_started.update(required)

    def _twin_metadata(self, scenario):
        if self.twins is None:
            self.twins = discover_twins()
            write_json(self.root / "wire_twins.json", list(self.twins.values()))
        return check_twin_metadata(scenario, self.twins)

    def _request(self, binary, runner, request, directory, suffix="", *, extra_args=()):
        request_file = directory / f"request{suffix}.json"
        result_file = directory / f"{runner}.result{suffix}.json"
        write_json(request_file, request)
        timeout = max(15, len(request["steps"]) * request["target"]["timeout_ms"] / 1000 + 5)
        persistent = self.soak_requests.get(directory) if not suffix and not extra_args else None
        if persistent:
            persistent.execute(request_file, result_file, timeout)
        else:
            result = _execute([str(binary), "--execute", str(request_file), "--output", str(result_file), *extra_args],
                              directory=directory, name=f"{runner}{suffix}", timeout=timeout)
            _require_success(result, f"{runner} --execute", directory / f"{runner}{suffix}.stderr")
        return _observation(result_file, runner, request)

    def _run_twin(self, scenario, runner, namespace, directory, *, truncate_at=None, truncate_step=None, oom_after=None):
        fixture = scenario.fixture
        info = self.twins[fixture["twin_id"]]
        ready, trace = directory / "ready.json", directory / "twin.trace.json"
        seconds = fixture.get("timeout_sec", 15)
        command = [
            sys.executable, "-m", "wire_twins.cli", "serve", "--twin", info["twin_id"],
            "--port", "0", "--ready-file", str(ready), "--trace-file", str(trace),
            "--fragment-pattern", ",".join(map(str, fixture.get("fragment_pattern", [1, 2, 3]))),
            "--timeout-sec", str(seconds),
        ]
        if truncate_at is not None:
            command += ["--truncate-at", str(truncate_at)]
            if truncate_step is not None:
                command += ["--truncate-step", str(truncate_step)]
        if runner == "go" and scenario.protocol == "kafka":
            command.append("--go-oracle")
        bad_cert = fixture.get("bad_cert", False)
        if bad_cert:
            command.append("--bad-cert")
        tls = fixture.get("tls", info["tls"] or bad_cert)
        with ExitStack() as resources:
            if tls:
                tls_dir = resources.enter_context(TemporaryDirectory(prefix="tls-", dir=directory))
                command += ["--tls-dir", tls_dir]
            process = resources.enter_context(_background(command, directory, "twin"))
            endpoint = _ready(process, ready)
            if (endpoint.get("twin_id") != info["twin_id"] or endpoint.get("tls") is not tls
                    or not isinstance(endpoint.get("ca_file"), str)
                    or (tls and not Path(endpoint["ca_file"]).is_file())):
                raise InfraError("wire twin ready file does not match registered metadata")
            request = scenario.request({key: endpoint[key] for key in ("host", "port", "tls", "ca_file")}, namespace)
            flags = {} if oom_after is None else {"extra_args": ("--oom-fail-after", str(oom_after))}
            observation = self._request(self.binaries[runner], runner, request, directory, **flags)
            if observation["status"] != "completed":
                return request, observation, None
            if oom_after is not None and any(step["error_category"] == "oom" for step in observation["steps"]):
                # Let a twin that saw EOF finish writing its trace before teardown.
                try:
                    process.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    pass
                return request, observation, None
            code = _wait(process, "wire twin", seconds + 2)
            document = _trace_document(trace, info["twin_id"], code)
            assertion = next((item for item in document["assertions"] if not item["ok"]), None)
            if truncate_at is not None and (
                document["bytes_tx"] != truncate_at or not any(
                    item["name"] == "prefix_truncated" and item["ok"] for item in document["assertions"]
                )
            ):
                raise InfraError(f"wire twin did not confirm truncation at {truncate_at} bytes")
        return request, observation, assertion

    def _run_http(self, scenario, runner, namespace, directory):
        fixture = scenario.fixture
        server = fixture["runner"]
        ready = directory / "ready.json"
        timeout_ms = scenario.data.get("target", {}).get("timeout_ms", 5000)
        operations = scenario.steps[1:-1]
        count = len(operations)
        drain_index = None
        keep_alive = bool(operations) and any(
            item["id"] == operations[-1]["id"] and item.get("conn_alive_after") is True
            for item in scenario.expectations(namespace)
        )
        if fixture.get("graceful_drain"):
            drain_index = next((index for index, step in enumerate(operations, 1)
                                if step.get("path") == "/slow-drain"), None)
            if drain_index is None:
                raise InfraError("graceful drain requires a /slow-drain request")
            # The server's request limit initiates shutdown on the slow request.
            count = drain_index
        elif keep_alive:
            # Leave the final observed response untouched by the request limit.
            count += 1
        command = [
            str(self.build(server)), "--http-server", "--port", "0", "--ready-file", str(ready),
            "--max-requests", str(count), "--timeout-ms", str(timeout_ms * max(2, count)),
        ]
        features = self.capabilities.get(server, {}).get("http", {}).get("features", ())
        audit_path = directory / f"{server}-server.audit.json" if "server_runtime_audit" in features else None
        if audit_path is not None:
            command += ["--audit-file", str(audit_path)]
        tls = {}
        if fixture.get("tls"):
            certificates = _certificates()
            command += ["--tls-cert", str(certificates / "server.crt"), "--tls-key", str(certificates / "server.key")]
            tls = {"tls": True, "ca_file": str(certificates / "ca.pem")}
        with _background(command, directory, f"{server}-server") as process:
            endpoint = _ready(process, ready)
            if endpoint.get("runner") != server:
                raise InfraError("HTTP ready file reports the wrong runner")
            request = scenario.request({key: endpoint[key] for key in ("host", "port")} | tls, namespace)
            obs = self._request(self.binaries[runner], runner, request, directory)
            assertion = None
            if obs["status"] == "completed" and (
                drain_index is not None or all(step["outcome"] == "ok" for step in obs["steps"])
            ):
                if drain_index is None and keep_alive:
                    _shutdown_http(request["target"], timeout_ms / 1000)
                if _wait(process, "HTTP server") != 0:
                    raise InfraError("HTTP fixture exited unsuccessfully")
                if drain_index is not None:
                    drain = request["steps"][drain_index]
                    expected = [{"id": drain["id"], "outcome": "ok", "http_response": {"status": 200, "body": "drained"}}]
                    assertion = compare(request, {runner: obs}, expected)
                if audit_path is not None:
                    audit = _json_file(audit_path)
                    if not isinstance(audit, dict):
                        raise InfraError(f"invalid {server} HTTP server audit")
                    if failure := check_audit(audit, require_runtime=True):
                        assertion = replace(failure, detail={**failure.detail, "runner": server, "participant": "server"})
            elif process.poll() not in (0, None):
                raise InfraError(f"{server} HTTP fixture exited {process.returncode}")
        return request, obs, assertion

    def _prepare_compose(self, scenario, namespace, directory):
        fixture = scenario.fixture
        service = fixture["service"]
        profile = fixture.get("profile", "all" if service in {"kafka", "mysql"} else "core")
        self._start_service(service, fixture.get("fault"), profile)
        tls = fixture.get("tls", scenario.data.get("target", {}).get("tls", False))
        listener = {"http": "https", "redis": "redis_tls"}.get(service, service) if tls else service
        endpoint = {"host": "127.0.0.1", "port": PORTS[listener], "tls": tls}
        if tls and not scenario.data.get("target", {}).get("ca_file"):
            endpoint["ca_file"] = str(_certificates() / "ca.pem")
        if service == "kafka":
            topic = scenario.request({}, namespace)["target"]["topic"]
            concurrency = scenario.data.get("concurrency", {})
            partitions = int(concurrency["workers"]) if concurrency.get("mode") == "roles" else 1
            result = _execute([*COMPOSE, "exec", "-T", "kafka", "rpk", "topic", "create", topic,
                               "--partitions", str(partitions),
                               "--replicas", "1", "-X", "brokers=127.0.0.1:9092"],
                              directory=directory, name="kafka-setup", timeout=20)
            _require_success(result, "Kafka topic initialization", directory / "kafka-setup.stderr")
        if "setup" in fixture:
            setup = scenario.request(endpoint, namespace, setup=True)
            setup_result = self._request(self.build("go"), "go", setup, directory, ".setup")
            if setup_result["status"] != "completed" or any(
                step["outcome"] != "ok" for step in setup_result["steps"]
            ):
                raise InfraError(f"Go oracle could not initialize {service} fixture")
        return listener, endpoint

    def _post_check(self, scenario, endpoint, namespace, directory):
        request = scenario.request(endpoint, namespace, observer=True)
        expected = scenario.observer_expectations(namespace)
        projections = {item["id"]: item for item in expected}
        expected = [{"outcome": "ok", **projections.get(step["id"], {}), "id": step["id"]}
                    for step in request["steps"]]
        try:
            observation = self._request(self.build("go"), "go", request, directory, ".post_check")
            if observation["status"] != "completed":
                raise InfraError(f"independent observer reported {observation['status']}")
            failure = compare(request, {"go": observation}, expected)
            if failure:
                return replace(failure, layer="observer", detail=failure.detail | {"reference": "post_check"})
        except (InfraError, OSError) as exc:
            return Failure("infrastructure", "observer", {"message": str(exc), "reference": "post_check"})
        return None

    @contextmanager
    def _step_fault(self, scenario, workers, listener, direct, fault, trigger):
        operations = {"pg": "pg.commit", "mysql": "mysql.commit", "kafka": "kafka.produce", "redis": "redis.blpop"}
        matching = [step["id"] for step in workers[0][0].steps if step["op"] == operations.get(listener)]
        fault_type = "latency" if listener == "redis" else "reset_peer"
        if (len(workers) != 1 or direct["tls"] or fault["type"] != fault_type
                or fault["stream"] != "downstream" or trigger not in matching
                or listener == "kafka" and len(matching) != 1):
            raise InfraError(f"unsupported fault_after_step {trigger!r}; use a downstream reset on a "
                             "plaintext commit or a single produce, downstream latency on Redis BLPOP, "
                             "or a delay such as 'after 150ms'")
        timeout = scenario.data.get("target", {}).get("timeout_ms", 5000) / 1000
        with ExitStack() as stack:
            if listener == "kafka":
                # Kafka clients follow broker addresses from Metadata, so
                # every advertised listener in this pair must point to us.
                routes = [
                    (port, *stack.enter_context(_proxy_toxic(proxy, fault)))
                    for port, proxy in ((29192, "kafka_fault"), (29193, "kafka2_fault"))
                ]
                endpoint = stack.enter_context(relay_fault(routes, KafkaProduce, timeout, multi_connection=True))
            else:
                protocol = {"pg": PostgresCommit, "mysql": MySQLCommit, "redis": RedisBLPop}[listener]
                step_index = matching.index(trigger) + 1
                routes = [(0, *stack.enter_context(_proxy_toxic(listener, fault)))]
                endpoint = stack.enter_context(relay_fault(routes, lambda: protocol(step_index), timeout))
            yield endpoint

    def _run_compose_group(self, scenario, runner, namespace, directory, workers):
        listener, direct = self._prepare_compose(scenario, namespace, directory)
        fault = scenario.fixture.get("fault")
        trigger = scenario.fixture.get("fault_after_step")
        timing = re.fullmatch(r"(?:after\s+)?(\d+)\s*ms", trigger) if trigger else None

        def execute(worker, worker_dir):
            request = worker.request(endpoint, namespace)
            result = self._request(self.binaries[runner], runner, request, worker_dir)
            return request, result, None

        observer_failure = None
        try:
            if trigger and not timing:
                context = self._step_fault(scenario, workers, listener, direct, fault, trigger)
            elif timing:
                context = _fault(listener, fault, int(timing[1]) / 1000)
            else:
                context = _fault(listener, fault)
            with context as proxy:
                endpoint = direct | proxy
                results = _parallel(workers, execute)
        finally:
            if "post_check" in scenario.fixture:
                observer_failure = self._post_check(scenario, direct, namespace, directory)
                if observer_failure:
                    write_json(directory / "post_check.failure.json", observer_failure.detail)
        return results, observer_failure

    def _run_compose(self, scenario, runner, namespace, directory):
        results, observer_failure = self._run_compose_group(
            scenario, runner, namespace, directory, [(scenario, directory)],
        )
        request, observation, _ = results[0]
        return request, observation, observer_failure

    def _run_sqlite_group(self, scenario, runner, namespace, directory, workers, *, oom_after=None):
        fixture = scenario.fixture
        flags = () if oom_after is None else ("--oom-fail-after", str(oom_after))
        with ExitStack() as stack:
            endpoint = {"database": ":memory:"}
            if fixture["mode"] == "file":
                scratch = Path(stack.enter_context(TemporaryDirectory(prefix=f"{namespace}-", dir=directory)))
                endpoint["database"] = str(scratch / "tck.db")
                if any(role.get("sync") for role in scenario.data.get("concurrency", {}).get("roles", [])):
                    endpoint["sqlite_sync_dir"] = str(scratch)
                if fixture.get("setup") or fixture.get("wal") or fixture.get("read_only"):
                    # Initialize WAL before opening any role connections, and seed
                    # the file in a writable session when the primary is read-only.
                    setup = scenario.request(endpoint | {"read_only": False}, namespace, setup=True)
                    observation = self._request(self.build("go"), "go", setup, directory, ".setup")
                    expected = [{"id": step["id"], "outcome": "ok"} for step in setup["steps"]]
                    if observation["status"] != "completed":
                        raise InfraError("Go oracle could not initialize SQLite fixture")
                    if failure := compare(setup, {"go": observation}, expected):
                        raise InfraError(f"SQLite fixture setup failed: {compact_json(failure.detail)}")

            def execute(worker, worker_dir):
                request = worker.request(endpoint, namespace)
                observation = self._request(self.binaries[runner], runner, request, worker_dir, extra_args=flags)
                return request, observation, None

            results = _parallel(workers, execute)
            observer_failure = None
            if (oom_after is None and "post_check" in fixture
                    and all(result["status"] == "completed" for _, result, _ in results)):
                observer_failure = self._post_check(scenario, endpoint | {"read_only": True}, namespace, directory)
                if observer_failure:
                    write_json(directory / "post_check.failure.json", observer_failure.detail)
        return results, observer_failure

    def _repro(self, scenario):
        command = [str(ROOT / "bin/tck"), "run", "--scenario", scenario.id,
                   "--runner", self.args.runner, "--driver-target", self.target.name]
        if getattr(self.args, "kova", None) or getattr(self.args, "keelc", None):
            command += ["--kova", str(self.target.kova)]
        if self.args.allow_not_implemented:
            command.append("--allow-not-implemented")
        if getattr(self.args, "strict_runtime_audit", False):
            command.append("--strict-runtime-audit")
        return shlex.join(command)

    def _artifact_paths(self, directory, runners):
        paths = {"scenario_dir": str(directory.relative_to(self.root)), "build_dir": "build"}
        if (directory / "rss.json").is_file():
            paths["rss"] = str((directory / "rss.json").relative_to(self.root))
        for runner in runners:
            runner_dir = directory / runner
            for name, filename in ((f"{runner}_request", "request.json"),
                                   (f"{runner}_result", f"{runner}.result.json"),
                                   (f"{runner}_trace", "twin.trace.json"),
                                   ("keel_server_audit", "keel-server.audit.json"),
                                   (f"{runner}_observer", "go.result.post_check.json")):
                path = runner_dir / filename
                if path.is_file():
                    paths[name] = str(path.relative_to(self.root))
                    if filename == "request.json":
                        paths.setdefault("request", paths[name])
                    if filename == "twin.trace.json":
                        paths.setdefault("twin_trace", paths[name])
        return paths

    def _scenario(self, scenario, runners, directory):
        kind = scenario.fixture["kind"]
        info = self._twin_metadata(scenario) if kind == "twin" else None
        if info and info.get("status") != "spec_ready" and "go" in runners and not info["supports_go_oracle"]:
            message = f"wire twin {scenario.fixture['twin_id']} does not support the Go oracle"
            if not self.args.allow_not_implemented:
                return Failure("not_implemented", "wire_twin", {"runner": "go", "message": message}), None
            runners = [runner for runner in runners if runner != "go"]
            if not runners:
                return None, message
        participating = list(runners)
        if kind == "http_server":
            participating.append(scenario.fixture["runner"])
        for runner in participating:
            if not self.check_capabilities(runner, scenario.protocol):
                return self._unsupported(scenario, runner)
        if info and info.get("status") == "spec_ready":
            message = f"wire twin {scenario.fixture['twin_id']}: not_implemented"
            if self.args.allow_not_implemented:
                return None, message
            return Failure("infrastructure", "wire_twin", {"message": message}), None
        rounds = int(scenario.data.get("soak_rounds", 1))
        if rounds == 1 and scenario.tier != "soak":
            failure, skipped, _ = self._round(scenario, runners, directory)
            return failure, skipped
        return self._soak(scenario, runners, directory, rounds)

    def _soak(self, scenario, runners, directory, rounds):
        samples = []
        failure = skipped = None
        count = int(scenario.data.get("concurrency", {}).get("workers", 1))
        with ExitStack() as stack:
            persistent = {runner: [stack.enter_context(SoakRunner.start(
                self.binaries[runner], directory / f"soak-{runner}-{index + 1:02d}", runner, rounds,
            )) for index in range(count)] for runner in runners}
            stack.callback(lambda: self.soak_requests.clear())
            pids = {runner: [worker.process.pid for worker in workers] for runner, workers in persistent.items()}
            for index in range(1, rounds + 1):
                round_dir = directory / f"round-{index:04d}"
                round_dir.mkdir()
                failure, skipped, rss = self._round(scenario, runners, round_dir, persistent=persistent)
                if failure or skipped:
                    if failure:
                        failure = replace(failure, detail={"round": index, **failure.detail})
                    break
                samples.append(rss)
                if failure := _rss_growth(samples):
                    failure = replace(failure, detail={"round": index, **failure.detail})
                    break
            if not failure and not skipped:
                for workers in persistent.values():
                    for worker in workers:
                        worker.finish()
        write_json(directory / "rss.json", {"rss_kb_after": samples, "final_rss_kb_after": samples[-1] if samples else {},
                                           "runner_pids": pids, "tolerance_kb": RSS_TOLERANCE_KB})
        return failure, skipped

    def _workers(self, scenario, directory):
        concurrency = scenario.data.get("concurrency")
        if not concurrency:
            return [(scenario, directory)]
        roles = concurrency.get("roles", [])
        barrier = str(directory / "barrier")
        workers = []
        for index in range(int(concurrency["workers"])):
            worker = scenario
            if roles:
                role = roles[index]
                if scenario.protocol == "sqlite":
                    sync = role.get("sync", {})
                    steps = [step | sync.get(step["id"], {}) for step in role["steps"]]
                else:
                    steps = [
                        {"role": role["name"], **step, "barrier_file": barrier}
                        if step["op"] == "kafka.rebalance_sync" else step
                        for step in role["steps"]
                    ]
                worker = replace(scenario, data=scenario.data | {"steps": steps, "expected": role["expected"]})
            worker_dir = directory / f"worker-{index + 1:02d}"
            worker_dir.mkdir()
            workers.append((worker, worker_dir))
        return workers

    def _round(self, scenario, runners, directory, *, persistent=None):
        kind = scenario.fixture["kind"]
        results = {}
        auxiliary = None
        rss = {}
        for runner in runners:
            runner_dir = directory / runner
            runner_dir.mkdir()
            namespace = f"tck_{uuid4().hex[:16]}"
            workers = self._workers(scenario, runner_dir)
            if persistent is not None:
                self.soak_requests = {path: process for (_, path), process in zip(workers, persistent[runner])}
            if kind == "compose" and len(workers) > 1:
                runs, observer_failure = self._run_compose_group(scenario, runner, namespace, runner_dir, workers)
                auxiliary = auxiliary or observer_failure
            elif kind == "sqlite":
                runs, observer_failure = self._run_sqlite_group(scenario, runner, namespace, runner_dir, workers)
                auxiliary = auxiliary or observer_failure
            else:
                method = {"twin": self._run_twin, "compose": self._run_compose, "http_server": self._run_http}[kind]
                runs = _parallel(workers, lambda worker, path: method(worker, runner, namespace, path))
            results[runner] = []
            for (worker, worker_dir), (request, observation, assertion) in zip(workers, runs):
                if observation["status"] == "not_implemented":
                    failure, skipped = self._unsupported(scenario, runner)
                    return auxiliary or failure, skipped if auxiliary is None else None, rss
                if assertion and auxiliary is None:
                    auxiliary = assertion if isinstance(assertion, Failure) else self._wire_failure(runner, assertion)
                rss.setdefault(runner, []).append(observation["audit"]["rss_kb_after"])
                results[runner].append((worker, worker_dir, namespace, request, observation))

        for index, group in enumerate(zip(*results.values())):
            request = group[0][-2]
            observations = {runner: result[-1] for runner, result in zip(results, group)}
            expected = {runner: worker.expectations(namespace)
                        for runner, (worker, _, namespace, _, _) in zip(results, group)}
            namespaces = {runner: result[2] for runner, result in zip(results, group)} if kind == "compose" else None
            diff = compare(request, observations, expected_by_runner=expected, namespaces=namespaces)
            if diff:
                failure = (diff if diff.kind in {"audit_leak", "audit_unavailable", "sentinel_desync"}
                           else auxiliary or diff)
                if len(results[runners[0]]) > 1:
                    failure = replace(failure, detail={"worker": index + 1, **failure.detail})
                return failure, None, rss
        if auxiliary:
            return auxiliary, None, rss

        if sweep := scenario.fixture.get("sweep"):
            for runner, sessions in results.items():
                if sweep == "oom_alloc" and runner != "keel":
                    continue
                for worker, worker_dir, namespace, _, baseline in sessions:
                    failure, skipped = self._sweep(worker, runner, namespace, worker_dir, baseline)
                    if failure or skipped:
                        return failure, skipped, rss
            if sweep == "oom_alloc" and "keel" not in results:
                return Failure("not_implemented", "runner", {"message": "OOM sweep requires the Keel runner"}), None, rss
        return None, None, rss

    @staticmethod
    def _wire_failure(runner, assertion):
        return Failure("wire_assertion", "wire_twin", {
            "runner": runner, "assertion": assertion["name"], "detail": assertion["detail"],
        })

    def _sweep(self, scenario, runner, namespace, directory, baseline):
        sweep = scenario.fixture["sweep"]
        points = int(scenario.fixture.get("sweep_points", 12))
        if sweep == "prefix_truncation":
            trace = _json_file(directory / "twin.trace.json")
            total = trace["bytes_tx"]
            if total < 2:
                raise InfraError(f"truncation probe sent only {total} response bytes")
            offsets = _sweep_offsets(total, points)
            ranges = _response_ranges(trace, baseline["steps"])
            option = "truncate_at"
        else:
            offsets = range(points)
            option = "oom_after"
        injected = 0
        for offset in offsets:
            trial = directory / f"{sweep}-{offset}"
            trial.mkdir()
            try:
                affected = None
                flags = {option: offset}
                if sweep == "prefix_truncation":
                    affected = next(step for start, stop, step in ranges if start <= offset < stop)
                    flags["truncate_step"] = affected
                if scenario.fixture["kind"] == "sqlite":
                    runs, _ = self._run_sqlite_group(scenario, runner, namespace, trial, [(scenario, trial)], **flags)
                    request, result, assertion = runs[0]
                else:
                    request, result, assertion = self._run_twin(scenario, runner, namespace, trial, **flags)
                if affected is not None and result["status"] == "completed":
                    cut = _json_file(trial / "twin.trace.json").get("truncation")
                    if cut != {"offset": offset, "step_index": affected}:
                        raise InfraError(f"wire twin cut at {offset} did not match baseline exchange {affected}")
                failure, skipped = self._check_sweep(
                    scenario, runner, request, result, assertion, baseline, affected=affected,
                )
                if sweep == "oom_alloc":
                    injected += result["audit"].get("oom_injected", 0)
            except (InfraError, OSError) as exc:
                failure = Failure("infrastructure", "harness", {"message": str(exc)})
                skipped = None
            if failure:
                return replace(failure, detail={"runner": runner, option: offset, **failure.detail}), None
            if skipped:
                return None, skipped
        if sweep == "oom_alloc" and not injected:
            return Failure("audit_unavailable", "runner", {
                "path": "audit.oom_injected", "expected": "at least one injected failure", "actual": 0,
            }), None
        return None, None

    def _check_sweep(self, scenario, runner, request, result, assertion, baseline, *, affected=None):
        if result["status"] != "completed":
            return self._unsupported(scenario, runner)
        sweep = scenario.fixture["sweep"]
        audit = result["audit"]
        if failure := check_audit(audit, managed_heap=runner == "go"):
            return failure, None
        categories = [step["error_category"] for step in result["steps"]]
        original = [step["error_category"] for step in baseline["steps"]]
        errors = [category for category, prior in zip(categories, original)
                  if category != "none" and category != prior]
        if sweep == "prefix_truncation":
            if assertion:
                return self._wire_failure(runner, assertion), None
            earlier = [{"id": step["id"], **{field: step[field] for field in FIELDS}}
                       for step in baseline["steps"][:affected]]
            if failure := compare(request | {"steps": request["steps"][:affected]}, {runner: result}, earlier):
                return failure, None
            step = result["steps"][affected]
            if step["outcome"] != "err" or step["error_category"] not in TRUNCATION_ERRORS:
                return Failure("observation_mismatch", scenario.protocol, {
                    "step": step["id"], "path": "error_category", "expected": sorted(TRUNCATION_ERRORS),
                    "actual": step["error_category"],
                }), None
            for step in result["steps"][affected + 1:]:
                category = step["error_category"]
                if category not in TRUNCATION_ERRORS | {"closed", "none"}:
                    return Failure("observation_mismatch", scenario.protocol, {
                        "step": step["id"], "path": "error_category", "actual": category,
                    }), None
            return None, None

        injected = audit.get("oom_injected")
        if audit.get("runtime_audit") is False and injected == 0:
            if not getattr(self.args, "strict_runtime_audit", False):
                return None, "Keel runner reports no runtime OOM instrumentation"
        if failure := check_audit(audit, require_runtime=True):
            return failure, None
        if injected is None:
            return Failure("audit_unavailable", "runner", {"path": "audit.oom_injected", "actual": None}), None
        if injected or "oom" in categories:
            if injected != 1 or not errors or errors[0] != "oom":
                return Failure("observation_mismatch", scenario.protocol, {
                    "path": "steps.error_category", "expected": "oom followed by clean closure", "actual": errors,
                    "oom_injected": injected,
                }), None
            first = categories.index("oom")
            for index, step in enumerate(result["steps"][first:], first):
                category = "none" if step["op"] == "close" else ("oom" if index == first else "closed")
                required = {"error_category": category, "outcome": "ok" if category == "none" else "err",
                            "conn_alive_after": False}
                for field, expected in required.items():
                    if step[field] != expected:
                        return Failure("observation_mismatch", scenario.protocol, {
                            "step": step["id"], "path": field, "expected": expected, "actual": step[field],
                            "oom_injected": injected,
                        }), None
            return None, None
        expected = [{"id": step["id"], **{field: step[field] for field in FIELDS}}
                    for step in baseline["steps"]]
        return (self._wire_failure(runner, assertion) if assertion else
                compare(request, {runner: result}, expected)), None

    def _unsupported(self, scenario, runner):
        if (self.args.allow_not_implemented and runner == "keel"
                and scenario.data["driver_maturity"] == "spec_ready"):
            return None, f"{runner}: not_implemented"
        return Failure("not_implemented", "driver", {"runner": runner}), None

    def run(self, selections):
        results = []
        exit_code = 0
        for scenario, runners in selections:
            directory = self.root / scenario.id
            directory.mkdir()
            try:
                failure, skipped = self._scenario(scenario, runners, directory)
            except (InfraError, OSError) as exc:
                failure = Failure("infrastructure", "harness", {"message": str(exc)})
                skipped = None
            artifacts = self._artifact_paths(directory, runners)
            if failure:
                result = failure_packet(scenario, failure, self._repro(scenario), artifacts)
                exit_code = max(exit_code, 2 if failure.kind in {"infrastructure", "audit_unavailable"} else 1)
            else:
                result = {
                    "scenario_id": scenario.id, "protocol": scenario.protocol, "tier": scenario.tier,
                    "status": "skipped" if skipped else "passed", "artifacts": artifacts,
                }
                if skipped:
                    result["reason"] = skipped
            results.append(result)
        counts = Counter(result["status"] for result in results)
        report = {
            "schema_version": "1.0", "run_id": self.run_id, "driver_target": self.target.name,
            "artifacts_dir": str(self.root), "exit_code": exit_code,
            "summary": {status: counts[status] for status in ("passed", "failed", "skipped")},
            "scenarios": results,
        }
        if self.args.junit:
            try:
                write_junit(self.args.junit, report)
            except OSError as exc:
                report.update(exit_code=2, junit_error=str(exc))
        validate(report, "report")
        write_json(self.root / "report.json", report)
        return report


def write_junit(path, report):
    scenarios = report["scenarios"]
    errors = {"infrastructure", "audit_unavailable"}
    count_errors = sum(item.get("failure_kind") in errors for item in scenarios)
    summary = report["summary"]
    suite = ET.Element("testsuite", name="keel-driver-tck", tests=str(len(scenarios)),
                       failures=str(summary["failed"] - count_errors), errors=str(count_errors),
                       skipped=str(summary["skipped"]))
    for item in scenarios:
        case = ET.SubElement(suite, "testcase", classname=f"{item['protocol']}.{item['tier']}",
                             name=item["scenario_id"])
        if item["status"] == "skipped":
            ET.SubElement(case, "skipped", message=item["reason"])
        elif item["status"] == "failed":
            kind = item["failure_kind"]
            ET.SubElement(case, "error" if kind in errors else "failure", type=kind,
                          message=kind).text = compact_json(item)
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        ET.ElementTree(suite).write(handle, encoding="utf-8", xml_declaration=True)
        handle.write(b"\n")


def environment(target):
    result = {
        "python": {"path": sys.executable, "version": sys.version.split()[0],
                   "available": sys.version_info >= (3, 14)},
        "driver_target": target.name, "kova_root": str(target.kova_root),
        "package_roots": {namespace: str(path) for namespace, path in target.resolved_package_roots.items()},
        "kova_runner": str(target.kova_runner), "go_runner": str(target.go_runner),
    }
    try:
        import yaml
        result["pyyaml"] = {"available": True, "version": yaml.__version__}
    except ImportError:
        result["pyyaml"] = {"available": False}
    for name, command in {
        "kova": [str(target.kova), "--version"],
        "go": ["go", "version"], "docker": ["docker", "info", "--format", "{{.ServerVersion}}"],
        "compose": ["docker", "compose", "version", "--short"],
    }.items():
        path = shutil.which(command[0])
        result[name] = {"available": False, "path": path or command[0]}
        if path:
            try:
                response = _execute(command, timeout=5)
                result[name]["available"] = response.returncode == 0
                result[name]["version"] = (response.stdout if response.returncode == 0
                                           else response.stderr).strip()[:200]
            except InfraError as exc:
                result[name]["error"] = str(exc)
    missing = target.missing_packages()
    result["kova_drivers"] = {"available": not missing, "packages": target.driver_packages, "missing": missing}
    result["ready"] = all(result[tool]["available"] for tool in ("python", "pyyaml", "kova", "go", "kova_drivers"))
    result["l2_ready"] = result["ready"] and result["docker"]["available"] and result["compose"]["available"]
    return result
