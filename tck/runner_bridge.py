"""Build runners, manage fixtures, and record run artifacts for CI."""

from collections import Counter
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4
from xml.etree import ElementTree as ET

from .diff import Failure, compact_json, compare, failure_packet
from .models import ROOT
from .validator import SchemaError, require_json, validate

COMPOSE = ["docker", "compose", "-f", str(ROOT / "docker/docker-compose.yml")]
PORTS = {"http": 18080, "pg": 15432, "redis": 16379, "mysql": 13306, "kafka": 19092}
PROXY_PORTS = {"http": 28080, "pg": 25432, "redis": 26379, "mysql": 23306, "kafka": 29092}
TOXIPROXY = "http://127.0.0.1:8474"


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
    if info.get("status") == "spec_ready":
        if scenario.data["driver_maturity"] != "spec_ready":
            raise SchemaError(f"{scenario.id}: active scenario requires an executable twin")
    elif "go" in scenario.runners and not info["supports_go_oracle"]:
        raise SchemaError(f"{scenario.id}: wire twin {twin_id!r} does not support the Go oracle")
    return info


def compose_action(action, profiles="core", directory=None, services=()):
    profile = "all" if action == "down" else profiles
    command = [*COMPOSE, "--profile", profile, action]
    if action == "up":
        command += ["--detach", "--wait", "--wait-timeout", "120", *services]
    _require_success(_execute(command, directory=directory, name=f"compose-{action}", timeout=300),
                     f"docker compose {action}", directory / f"compose-{action}.stderr" if directory else None)


@contextmanager
def _background(command, directory, name):
    with (directory / f"{name}.stdout").open("xb") as out, (
        directory / f"{name}.stderr"
    ).open("xb") as err:
        try:
            process = subprocess.Popen(command, cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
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
def _fault(service, definition):
    if not definition:
        yield {"host": "127.0.0.1", "port": PORTS[service]}
        return

    # Static published proxy listeners are shared by local runs.
    import fcntl
    import tempfile

    lock = Path(tempfile.gettempdir()) / f"keel-tck-toxiproxy-{service}.lock"
    with lock.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        name = f"tck-{uuid4().hex}"
        path = f"/proxies/{service}/toxics"
        try:
            _toxiproxy("POST", path, {"name": name, "toxicity": 1.0, **definition})
            yield {"host": "127.0.0.1", "port": PROXY_PORTS[service]}
        finally:
            _toxiproxy("DELETE", f"{path}/{name}")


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


def _trace(path, twin_id, code):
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
    return next((item for item in trace["assertions"] if not item["ok"]), None)


class Suite:
    def __init__(self, target, args):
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
                raise InfraError(f"{self.target.name} is missing {', '.join(missing)} in {self.target.keel_root}")
            try:
                entry = self.target.stage_keel_runner(self.build_dir)
            except OSError as exc:
                message = f"cannot stage Keel runner: {exc}"
                self.build_errors[runner] = message
                raise InfraError(message) from exc
            command = [str(self.target.keelc), "build", str(entry),
                       "-o", str(output), f"--global-cache-dir={self.build_dir / 'keel-cache'}"]
            cwd = self.build_dir
            env = os.environ | {"KEEL_CACHE_DIR": str(self.build_dir / "keel-cache")}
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

    def _start_service(self, service, fault):
        required = {service, "toxiproxy"} if fault else {service}
        if required <= self.compose_started:
            return
        key = tuple(sorted(required))
        if key in self.compose_errors:
            raise InfraError(self.compose_errors[key])
        logs = self.root / ("compose-" + "-".join(key))
        logs.mkdir()
        try:
            compose_action("up", "all", logs, key)
        except InfraError as exc:
            self.compose_errors[key] = str(exc)
            raise
        self.compose_started.update(required)

    def _twin_metadata(self, scenario):
        if self.twins is None:
            self.twins = discover_twins()
            write_json(self.root / "wire_twins.json", list(self.twins.values()))
        return check_twin_metadata(scenario, self.twins)

    def _request(self, binary, runner, request, directory, suffix=""):
        request_file = directory / f"request{suffix}.json"
        result_file = directory / f"{runner}.result{suffix}.json"
        write_json(request_file, request)
        result = _execute([str(binary), "--execute", str(request_file), "--output", str(result_file)],
                          directory=directory, name=f"{runner}{suffix}",
                          timeout=max(15, len(request["steps"]) * request["target"]["timeout_ms"] / 1000 + 5))
        _require_success(result, f"{runner} --execute", directory / f"{runner}{suffix}.stderr")
        return _observation(result_file, runner, request)

    def _run_twin(self, scenario, runner, namespace, directory):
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
        with ExitStack() as resources:
            if info["tls"]:
                tls_dir = resources.enter_context(TemporaryDirectory(prefix="tls-", dir=directory))
                command += ["--tls-dir", tls_dir]
            process = resources.enter_context(_background(command, directory, "twin"))
            endpoint = _ready(process, ready)
            if (endpoint.get("twin_id") != info["twin_id"] or endpoint.get("tls") is not info["tls"]
                    or not isinstance(endpoint.get("ca_file"), str)
                    or (info["tls"] and not Path(endpoint["ca_file"]).is_file())):
                raise InfraError("wire twin ready file does not match registered metadata")
            request = scenario.request({key: endpoint[key] for key in ("host", "port", "tls", "ca_file")}, namespace)
            observation = self._request(self.binaries[runner], runner, request, directory)
            if observation["status"] != "completed":
                return request, observation, None
            code = _wait(process, "wire twin", seconds + 2)
            assertion = _trace(trace, info["twin_id"], code)
        return request, observation, assertion

    def _run_http(self, scenario, runner, namespace, directory):
        server = scenario.fixture["runner"]
        ready = directory / "ready.json"
        timeout_ms = scenario.data.get("target", {}).get("timeout_ms", 5000)
        count = len(scenario.steps) - 2
        command = [
            str(self.build(server)), "--http-server", "--port", "0", "--ready-file", str(ready),
            "--max-requests", str(count), "--timeout-ms", str(timeout_ms * max(2, count)),
        ]
        with _background(command, directory, f"{server}-server") as process:
            endpoint = _ready(process, ready)
            if endpoint.get("runner") != server:
                raise InfraError("HTTP ready file reports the wrong runner")
            request = scenario.request({key: endpoint[key] for key in ("host", "port")}, namespace)
            obs = self._request(self.binaries[runner], runner, request, directory)
            if obs["status"] == "completed" and all(step["outcome"] == "ok" for step in obs["steps"]):
                if _wait(process, "HTTP server") != 0:
                    raise InfraError("HTTP fixture exited unsuccessfully")
            elif process.poll() not in (0, None):
                raise InfraError(f"{server} HTTP fixture exited {process.returncode}")
        return request, obs, None

    def _run_compose(self, scenario, runner, namespace, directory):
        service = scenario.fixture["service"]
        definition = scenario.fixture.get("fault")
        self._start_service(service, definition)
        binary = self.binaries[runner]
        if service == "kafka":
            topic = scenario.request({}, namespace)["target"]["topic"]
            result = _execute([*COMPOSE, "exec", "-T", "kafka", "rpk", "topic", "create", topic,
                               "--partitions", "1", "-X", "brokers=127.0.0.1:9092"],
                              directory=directory, name="kafka-setup", timeout=20)
            _require_success(result, "Kafka topic initialization", directory / "kafka-setup.stderr")
        if "setup" in scenario.fixture:
            endpoint = {"host": "127.0.0.1", "port": PORTS[service]}
            setup = scenario.request(endpoint, namespace, setup=True)
            setup_result = self._request(self.build("go"), "go", setup, directory, ".setup")
            if setup_result["status"] != "completed" or any(
                step["outcome"] != "ok" for step in setup_result["steps"]
            ):
                raise InfraError(f"Go oracle could not initialize {service} fixture")
        with _fault(service, definition) as endpoint:
            request = scenario.request(endpoint, namespace)
            obs = self._request(binary, runner, request, directory)
        return request, obs, None

    def _repro(self, scenario):
        command = [str(ROOT / "bin/tck"), "run", "--scenario", scenario.id,
                   "--runner", self.args.runner, "--driver-target", self.target.name]
        if self.args.keelc:
            command += ["--keelc", str(self.target.keelc)]
        if self.args.allow_not_implemented:
            command.append("--allow-not-implemented")
        return shlex.join(command)

    def _artifact_paths(self, directory, runners):
        paths = {"scenario_dir": str(directory.relative_to(self.root)), "build_dir": "build"}
        for runner in runners:
            runner_dir = directory / runner
            for name, filename in ((f"{runner}_request", "request.json"),
                                   (f"{runner}_result", f"{runner}.result.json"),
                                   (f"{runner}_trace", "twin.trace.json")):
                path = runner_dir / filename
                if path.is_file():
                    paths[name] = str(path.relative_to(self.root))
                    if filename == "request.json":
                        paths.setdefault("request", paths[name])
                    if filename == "twin.trace.json":
                        paths.setdefault("twin_trace", paths[name])
        return paths

    def _scenario(self, scenario, runners, directory):
        runner_method = {
            "l1": self._run_twin, "l2": self._run_compose, "crosstalk": self._run_http,
        }[scenario.tier]
        participating = list(runners)
        if scenario.tier == "crosstalk":
            participating.append(scenario.fixture["runner"])
        for runner in participating:
            if not self.check_capabilities(runner, scenario.protocol):
                return self._unsupported(scenario, runner)
        if scenario.tier == "l1" and self._twin_metadata(scenario).get("status") == "spec_ready":
            message = f"wire twin {scenario.fixture['twin_id']}: not_implemented"
            if self.args.allow_not_implemented:
                return None, message
            return Failure("infrastructure", "wire_twin", {"message": message}), None

        observations = {}
        wire_failure = None
        for runner in runners:
            runner_dir = directory / runner
            runner_dir.mkdir()
            namespace = f"tck_{uuid4().hex[:16]}"
            request, observation, assertion = runner_method(scenario, runner, namespace, runner_dir)
            if observation["status"] == "not_implemented":
                return self._unsupported(scenario, runner)
            observations[runner] = observation
            if assertion and wire_failure is None:
                wire_failure = Failure("wire_assertion", "wire_twin", {
                    "runner": runner, "assertion": assertion["name"], "detail": assertion["detail"],
                })

        diff = compare(request, observations, scenario.data.get("expected", ()))
        return (diff if diff and diff.kind in {"audit_leak", "audit_unavailable", "sentinel_desync"}
                else wire_failure or diff), None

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
        "driver_target": target.name, "keel_root": str(target.keel_root),
        "keel_runner": str(target.keel_runner), "go_runner": str(target.go_runner),
    }
    try:
        import yaml
        result["pyyaml"] = {"available": True, "version": yaml.__version__}
    except ImportError:
        result["pyyaml"] = {"available": False}
    for name, command in {
        "keelc": [str(target.keelc), "--version"],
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
    result["keel_drivers"] = {"available": not missing, "packages": target.driver_packages, "missing": missing}
    result["ready"] = all(result[tool]["available"] for tool in ("python", "pyyaml", "keelc", "go", "keel_drivers"))
    result["l2_ready"] = result["ready"] and result["docker"]["available"] and result["compose"]["available"]
    return result
