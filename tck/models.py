"""Load scenario fixtures and construct requests for the locked runner CLI."""

from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from .validator import SchemaError, require_json, validate

ROOT = Path(__file__).resolve().parents[1]
PROTOCOLS = ("http", "pg", "redis", "mysql", "kafka", "sqlite")
TIERS = ("l1", "l2", "crosstalk", "soak")
PROFILES = ("core", "all", "ha")
TARGET_DEFAULTS = {
    "host": "127.0.0.1", "port": 0, "user": "tck", "password": "tck", "database": "tck",
    "tls": False, "ca_file": "", "hostname": "localhost", "timeout_ms": 5000,
    "protocol_version": 3, "topic": "", "group_id": "", "namespace": "tck_ns",
}


@dataclass(frozen=True)
class Scenario:
    path: Path
    data: dict

    @property
    def id(self):
        return self.data["id"]

    @property
    def protocol(self):
        return self.data["protocol"]

    @property
    def tier(self):
        return self.data["tier"]

    @property
    def steps(self):
        return self.data["steps"]

    @property
    def fixture(self):
        return self.data["fixture"]

    @property
    def runners(self):
        return self.data["runners"]

    def summary(self):
        fields = ("description", "protocol", "tier", "driver_maturity", "runners")
        return {"scenario_id": self.id, **{key: self.data[key] for key in fields},
                "path": str(self.path.relative_to(ROOT)) if self.path.is_relative_to(ROOT) else str(self.path)}

    def request(self, endpoint, namespace, *, setup=False, observer=False):
        defaults = TARGET_DEFAULTS | {
            "protocol_version": 2 if self.protocol == "redis" else 3,
        }
        if self.protocol in {"http", "kafka", "redis"}:
            defaults.update(user="", password="", database="")
        compose = self.fixture["kind"] == "compose"
        if self.protocol == "redis" and compose:
            defaults.update(user="default", password="tck")
        if self.protocol == "sqlite":
            defaults.update(database=":memory:", wal=self.fixture.get("wal", False),
                            busy_timeout_ms=int(self.fixture.get("busy_timeout_ms", 0)),
                            read_only=self.fixture.get("read_only", False))
        target = defaults | self.data.get("target", {}) | endpoint | {"namespace": namespace}
        if self.protocol == "kafka":
            target["topic"] = (f"{namespace}_{target['topic'] or 'topic'}"
                               if compose else target["topic"] or "tck")
            target["group_id"] = (f"{namespace}_{target['group_id'] or 'group'}"
                                  if compose else target["group_id"] or "tck")
        if target["ca_file"]:
            target["ca_file"] = str((ROOT / target["ca_file"]).resolve())
        steps = self.steps
        if setup:
            steps = _wrap_session(self.fixture.get("setup", ()), "setup")
        if observer:
            steps = _observer_steps(self.fixture)
        if self.protocol == "sqlite" and not (setup or observer):
            steps = _sqlite_session(steps, self.fixture)
        if compose:
            steps = _substitute_namespace(steps, namespace)
        return {"schema_version": "1.0", "scenario_id": self.id, "protocol": self.protocol,
                "tier": self.tier, "target": target, "steps": steps}

    def expectations(self, namespace):
        expected = self.data.get("expected", [])
        if self.protocol == "sqlite":
            projections = {entry["id"]: entry for entry in expected}
            return [{"id": step["id"], "outcome": "ok", **projections.get(step["id"], {})}
                    for step in _sqlite_session(self.steps, self.fixture)]
        return _substitute_namespace(expected, namespace) if self.fixture["kind"] == "compose" else expected

    def observer_expectations(self, namespace):
        expected = self.fixture["post_check_expected"]
        return expected if self.protocol == "sqlite" else _substitute_namespace(expected, namespace)


def _wrap_session(steps, prefix):
    return [{"id": f"{prefix}_connect", "op": "connect"}, *steps,
            {"id": f"{prefix}_close", "op": "close"}]


def _observer_steps(fixture):
    steps = fixture["post_check"]
    if any(step["op"] in {"connect", "close"} for step in steps):
        return steps
    return _wrap_session(steps, "post_check")


def _sqlite_session(steps, fixture):
    if fixture["mode"] != "memory" or not fixture.get("setup"):
        return steps
    setup = [step | {"id": f"fixture_{step['id']}"} for step in fixture["setup"]]
    return [steps[0], *setup, *steps[1:]]


def _check_role_sync(data, roles):
    if not any("sync" in role for role in roles):
        return
    fixture = data["fixture"]
    if fixture["kind"] != "sqlite" or fixture["mode"] != "file" or "sweep" in fixture:
        raise SchemaError("$.concurrency.roles.sync: requires a SQLite file fixture without a sweep")
    order, signals, waits = TopologicalSorter(), {}, {}
    for role in roles:
        sync = role.get("sync", {})
        if sync.keys() - {step["id"] for step in role["steps"]}:
            raise SchemaError("$.concurrency.roles.sync: unknown step ID")
        prior = None
        for step in role["steps"]:
            node = (role["name"], step["id"])
            order.add(node, *(() if prior is None else (prior,)))
            prior = node
            gate = sync.get(step["id"], {})
            if marker := gate.get("signal"):
                if marker in signals:
                    raise SchemaError(f"$.concurrency.roles.sync: duplicate signal {marker!r}")
                signals[marker] = node
            if marker := gate.get("wait_for"):
                waits[node] = marker
    for node, marker in waits.items():
        if marker not in signals:
            raise SchemaError(f"$.concurrency.roles.sync: missing signal {marker!r}")
        order.add(node, signals[marker])
    try:
        order.prepare()
    except CycleError as exc:
        raise SchemaError("$.concurrency.roles.sync: cyclic step dependencies") from exc


def _substitute_namespace(value, namespace):
    return replace_strings(value, "${namespace}", namespace)


def replace_strings(value, old, new):
    if isinstance(value, list):
        return [replace_strings(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: replace_strings(item, old, new) for key, item in value.items()}
    if isinstance(value, str):
        return value.replace(old, new)
    return value


def _check_steps(steps, protocol, path):
    for step in steps:
        if not step["op"].startswith(protocol + "."):
            raise SchemaError(f"{path}: {step['op']} does not match {protocol}")
        if step["op"] == "redis.set" and ("value" in step) == ("value_b64" in step):
            raise SchemaError(f"{path}: redis.set requires exactly one of value or value_b64")


def _check_session(steps, expected, protocol, kind, path):
    if steps[0]["op"] != "connect" or steps[-1]["op"] != "close" or len(steps) < 2:
        raise SchemaError(f"{path}: session must start with connect and end with close")
    operations = {step["id"]: step["op"] for step in steps}
    if len(operations) != len(steps):
        raise SchemaError(f"{path}: step IDs must be unique")
    if any(step["op"] in {"connect", "close"} for step in steps[1:-1]):
        raise SchemaError(f"{path}: only one physical session is allowed")
    _check_steps(steps[1:-1], protocol, path)
    expected_ids = {entry["id"] for entry in expected}
    if len(expected_ids) != len(expected) or expected_ids - operations.keys():
        raise SchemaError(f"{path}: expectation IDs must be unique and refer to session steps")
    for entry in expected:
        if "http_response" in entry and (
            kind != "http_server" or "value" in entry or not operations[entry["id"]].startswith("http.")
        ):
            raise SchemaError(f"{path}: http_response is a cross-talk HTTP route assertion")


def _semantic_check(data):
    protocol, tier, fixture = data["protocol"], data["tier"], data["fixture"]
    kind = fixture["kind"]
    if not data["id"].startswith(protocol + "."):
        raise SchemaError("$.id: prefix must match protocol")
    if protocol == "sqlite" or kind == "sqlite":
        if protocol != "sqlite" or kind != "sqlite" or tier not in {"l1", "soak"}:
            raise SchemaError("$.fixture.kind: SQLite requires a SQLite fixture in l1 or soak")
        if fixture["mode"] == "memory":
            if fixture.get("wal") or "post_check" in fixture or "concurrency" in data:
                raise SchemaError("$.fixture.mode: WAL, post_check and concurrency require a file")
            if fixture.get("read_only") and fixture.get("setup"):
                raise SchemaError("$.fixture.setup: read-only setup requires a file")
        if "sweep_points" in fixture and "sweep" not in fixture:
            raise SchemaError("$.fixture.sweep_points: requires a sweep")
    elif tier != "soak" and kind != {"l1": "twin", "l2": "compose", "crosstalk": "http_server"}[tier]:
        raise SchemaError("$.fixture.kind: fixture does not match tier")
    if kind == "compose" and fixture["service"] != protocol:
        raise SchemaError("$.fixture.service: service must match protocol")
    if kind == "compose" and fixture.get("profile") == "core" and protocol in {"mysql", "kafka"}:
        raise SchemaError("$.fixture.profile: service requires all or ha")
    if kind == "http_server" and (protocol != "http" or len(data["runners"]) != 1
                                 or fixture["runner"] in data["runners"]):
        raise SchemaError("$.fixture: cross-talk requires one HTTP runner on each side")

    expected = data.get("expected", [])
    _check_session(data["steps"], expected, protocol, kind, "$.steps")
    if setup := fixture.get("setup"):
        _check_session(_wrap_session(setup, "setup"), [], protocol, kind, "$.fixture.setup")
        if fixture.get("mode") == "memory":
            _check_session(_sqlite_session(data["steps"], fixture), expected, protocol, kind, "$.steps")
    if ("post_check" in fixture) != ("post_check_expected" in fixture):
        raise SchemaError("$.fixture: post_check and post_check_expected must be provided together")
    if "post_check" in fixture:
        _check_session(_observer_steps(fixture), fixture["post_check_expected"], protocol, kind,
                       "$.fixture.post_check")
    if "fault_after_step" in fixture and not fixture.get("fault"):
        raise SchemaError("$.fixture.fault_after_step: requires a fault")
    roles = data.get("concurrency", {}).get("roles", [])
    if roles:
        if len(roles) != data["concurrency"]["workers"] or len({role["name"] for role in roles}) != len(roles):
            raise SchemaError("$.concurrency.roles: require one uniquely named role per worker")
        for index, role in enumerate(roles):
            _check_session(role["steps"], role["expected"], protocol, kind, f"$.concurrency.roles[{index}]")
        _check_role_sync(data, roles)
    if (kind != "compose" or len(data["runners"]) == 1) and not (expected or roles):
        raise SchemaError("$.expected: fixture requires a reviewed step expectation")


def load_scenarios(directory=ROOT / "scenarios"):
    from yaml import SafeLoader, YAMLError, load

    class ScenarioLoader(SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str) or key in result:
                    raise SchemaError(f"line {key_node.start_mark.line + 1}: invalid or duplicate mapping key")
                result[key] = self.construct_object(value_node, deep=deep)
            return result

    scenarios = []
    seen = set()
    for path in sorted((*directory.rglob("*.yaml"), *directory.rglob("*.yml"))):
        try:
            data = load(path.read_text(encoding="utf-8"), Loader=ScenarioLoader)
            require_json(data)
            validate(data, "scenario")
            _semantic_check(data)
            if data["id"] in seen:
                raise SchemaError(f"duplicate scenario ID {data['id']}")
        except (ValueError, OSError, YAMLError, RecursionError) as exc:
            raise SchemaError(f"{path}: {exc}") from exc
        scenarios.append(Scenario(path, data))
        seen.add(data["id"])
    if not scenarios:
        raise SchemaError(f"{directory}: no scenarios found")
    return scenarios
