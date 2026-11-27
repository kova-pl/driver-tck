"""Load scenario fixtures and construct requests for the locked runner CLI."""

from dataclasses import dataclass
from pathlib import Path

from .validator import SchemaError, require_json, validate

ROOT = Path(__file__).resolve().parents[1]
PROTOCOLS = ("http", "pg", "redis", "mysql", "kafka")
TIERS = ("l1", "l2", "crosstalk")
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

    def request(self, endpoint, namespace, *, setup=False):
        defaults = TARGET_DEFAULTS | {
            "protocol_version": 2 if self.protocol == "redis" else 3,
        }
        if self.protocol in {"http", "kafka", "redis"}:
            defaults.update(user="", password="", database="")
        if self.protocol == "redis" and self.tier == "l2":
            defaults.update(user="default", password="tck")
        target = defaults | self.data.get("target", {}) | endpoint | {"namespace": namespace}
        if self.protocol == "kafka":
            target["topic"] = (f"{namespace}_{target['topic'] or 'topic'}"
                               if self.tier == "l2" else target["topic"] or "tck")
            target["group_id"] = (f"{namespace}_{target['group_id'] or 'group'}"
                                  if self.tier == "l2" else target["group_id"] or "tck")
        if target["ca_file"]:
            target["ca_file"] = str((ROOT / target["ca_file"]).resolve())
        steps = self.steps
        if setup:
            steps = [{"id": "setup_connect", "op": "connect"}, *self.fixture["setup"],
                     {"id": "setup_close", "op": "close"}]
        if self.tier == "l2":
            steps = _substitute_namespace(steps, namespace)
        return {"schema_version": "1.0", "scenario_id": self.id, "protocol": self.protocol,
                "tier": self.tier, "target": target, "steps": steps}


def _substitute_namespace(value, namespace):
    if isinstance(value, list):
        return [_substitute_namespace(item, namespace) for item in value]
    if isinstance(value, dict):
        return {key: _substitute_namespace(item, namespace) for key, item in value.items()}
    if isinstance(value, str):
        return value.replace("${namespace}", namespace)
    return value


def _semantic_check(data):
    protocol, tier, fixture = data["protocol"], data["tier"], data["fixture"]
    if not data["id"].startswith(protocol + "."):
        raise SchemaError("$.id: prefix must match protocol")
    if fixture["kind"] != {"l1": "twin", "l2": "compose", "crosstalk": "http_server"}[tier]:
        raise SchemaError("$.fixture.kind: fixture does not match tier")
    if tier == "l2" and fixture["service"] != protocol:
        raise SchemaError("$.fixture.service: service must match protocol")
    if tier == "crosstalk" and (protocol != "http" or len(data["runners"]) != 1
                               or fixture["runner"] in data["runners"]):
        raise SchemaError("$.fixture: cross-talk requires one HTTP runner on each side")
    steps = data["steps"]
    if steps[0]["op"] != "connect" or steps[-1]["op"] != "close" or len(steps) < 2:
        raise SchemaError("$.steps: session must start with connect and end with close")
    operations = {step["id"]: step["op"] for step in steps}
    if len(operations) != len(steps):
        raise SchemaError("$.steps: step IDs must be unique")
    if any(step["op"] in {"connect", "close"} for step in steps[1:-1]):
        raise SchemaError("$.steps: only one physical session is allowed")
    setup_ids = [step["id"] for step in fixture.get("setup", [])]
    if len(setup_ids) != len(set(setup_ids)) or {"setup_connect", "setup_close"} & set(setup_ids):
        raise SchemaError("$.fixture.setup: IDs must be unique and distinct from setup_connect/setup_close")
    for step in steps[1:-1] + fixture.get("setup", []):
        if not step["op"].startswith(protocol + "."):
            raise SchemaError(f"$.steps: {step['op']} does not match {protocol}")
        if step["op"] == "redis.set" and ("value" in step) == ("value_b64" in step):
            raise SchemaError("$.steps: redis.set requires exactly one of value or value_b64")
    expected = data.get("expected", [])
    expected_ids = {entry["id"] for entry in expected}
    if len(expected_ids) != len(expected) or expected_ids - operations.keys():
        raise SchemaError("$.expected: IDs must be unique and refer to session steps")
    for entry in expected:
        if "http_response" in entry and (
            tier != "crosstalk" or "value" in entry or not operations[entry["id"]].startswith("http.")
        ):
            raise SchemaError("$.expected: http_response is a cross-talk HTTP route assertion")
    if (tier != "l2" or len(data["runners"]) == 1) and not expected:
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
