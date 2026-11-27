"""Compare canonical observations and produce bounded failure records."""

from dataclasses import dataclass
import json
import re

from .models import replace_strings
from .validator import equal

PACKET_LIMIT = 4096
CONTENT_TYPE_LIMIT = 4096
# HTTP media types use tokens and optional token or quoted-string parameters.
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_QUOTED = r'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
_MEDIA_TYPE = re.compile(
    rf"(?P<name>{_TOKEN}/{_TOKEN})(?:[ \t]*;[ \t]*(?:{_TOKEN}=(?:{_TOKEN}|{_QUOTED}))?)*"
)
FIELDS = (
    "outcome", "value", "error_category", "protocol_code", "tx_status",
    "conn_alive_after", "pushes",
)
MISSING = object()


@dataclass(frozen=True)
class Failure:
    kind: str
    layer: str
    detail: dict


def compact_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _preview(value):
    if value is MISSING:
        return {"missing": True}
    if isinstance(value, str) and len(value) > 160:
        return {"preview": value[:160], "characters": len(value)}
    if isinstance(value, list):
        return {"length": len(value)}
    if isinstance(value, dict):
        return {"keys": list(value)[:6]}
    return value


def _difference(expected, actual, path):
    if type(expected) is dict and type(actual) is dict:
        for key in sorted(expected.keys() | actual.keys()):
            diff = _difference(expected.get(key, MISSING), actual.get(key, MISSING), f"{path}.{key}")
            if diff:
                return diff
    elif type(expected) is list and type(actual) is list:
        if len(expected) != len(actual):
            return {"path": f"{path}.length", "expected": len(expected), "actual": len(actual)}
        for index, (left, right) in enumerate(zip(expected, actual)):
            diff = _difference(left, right, f"{path}[{index}]")
            if diff:
                return diff
    elif not equal(expected, actual):
        if isinstance(expected, str) and isinstance(actual, str) and max(len(expected), len(actual)) > 160:
            offset = next((index for index, (a, b) in enumerate(zip(expected, actual)) if a != b),
                          min(len(expected), len(actual)))
            start, stop = max(0, offset - 12), offset + 42
            return {
                "path": path, "offset": offset,
                "expected": {"characters": len(expected), "preview": expected[start:stop]},
                "actual": {"characters": len(actual), "preview": actual[start:stop]},
            }
        return {"path": path, "expected": _preview(expected), "actual": _preview(actual)}
    return None


def _step_failure(step, detail):
    sentinel = step["op"].endswith(".sentinel")
    return Failure(
        "sentinel_desync" if sentinel else "observation_mismatch",
        "session" if sentinel else step["op"].partition(".")[0],
        {"step": step["id"], **detail},
    )


def _http_route_difference(expected, value):
    wanted = {"kind": "http_response", **expected}
    actual = {key: value.get(key, MISSING) for key in wanted}
    if "media_type" in wanted and "content_type" in value:
        content_type = value["content_type"]
        if len(content_type) <= CONTENT_TYPE_LIMIT:
            match = _MEDIA_TYPE.fullmatch(content_type.strip(" \t"))
            if match:
                actual["media_type"] = match["name"].lower()
    return _difference(wanted, actual, "value")


def check_audit(audit, *, require_runtime=False, managed_heap=False):
    fields = ("fd_delta",)
    if not managed_heap:
        fields += ("live_alloc_delta",)
    if audit.get("runtime_audit") is True:
        fields += ("live_bytes_delta", "live_handles_delta")
    for field in fields:
        if field in audit and audit[field] != 0:
            return Failure("audit_leak", "resource_lifetime", {
                "path": f"audit.{field}", "expected": 0, "actual": audit[field],
            })
    required = {"supported": True, **{field: 0 for field in fields}}
    if require_runtime:
        required["runtime_audit"] = True
    for field, expected in required.items():
        if audit.get(field) != expected:
            return Failure("audit_unavailable", "runner", {
                "path": f"audit.{field}", "expected": expected, "actual": audit.get(field),
            })
    return None


def compare(request, observations, expected=(), *, expected_by_runner=None, namespaces=None):
    """Return the first driver failure, ordered by audit, step, then field."""
    for runner, result in observations.items():
        audit = result["audit"]
        if failure := check_audit(audit, managed_heap=runner == "go"):
            return Failure(failure.kind, failure.layer, {"runner": runner, **failure.detail})

    keel = observations.get("keel")
    projections = {item["id"]: item for item in expected}
    runner_projections = {
        runner: {item["id"]: item for item in entries}
        for runner, entries in (expected_by_runner or {}).items()
    }
    baseline = observations.get("go")
    for index, step in enumerate(request["steps"]):
        for runner, result in observations.items():
            actual = result["steps"][index]
            if step["op"].endswith(".sentinel") and actual["outcome"] != "ok":
                return _step_failure(step, {
                    "runner": runner, "path": "outcome", "expected": "ok", "actual": actual["outcome"],
                })
            if projection := runner_projections.get(runner, projections).get(step["id"]):
                if "http_response" in projection:
                    diff = _http_route_difference(projection["http_response"], actual["value"])
                    if diff:
                        return _step_failure(step, {"runner": runner, "reference": "fixture", **diff})
                for field in FIELDS:
                    if field in projection:
                        diff = _difference(projection[field], actual[field], field)
                        if diff:
                            return _step_failure(step, {"runner": runner, "reference": "fixture", **diff})
        if keel and baseline:
            left, right = baseline["steps"][index], keel["steps"][index]
            if namespaces:
                left = replace_strings(left, namespaces["go"], "${namespace}")
                right = replace_strings(right, namespaces["keel"], "${namespace}")
            for field in FIELDS:
                diff = _difference(left[field], right[field], field)
                if diff:
                    return _step_failure(step, {"runner": "keel", "reference": "go", **diff})
    return None


def failure_packet(scenario, failure, repro_cmd, artifacts):
    packet = {
        "scenario_id": scenario.id, "protocol": scenario.protocol, "tier": scenario.tier,
        "status": "failed", "failure_kind": failure.kind, "suspected_layer": failure.layer,
        "minimal_diff": failure.detail, "repro_cmd": repro_cmd, "artifacts": artifacts,
    }
    if len(compact_json(packet).encode()) <= PACKET_LIMIT:
        return packet
    packet["minimal_diff"] = {"preview": compact_json(failure.detail)[:700]}
    if len(compact_json(packet).encode()) <= PACKET_LIMIT:
        return packet
    # Reproduction still works from the reported target and scenario ID.
    packet["repro_cmd"] = f"./bin/tck run --scenario {scenario.id}"
    packet["minimal_diff"] = {"truncated": True}
    if len(compact_json(packet).encode()) > PACKET_LIMIT:
        raise ValueError("scenario metadata and artifact paths exceed failure packet budget")
    return packet
