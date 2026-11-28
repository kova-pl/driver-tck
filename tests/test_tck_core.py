"""Exercise the TCK CLI, contracts, and report semantics without external services."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from xml.etree import ElementTree as ET

from tck.cli import main
from tck.diff import Failure, PACKET_LIMIT, compact_json, compare, failure_packet
from tck.models import ROOT, Scenario, load_scenarios
from tck.runner_bridge import InfraError, Suite, _fault, _trace, write_json
from tck.targets import resolve_target
from tck.validator import SchemaError, validate


def cli(*args):
    return subprocess.run([str(ROOT / "bin/tck"), *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=20)


def invoke(*args):
    output = StringIO()
    with redirect_stdout(output):
        status = main([*args, "--format", "json"])
    return status, json.loads(output.getvalue())


def observation(runner, request, expected=()):
    projections = {entry["id"]: entry for entry in expected}
    steps = []
    for step in request["steps"]:
        steps.append({
            "id": step["id"], "op": step["op"], "outcome": "ok", "error_category": "none",
            "protocol_code": "", "error_message": "", "tx_status": "none", "elapsed_ms": 1.0,
            "value": {"kind": "void"}, "pushes": [], "conn_alive_after": step["op"] != "close",
            **projections.get(step["id"], {}),
        })
    return {
        "schema_version": "1.0", "runner": runner, "scenario_id": request["scenario_id"],
        "protocol": request["protocol"], "status": "completed", "steps": steps,
        "audit": {"supported": True, "fd_before": 5, "fd_after": 5, "fd_delta": 0,
                  "live_alloc_delta": 0, "rss_kb_after": 2048},
    }


class CatalogTests(unittest.TestCase):
    def test_validate_catalog_through_shim(self):
        result = cli("validate", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        data = json.loads(result.stdout)
        self.assertTrue(data["valid"])
        self.assertGreaterEqual(data["scenario_count"], 120)

    def test_discover_catalog_and_filter(self):
        result = cli("discover", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        all_scenarios = json.loads(result.stdout)
        self.assertEqual(len(all_scenarios), len({item["scenario_id"] for item in all_scenarios}))
        self.assertEqual({item["protocol"] for item in all_scenarios},
                         {"http", "pg", "redis", "mysql", "kafka", "sqlite"})
        self.assertEqual({item["driver_maturity"] for item in all_scenarios}, {"active"})
        filtered = cli("discover", "--tier", "crosstalk", "--protocol", "http", "--format=json")
        self.assertEqual(filtered.returncode, 0, filtered.stderr)
        scenarios = json.loads(filtered.stdout)
        self.assertGreaterEqual(len(scenarios), 2)
        self.assertEqual({(item["protocol"], item["tier"]) for item in scenarios}, {("http", "crosstalk")})
        self.assertEqual({tuple(item["runners"]) for item in scenarios}, {("go",), ("keel",)})

    def test_env_json(self):
        result = cli("env", "--keelc", sys.executable, "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0 if payload["ready"] else 2)
        self.assertEqual(payload["driver_target"], resolve_target().name)
        self.assertTrue(payload["pyyaml"]["available"])
        self.assertTrue(payload["keelc"]["available"])
        for key in ("python", "go", "docker", "compose"):
            self.assertIs(type(payload[key]["available"]), bool)

    def test_target_overrides(self):
        with patch.dict(os.environ, {"TCK_DRIVER_TARGET": "keel-x", "TCK_KEELC": sys.executable}):
            selected = resolve_target()
            self.assertEqual(selected.name, "keel-x")
            self.assertEqual(selected.keelc.resolve(), Path(sys.executable).resolve())
            self.assertEqual(selected.driver_packages, {
                "http": "std.http", "pg": "x.pg", "redis": "x.redis", "mysql": "x.mysql", "kafka": "x.kafka",
                "sqlite": "x.sqlite",
            })
            compat = resolve_target("keel-stdlib-compat", "./missing-keelc")
            self.assertEqual(compat.keelc, ROOT / "missing-keelc")
            self.assertEqual(compat.keel_runner, ROOT / "runners/keel/src/main.keel")
            self.assertEqual(compat.driver_packages, {"http": "std.http", "pg": "std.pg", "redis": "std.redis"})

    def test_default_and_legacy_targets_stage_driver_bindings(self):
        with patch.dict(os.environ, clear=True):
            default = resolve_target()
            legacy = resolve_target("keel-stdlib-compat")
        self.assertEqual(default.name, "keel-x")
        for target, namespace in ((default, "x"), (legacy, "std")):
            with self.subTest(target=target.name), TemporaryDirectory() as directory:
                sources = target.stage_keel_runner(Path(directory)).parent
                for protocol in ("pg", "redis"):
                    self.assertIn(f"import {namespace}.{protocol}.", (sources / f"{protocol}_runner.keel").read_text())
                    self.assertFalse((sources / f"{protocol}_state.keel").exists())
                self.assertIn("import std.http.", (sources / "http_runner.keel").read_text())
                for protocol in ("mysql", "kafka", "sqlite"):
                    adapter = (sources / f"{protocol}_runner.keel").read_text()
                    self.assertEqual(f"import x.{protocol}." in adapter, target == default)
                    self.assertEqual((sources / f"{protocol}_state.keel").exists(), target == default)

    def test_bad_scenario_is_schema_error(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "duplicate.yaml").write_text("id: first\nid: second\n", encoding="utf-8")
            with self.assertRaisesRegex(SchemaError, "duplicate mapping key"):
                load_scenarios(path)
            (path / "duplicate.yaml").write_text("protocol: pg\n", encoding="utf-8")
            with self.assertRaisesRegex(SchemaError, "required property"):
                load_scenarios(path)

    def test_namespace_does_not_change_catalog(self):
        fixture = next(item for item in load_scenarios() if item.id == "redis.real_resp2_commands.01")
        endpoint = {"host": "127.0.0.1", "port": 12345}
        first = fixture.request(endpoint, "tck_one")
        second = fixture.request(endpoint, "tck_two")

        def keys(request):
            return [step["key"] for step in request["steps"] if "key" in step]

        self.assertTrue(all(key.startswith("tck_one:") for key in keys(first)))
        self.assertTrue(all(key.startswith("tck_two:") for key in keys(second)))
        self.assertTrue(all(key.startswith("${namespace}:") for key in keys({"steps": fixture.steps})))


class ScenarioStepSchemaTests(unittest.TestCase):
    NEW_STEPS = (
        {"id": "step", "op": "sqlite.backup_to", "checks": ["PRAGMA integrity_check"]},
        {"id": "step", "op": "sqlite.backup_sidecar_guard", "sidecar": "wal"},
        {
            "id": "step", "op": "sqlite.blob_io", "table": "items", "column": "payload",
            "rowid": 1, "writes": [{"offset": 0, "value_b64": ""}],
            "reads": [{"offset": 0, "length": 0}],
        },
        {"id": "step", "op": "mysql.stream_query", "sql": "SELECT 1"},
        {"id": "step", "op": "sqlite.stmt_stream", "sql": "SELECT 1"},
        {"id": "step", "op": "pg.copy_from", "sql": "COPY items FROM STDIN", "chunks": []},
        {"id": "step", "op": "pg.copy_to", "sql": "COPY items TO STDOUT"},
        {"id": "step", "op": "mysql.pool_recycle", "dirty_sql": ["ROLLBACK"], "sql": "SELECT 1"},
        {"id": "step", "op": "pg.pool_recycle", "dirty_sql": ["ROLLBACK"], "sql": "SELECT 1"},
        {"id": "step", "op": "pg.pool_wait", "acquire_timeout_ms": 60},
        {"id": "step", "op": "pg.pool_lease_cycle"},
    )

    def validate_step(self, step):
        validate({
            "schema_version": "1.0",
            "id": "pg.schema_cancel_after.01",
            "description": "Validate a new step definition",
            "protocol": "pg",
            "tier": "l1",
            "driver_maturity": "active",
            "fixture": {"kind": "twin", "twin_id": "pg.test"},
            "runners": ["keel"],
            "steps": [step],
        }, "scenario")

    def test_new_steps_accept_cancel_after_ms(self):
        for step in self.NEW_STEPS:
            with self.subTest(op=step["op"]):
                self.validate_step(step | {"cancel_after_ms": 1})

    def test_new_steps_reject_nonpositive_cancel_after_ms(self):
        for step in self.NEW_STEPS:
            for value in (0, -1):
                with self.subTest(op=step["op"], value=value), self.assertRaises(SchemaError):
                    self.validate_step(step | {"cancel_after_ms": value})

    def test_steps_enforce_cancel_after_ms_limit(self):
        for step in (*self.NEW_STEPS, {"id": "step", "op": "connect"}):
            with self.subTest(op=step["op"]):
                self.validate_step(step | {"cancel_after_ms": 9223372036854})
                with self.assertRaises(SchemaError):
                    self.validate_step(step | {"cancel_after_ms": 9223372036855})

    def test_streaming_row_limits_fit_signed_int64(self):
        for op, field in (("mysql.stream_query", "row_limit"), ("sqlite.stmt_stream", "reset_after_rows")):
            with self.subTest(op=op, field=field):
                step = {"id": "step", "op": op, "sql": "SELECT 1"}
                self.validate_step(step | {field: 9223372036854775807})
                with self.assertRaises(SchemaError):
                    self.validate_step(step | {field: 9223372036854775808})


class PackageRootTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.directory = Path(directory).resolve()
        self.keel_root = self.directory / "keel"
        self.keel_data_root = self.directory / "keel-data"
        config = ROOT / "tck.targets.json"
        self.enterContext(patch.dict(os.environ, {
            "TCK_KEEL_ROOT": str(self.keel_root),
            "TCK_KEEL_DATA_ROOT": str(self.keel_data_root),
            "TCK_TARGETS_FILE": str(config),
        }))
        self.document = json.loads(config.read_text(encoding="utf-8"))

    def add_package(self, checkout, namespace, name):
        package = checkout / namespace / name
        package.mkdir(parents=True)
        (package / f"{name}.keel").touch()

    def populate_packages(self):
        self.add_package(self.keel_root, "std", "http")
        for package in ("pg", "redis", "mysql", "kafka", "sqlite", "sql"):
            self.add_package(self.keel_data_root, "x", package)

    def use_binding(self, **options):
        config = self.directory / "tck.targets.json"
        self.document["targets"]["keel-data"].update(options)
        config.write_text(json.dumps(self.document), encoding="utf-8")
        os.environ["TCK_TARGETS_FILE"] = str(config)

    def test_keel_data_defaults_and_override(self):
        with patch.dict(os.environ, clear=True):
            default = resolve_target("keel-data")
            legacy = resolve_target("keel-x")
        self.assertEqual(default.keel_root, Path("/Users/jihuayu/code/keel").resolve())
        self.assertEqual(default.keel_data_root, Path("/Users/jihuayu/code/keel-data").resolve())
        self.assertEqual(default.driver_packages, legacy.driver_packages)
        self.assertEqual(legacy.resolved_package_roots["x"], legacy.keel_root / "x")
        overridden = resolve_target("keel-data")
        self.assertEqual(overridden.keel_data_root, self.keel_data_root)
        self.assertEqual(overridden.resolved_package_roots, {
            "std": self.keel_root / "std", "x": self.keel_data_root / "x",
        })

    def test_stage_and_check_split_runner_packages(self):
        self.populate_packages()
        target = resolve_target("keel-data")
        self.assertEqual(target.missing_packages(), [])
        stage = self.directory / "stage"
        stage.mkdir()
        self.assertEqual(target.stage_keel_runner(stage), stage / "src/main.keel")
        self.assertEqual((stage / "std").readlink(), self.keel_root / "std")
        self.assertEqual((stage / "x/pg").readlink(), self.keel_data_root / "x/pg")
        self.assertIn("import tck_stream_metadata", (stage / "x/mysql/mysql.keel").read_text())
        self.assertTrue((stage / "x/mysql/tck_stream_metadata.keel").is_file())
        self.assertEqual((self.keel_data_root / "x/mysql/mysql.keel").read_text(), "")
        self.assertFalse((self.keel_data_root / "x/mysql/tck_stream_metadata.keel").exists())

    def test_missing_split_driver_and_sql_dependency(self):
        self.populate_packages()
        self.add_package(self.keel_root, "x", "pg")
        self.add_package(self.keel_root, "x", "sql")
        (self.keel_data_root / "x/pg/pg.keel").unlink()
        target = resolve_target("keel-data")
        self.assertEqual(target.missing_packages(), ["x.pg"])
        (self.keel_data_root / "x/sql/sql.keel").unlink()
        self.assertEqual(target.missing_packages(), ["x.pg", "x.sql"])

    def test_redis_only_split_target_requires_sql_dependency(self):
        self.add_package(self.keel_data_root, "x", "redis")
        self.use_binding(driver_packages={"redis": "x.redis"})
        target = resolve_target("keel-data")
        self.assertEqual(target.missing_packages(), ["x.sql"])
        self.add_package(self.keel_data_root, "x", "sql")
        self.assertEqual(target.missing_packages(), [])

    def test_explicit_package_roots_take_precedence(self):
        self.use_binding(package_roots={"std": "${keel_root}/stdlib", "x": "custom/x"})
        self.assertEqual(resolve_target("keel-data").resolved_package_roots, {
            "std": self.keel_root / "stdlib", "x": self.directory / "custom/x",
        })
        self.use_binding(package_roots={"x": "${keel_data_root}/x"})
        self.populate_packages()
        (self.keel_data_root / "x/sql/sql.keel").unlink()
        self.assertEqual(resolve_target("keel-data").missing_packages(), ["x.sql"])

    def test_explicit_x_root_requires_sql_dependency(self):
        custom_checkout = self.directory / "custom"
        self.add_package(custom_checkout, "x", "pg")
        self.add_package(self.keel_data_root, "x", "sql")
        self.use_binding(driver_packages={"pg": "x.pg"}, package_roots={"x": "custom/x"})
        target = resolve_target("keel-data")
        self.assertEqual(target.missing_packages(), ["x.sql"])
        self.add_package(custom_checkout, "x", "sql")
        self.assertEqual(target.missing_packages(), [])

    def test_invalid_package_root_bindings_raise_schema_error(self):
        original = deepcopy(self.document)
        for key, value in (
            ("keel_data_root", None), ("keel_data_root", " "), ("keel_data_root", []),
            ("package_roots", None), ("package_roots", {"other": "/tmp"}),
            ("package_roots", {"std": 42}), ("package_roots", {"x": ""}),
        ):
            with self.subTest(key=key, value=value):
                self.document = deepcopy(original)
                self.use_binding(**{key: value})
                with self.assertRaisesRegex(SchemaError, key):
                    resolve_target("keel-data")

    def test_env_reports_split_package_roots(self):
        self.populate_packages()
        args = ("env", "--driver-target", "keel-data", "--keelc", sys.executable)
        result = cli(*args, "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0 if payload["ready"] else 2)
        self.assertEqual(payload["driver_target"], "keel-data")
        self.assertEqual(payload["keel_root"], str(self.keel_root))
        self.assertEqual(payload["package_roots"], {
            "std": str(self.keel_root / "std"), "x": str(self.keel_data_root / "x"),
        })
        self.assertTrue(payload["keel_drivers"]["available"])
        self.assertEqual(payload["keel_drivers"]["missing"], [])
        self.assertEqual(payload["keel_drivers"]["packages"], resolve_target("keel-data").driver_packages)

        result = cli(*args)
        self.assertEqual(result.returncode, 0 if payload["ready"] else 2)
        self.assertIn("keel_drivers: available", result.stdout)

        (self.keel_data_root / "x/sql/sql.keel").unlink()
        result = cli(*args, "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(payload["ready"])
        self.assertFalse(payload["keel_drivers"]["available"])
        self.assertEqual(payload["keel_drivers"]["missing"], ["x.sql"])

    def test_missing_package_build_error_uses_split_roots(self):
        self.populate_packages()
        (self.keel_root / "std/http/http.keel").unlink()
        (self.keel_data_root / "x/sqlite/sqlite.keel").unlink()
        code, report = invoke("run", "--driver-target", "keel-data", "--runner", "keel",
                              "--scenario", "sqlite.memory_crud_and_sentinel.01",
                              "--artifacts-dir", str(self.directory / "artifacts"))
        self.assertEqual(code, 2, report)
        message = report["scenarios"][0]["minimal_diff"]["message"]
        self.assertIn(f"std.http in {self.keel_root / 'std'}", message)
        self.assertIn(f"x.sqlite in {self.keel_data_root / 'x'}", message)


class DiffTests(unittest.TestCase):
    def setUp(self):
        self.scenario = next(item for item in load_scenarios() if item.id == "pg.extended_error_recovery.01")
        self.request = self.scenario.request({"host": "127.0.0.1", "port": 5432}, "test")
        self.expected = self.scenario.data["expected"]
        self.results = {runner: observation(runner, self.request, self.expected) for runner in ("keel", "go")}

    def failure(self):
        return compare(self.request, self.results, self.expected)

    def test_exact_match_ignores_diagnostic_fields(self):
        self.results["go"]["steps"][1].update(elapsed_ms=40.0, error_message="other driver wording")
        self.assertIsNone(self.failure())

    def test_recovery_observation_fields_are_strict(self):
        for field, value in (
            ("outcome", "ok"), ("error_category", "timeout"), ("protocol_code", "23503"),
            ("tx_status", "failed_tx"), ("conn_alive_after", False),
            ("value", {"kind": "null"}), ("pushes", [{"kind": "int", "val": 1}]),
        ):
            with self.subTest(field=field):
                keel = self.results["keel"]["steps"][1]
                old = keel[field]
                keel[field] = value
                failure = self.failure()
                self.assertEqual(failure.kind, "observation_mismatch")
                self.assertTrue(failure.detail["path"].startswith(field))
                keel[field] = old

    def test_canonical_order_and_types(self):
        left, right = (self.results[runner]["steps"][0] for runner in ("keel", "go"))
        right["value"] = {"kind": "array", "items": [{"val": 1, "kind": "int"}, {"kind": "null"}]}
        left["value"] = {"items": [{"kind": "int", "val": 1}, {"kind": "null"}], "kind": "array"}
        self.assertIsNone(self.failure())
        left["value"]["items"][0]["val"] = True
        self.assertEqual(self.failure().detail["path"], "value.items[0].val")
        left["value"]["items"][0]["val"] = 1
        left["value"]["items"].reverse()
        self.assertEqual(self.failure().detail["path"], "value.items[0].kind")

    def test_sentinel_desync_even_when_both_runners_match(self):
        for item in self.results.values():
            item["steps"][2].update(outcome="err", error_category="closed", conn_alive_after=False)
        failure = self.failure()
        self.assertEqual(failure.kind, "sentinel_desync")
        self.assertEqual(failure.detail["step"], "sentinel")
        self.assertEqual(failure.layer, "session")

    def test_successful_terminal_probe_still_compares_liveness(self):
        expected = [entry for entry in self.expected if entry["id"] != "sentinel"]
        for result in self.results.values():
            result["steps"][2]["conn_alive_after"] = False
        self.assertIsNone(compare(self.request, self.results, expected))
        self.results["keel"]["steps"][2]["conn_alive_after"] = True
        failure = compare(self.request, self.results, expected)
        self.assertEqual(failure.kind, "sentinel_desync")
        self.assertEqual(failure.detail["path"], "conn_alive_after")

    def test_runner_audits_veto_matching_results(self):
        self.results["go"]["audit"]["live_alloc_delta"] = 1024
        self.assertIsNone(self.failure())
        self.results["go"]["audit"]["fd_delta"] = 3
        failure = self.failure()
        self.assertEqual(failure.kind, "audit_leak")
        self.assertEqual(failure.detail["runner"], "go")
        self.assertEqual(failure.detail["path"], "audit.fd_delta")
        self.results["go"]["audit"]["fd_delta"] = 0
        self.results["go"]["audit"]["supported"] = False
        self.assertEqual(self.failure().kind, "audit_unavailable")
        self.results["go"]["audit"]["supported"] = True
        for field, delta in (("fd_delta", 1), ("live_alloc_delta", -2)):
            with self.subTest(field=field):
                self.results["keel"]["audit"][field] = delta
                failure = self.failure()
                self.assertEqual(failure.kind, "audit_leak")
                self.assertEqual(failure.detail["path"], f"audit.{field}")
                self.results["keel"]["audit"][field] = 0

    def test_packet_budget_with_huge_unicode_fields(self):
        difference = Failure("observation_mismatch", "pg", {"value": "💣" * 100_000})
        artifacts = {"request": "scenario/keel/request.json", "keel_result": "scenario/keel/keel.result.json"}
        packet = failure_packet(self.scenario, difference, "./bin/tck run --scenario 'pg.*'", artifacts)
        self.assertLessEqual(len(compact_json(packet).encode("utf-8")), PACKET_LIMIT)
        self.assertEqual(packet["artifacts"], artifacts)
        self.assertIn("minimal_diff", packet)
        self.assertIn("repro_cmd", packet)

    def test_observation_rejects_bad_typed_values(self):
        broken = deepcopy(self.results["keel"])
        broken["steps"][0]["value"] = {"kind": "int", "val": False}
        with self.assertRaisesRegex(SchemaError, "expected integer"):
            validate(broken, "observation")
        broken["steps"][0]["value"] = {"kind": "bytes_b64", "val": "x"}
        with self.assertRaisesRegex(SchemaError, "base64"):
            validate(broken, "observation")

    def test_binary_diff_points_to_first_differing_character(self):
        self.results["keel"]["steps"][0]["value"] = {"kind": "bytes_b64", "val": "a" * 200 + "b" * 40}
        self.results["go"]["steps"][0]["value"] = {"kind": "bytes_b64", "val": "a" * 200 + "c" * 40}
        failure = self.failure()
        self.assertEqual(failure.detail["offset"], 200)
        self.assertIn("c", failure.detail["expected"]["preview"])
        self.assertIn("b", failure.detail["actual"]["preview"])

    def test_cross_talk_media_type_preserves_exact_differential_values(self):
        request = {"scenario_id": "http.test.01", "protocol": "http",
                   "steps": [{"id": "health", "op": "http.sentinel"}]}
        value = {"kind": "http_response", "status": 200, "body": "ok", "body_b64": "b2s="}
        expectation = [{"id": "health", "http_response": {
            "status": 200, "body": "ok", "body_b64": "b2s=", "media_type": "text/plain",
        }}]
        keel, go = (observation(runner, request) for runner in ("keel", "go"))
        keel["steps"][0]["value"] = value | {"content_type": "text/plain"}
        go["steps"][0]["value"] = value | {"content_type": ' Text/Plain ; charset="utf-8" '}
        for report in (keel, go):
            self.assertIsNone(compare(request, {report["runner"]: report}, expectation))
        failure = compare(request, {"keel": keel, "go": go}, expectation)
        self.assertEqual(failure.detail["path"], "value.content_type")
        invalid = {
            "empty": "",
            "missing parameter": "text/plain; charset=",
            "different type": "text/html",
            "oversized continuation": "text/plain; charset*" + "9" * 5000 + "=utf-8",
            "nested comments": "text/plain" + "(" * 1200 + ")" * 1200,
        }
        for case, content_type in invalid.items():
            with self.subTest(case=case):
                go["steps"][0]["value"]["content_type"] = content_type
                failure = compare(request, {"go": go}, expectation)
                self.assertEqual(failure.detail["path"], "value.media_type")


class FixtureTests(unittest.TestCase):
    def test_tls_twin_cleans_bridge_owned_directory_on_runner_failure(self):
        def build_stub(suite, runner, _protocol):
            suite.binaries[runner] = Path("unused-runner")
            return True

        def fail_request(_binary, _runner, request, runner_dir):
            cert = Path(request["target"]["ca_file"])
            self.assertTrue(cert.is_relative_to(runner_dir))
            self.assertTrue(cert.is_file())
            raise InfraError("runner crashed")

        with (
            TemporaryDirectory() as directory,
            patch.object(Suite, "check_capabilities", autospec=True, side_effect=build_stub),
            patch.object(Suite, "_request", side_effect=fail_request),
        ):
            code, report = invoke("run", "--scenario", "http.tls_premature_eof.01",
                                  "--runner", "keel", "--artifacts-dir", directory)
            self.assertEqual(code, 2, report)
            runner_dir = Path(directory, "http.tls_premature_eof.01", "keel")
            ready = json.loads((runner_dir / "ready.json").read_text())
            self.assertFalse(Path(ready["ca_file"]).exists())
            self.assertFalse(list(runner_dir.glob("tls-*")))
            trace = json.loads((runner_dir / "twin.trace.json").read_text())
            self.assertFalse(trace["ok"])
            self.assertIn("received SIGTERM", trace["assertions"][-1]["detail"])

    def test_toxic_post_timeout_attempts_delete_and_accepts_missing_toxic(self):
        definition = {"type": "timeout", "stream": "downstream", "attributes": {"timeout": 0}}
        missing = HTTPError("http://127.0.0.1:8474", 404, "Not Found", {}, None)
        with patch("tck.runner_bridge.urlopen", side_effect=[TimeoutError("POST timed out"), missing]) as send:
            with self.assertRaisesRegex(InfraError, "POST timed out"):
                with _fault("pg", definition):
                    self.fail("failed toxic creation yielded an endpoint")
        post, delete = [call.args[0] for call in send.call_args_list]
        name = json.loads(post.data)["name"]
        self.assertEqual((post.method, delete.method), ("POST", "DELETE"))
        self.assertEqual(delete.full_url, f"{post.full_url}/{name}")


class ExitCodeTests(unittest.TestCase):
    SCENARIO = "pg.extended_error_recovery.01"

    def test_pass_driver_fail_and_infra_fail(self):
        for status in (0, 1, 2):
            with self.subTest(exit_code=status), TemporaryDirectory() as directory:
                root = Path(directory)
                junit = root / "junit.xml"

                def fixture(suite, scenario, runner, namespace, runner_dir):
                    request = scenario.request({"host": "127.0.0.1", "port": 5432}, namespace)
                    result = observation(runner, request, scenario.data["expected"])
                    if status == 1:
                        result["audit"]["fd_delta"] = 1
                    if status == 2:
                        raise InfraError("runner crashed")
                    for name, data in (("request.json", request), ("keel.result.json", result)):
                        (runner_dir / name).write_text(compact_json(data), encoding="utf-8")
                    return request, result, None

                with patch.object(Suite, "check_capabilities", return_value=True), patch.object(
                    Suite, "_run_twin", autospec=True, side_effect=fixture
                ):
                    code, report = invoke("run", "--scenario", self.SCENARIO, "--runner", "keel",
                                          "--artifacts-dir", str(root), "--junit", str(junit))
                self.assertEqual(code, status)
                self.assertEqual(report["exit_code"], status)
                validate(report, "report")
                self.assertEqual(json.loads((root / "report.json").read_text()), report)
                xml = ET.parse(junit).getroot()
                self.assertEqual(xml.attrib["failures"], str(int(status == 1)))
                self.assertEqual(xml.attrib["errors"], str(int(status == 2)))
                if status != 2:
                    case = report["scenarios"][0]
                    self.assertTrue((root / case["artifacts"]["request"]).is_file())
                    self.assertTrue((root / case["artifacts"]["keel_result"]).is_file())
                if status:
                    self.assertLessEqual(len(compact_json(report["scenarios"][0]).encode()), PACKET_LIMIT)

    def test_invalid_cli_exit_three(self):
        for arguments in (("run", "--tier", "invalid"), ("run", "--scenario", "does-not-match"),
                          ("run", "--driver-target", "unknown")):
            with self.subTest(arguments=arguments):
                result = cli(*arguments, "--format", "json")
                self.assertEqual(result.returncode, 3)
                self.assertEqual(json.loads(result.stdout)["error_kind"], "schema_or_cli")

    def test_single_runner_requires_assertions_or_a_sentinel_only_session(self):
        sample = next(item for item in load_scenarios() if item.id == "pg.real_simple_extended.01")
        data = deepcopy(sample.data)
        del data["expected"]
        scenario = Scenario(sample.path, data)
        with patch("tck.cli.load_scenarios", return_value=[scenario]), patch("tck.cli.Suite") as suite:
            code, report = invoke("run", "--scenario", scenario.id, "--runner", "go")
            self.assertEqual(code, 3)
            self.assertEqual(report["error_kind"], "schema_or_cli")
            self.assertIn(f"{scenario.id}: single-runner mode has no oracle", report["error"])
            suite.assert_not_called()

            data["steps"] = [data["steps"][0], {"id": "probe", "op": "pg.sentinel"}, data["steps"][-1]]
            suite.return_value.run.return_value = {"exit_code": 0, "summary": {}, "scenarios": [],
                                                   "artifacts_dir": "unused"}
            code, _ = invoke("run", "--scenario", scenario.id, "--runner", "go")
            self.assertEqual(code, 0)
            suite.return_value.run.assert_called_once_with([(scenario, ["go"])])

    def test_missing_compiler_is_infrastructure(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            code, report = invoke("run", "--scenario", self.SCENARIO, "--runner", "keel",
                                  "--artifacts-dir", str(root), "--keelc", str(root / "missing-keelc"))
            self.assertEqual(code, 2)
            self.assertEqual(report["scenarios"][0]["failure_kind"], "infrastructure")

    def test_not_implemented_skips_only_when_requested(self):
        sample = next(item for item in load_scenarios() if item.id == "mysql.handshake_and_query.01")
        pending = Scenario(sample.path, {**sample.data, "driver_maturity": "spec_ready"})
        for allow in (False, True):
            with (
                self.subTest(allow=allow), TemporaryDirectory() as directory,
                patch("tck.cli.load_scenarios", return_value=[pending]),
                patch.object(Suite, "check_capabilities", return_value=False),
            ):
                flags = ["--allow-not-implemented"] if allow else []
                code, report = invoke("run", "--scenario", pending.id,
                                      "--artifacts-dir", directory, *flags)
                self.assertEqual(code, 0 if allow else 1)
                self.assertEqual(report["scenarios"][0]["status"], "skipped" if allow else "failed")

    def test_unavailable_active_fixture_does_not_skip(self):
        with TemporaryDirectory() as directory, patch.object(Suite, "check_capabilities", return_value=False):
            code, report = invoke("run", "--scenario", self.SCENARIO, "--allow-not-implemented",
                                  "--artifacts-dir", directory)
        self.assertEqual(code, 1)
        self.assertEqual(report["scenarios"][0]["failure_kind"], "not_implemented")

    def test_wire_assertion_fails_even_when_projections_agree(self):
        def fixture(suite, scenario, runner, namespace, directory):
            request = scenario.request({"host": "127.0.0.1", "port": 5432}, namespace)
            result = observation(runner, request, scenario.data["expected"])
            return request, result, {"name": "same_socket", "detail": "peer disconnected"}

        with TemporaryDirectory() as directory, patch.object(Suite, "check_capabilities", return_value=True), (
            patch.object(Suite, "_run_twin", autospec=True, side_effect=fixture)
        ):
            code, report = invoke("run", "--scenario", self.SCENARIO, "--runner", "keel",
                                  "--artifacts-dir", directory)
        self.assertEqual(code, 1)
        self.assertEqual(report["scenarios"][0]["failure_kind"], "wire_assertion")

    def test_twin_assertion_exit_is_distinct_from_invalid_trace(self):
        with TemporaryDirectory() as directory:
            trace = Path(directory) / "trace.json"
            failed = {"name": "same_socket", "ok": False, "detail": "unexpected disconnect"}
            write_json(trace, {"twin_id": "pg.twin", "ok": False, "assertions": [failed],
                               "bytes_rx": 1, "bytes_tx": 2})
            self.assertEqual(_trace(trace, "pg.twin", 1), failed)
            with self.assertRaisesRegex(InfraError, "invalid trace or exited 0"):
                _trace(trace, "pg.twin", 0)

    def test_existing_artifacts_are_preserved(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build").mkdir()
            existing = root / "report.json"
            existing.write_text("old evidence", encoding="utf-8")
            code, report = invoke("run", "--scenario", self.SCENARIO, "--artifacts-dir", directory)
            self.assertEqual(code, 2)
            self.assertEqual(report["error_kind"], "infrastructure")
            self.assertEqual(existing.read_text(), "old evidence")

    def test_junit_cannot_replace_json_report(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            code, report = invoke("run", "--scenario", self.SCENARIO, "--artifacts-dir", str(root),
                                  "--junit", str(root / "report.json"))
        self.assertEqual(code, 3)
        self.assertEqual(report["error_kind"], "schema_or_cli")


if __name__ == "__main__":
    unittest.main()
