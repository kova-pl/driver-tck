"""Exercise the v2 scenario contract, orchestration, and fixture setup."""

from contextlib import contextmanager
from copy import deepcopy
import json
from pathlib import Path
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tck.diff import compare
from tck.models import ROOT, Scenario, _semantic_check
from tck.runner_bridge import InfraError, Suite, _sweep_offsets, check_twin_metadata, compose_action, write_json
from tck.step_fault import KafkaProduce, MySQLCommit, PostgresCommit, RedisBLPop, _relay
from tck.validator import SchemaError, validate

from test_tck_core import observation


def step(id_, op, **fields):
    return {"id": id_, "op": op, **fields}


def session(*operations):
    return [step("connect", "connect"), *operations, step("close", "close")]


def scenario(protocol="http", *, tier="l1", fixture=None, operations=None, **fields):
    if fixture is None:
        if tier in {"l2", "soak"}:
            fixture = {"kind": "compose", "service": protocol}
        else:
            fixture = {"kind": "twin", "twin_id": f"{protocol}.test"}
    operations = operations or [step("query", f"{protocol}.sentinel")]
    data = {
        "schema_version": "1.0",
        "id": f"{protocol}.v2.01",
        "description": "Exercise the v2 contract",
        "protocol": protocol,
        "tier": tier,
        "driver_maturity": "active",
        "fixture": fixture,
        "runners": ["keel"],
        "steps": session(*operations),
        "expected": [{"id": operation["id"], "outcome": "ok"} for operation in operations],
        **fields,
    }
    return Scenario(Path("v2.yaml"), data)


def check_scenario(candidate):
    validate(candidate.data, "scenario")
    _semantic_check(candidate.data)


def http_response(body="", **fields):
    return {"kind": "http_response", "status": 200, "content_type": "text/plain",
            "body": body, "body_b64": "", **fields}


def v2_audit(result, **fields):
    result["audit"].update(runtime_audit=True, live_bytes_delta=0, live_handles_delta=0, oom_injected=0)
    result["audit"].update(fields)
    return result


class SchemaV2Tests(unittest.TestCase):
    def test_sqlite_memory_setup_and_file_requirements(self):
        fixture = {"kind": "sqlite", "mode": "memory",
                   "setup": [step("create", "sqlite.exec", sql="CREATE TABLE t (id INTEGER)")]}
        candidate = scenario("sqlite", fixture=fixture)
        check_scenario(candidate)
        request = candidate.request({}, "tck_test")
        self.assertEqual(request["target"]["database"], ":memory:")
        self.assertEqual([item["id"] for item in request["steps"]], ["connect", "fixture_create", "query", "close"])
        self.assertIn({"id": "fixture_create", "outcome": "ok"}, candidate.expectations("tck_test"))
        with self.assertRaisesRegex(SchemaError, "require a file"):
            check_scenario(scenario("sqlite", fixture=fixture | {"wal": True}))

    def test_sqlite_role_sync_rejects_a_cycle(self):
        roles = [{"name": name, "steps": session(step("read", "sqlite.query", sql="SELECT 1")),
                  "expected": [{"id": "read", "outcome": "ok"}], "sync": {"read": sync}}
                 for name, sync in (("reader", {"signal": "ready"}),
                                    ("writer", {"wait_for": "ready", "signal": "done"}))]
        candidate = scenario("sqlite", fixture={"kind": "sqlite", "mode": "file"},
                             concurrency={"mode": "roles", "workers": 2, "roles": roles})
        check_scenario(candidate)
        roles[0]["sync"]["read"]["wait_for"] = "done"
        with self.assertRaisesRegex(SchemaError, "cyclic"):
            check_scenario(candidate)

    def test_all_v2_operations_and_fixture_fields(self):
        rows = {"kind": "rows", "command_tag": "SELECT", "affected_rows": 0, "columns": [], "rows": []}
        messages = [{"kind": "text", "val": "猫"}, {"kind": "binary", "val": "AA=="}]
        headers = [{"name": "set-cookie", "value": "a=1"}, {"name": "set-cookie", "value": "b=2"}]
        record = {"key_b64": "", "val_b64": None, "headers": []}
        check_scenario(scenario(
            fixture={"kind": "twin", "twin_id": "http.test", "sweep": "prefix_truncation",
                     "sweep_points": 12, "tls": True, "bad_cert": True},
            operations=[
                step("http", "http.request", method="GET", path="/", headers_wanted=["set-cookie"]),
                step("ws", "http.ws_exchange", path="/ws", messages=messages, expect_ping=True, close_code=1000),
                step("sse", "http.sse_stream", path="/sse", max_events=3, cancel_after_ms=10),
            ],
            expected=[
                {"id": "http", "value": http_response(headers=headers)},
                {"id": "ws", "value": {"kind": "ws_messages", "messages": messages, "pongs": 1, "close_code": 1000}},
                {"id": "sse", "value": {"kind": "sse_events", "events": [
                    {"event": "update", "id": "1", "data": "two\nlines", "retry": -1},
                ]}},
            ],
        ))
        check_scenario(scenario(
            "pg", tier="soak", soak_rounds=20, concurrency={"workers": 4, "mode": "identical"},
            fixture={"kind": "compose", "service": "pg", "profile": "ha", "tls": True,
                     "fault": {"type": "latency", "stream": "downstream", "attributes": {"latency": 100}},
                     "fault_after_step": "after 20ms", "post_check": [step("observe", "pg.query", sql="SELECT 1")],
                     "post_check_expected": [{"id": "observe", "value": rows}]},
            operations=[
                step("save", "pg.savepoint", name="s"), step("rollback", "pg.rollback_to", name="s"),
                step("release", "pg.release_savepoint", name="s"),
                step("pipeline", "pg.pipeline", queries=[{"sql": "SELECT $1", "params": [{"kind": "null"}]}]),
                step("listen", "pg.listen", channel="events"),
                step("notify", "pg.notify", channel="events", payload="ready"),
            ],
        ))
        check_scenario(scenario(
            "redis", fixture={"kind": "twin", "twin_id": "redis.test", "sweep": "oom_alloc", "sweep_points": 1},
            operations=[
                step("multi", "redis.multi"), step("exec", "redis.exec"), step("discard", "redis.discard"),
                step("watch", "redis.watch", keys=["one", "two"]),
                step("block", "redis.blpop", keys=["one"], timeout_sec=5, cancel_after_ms=10),
                step("eval", "redis.eval", script="return ARGV[1]", keys=[],
                     args=[{"kind": "text", "val": "arg"}]),
                step("subscribe", "redis.subscribe", channel="events"),
            ],
            expected=[{"id": "block", "outcome": "err", "error_category": "cancelled"}],
        ))
        check_scenario(scenario(
            "mysql", operations=[step("query", "mysql.multi_query", sql="SELECT 1; SELECT 2"),
                                 step("loop", "mysql.prepare_loop", sql="SELECT ?", params=[], iterations=500)],
            expected=[{"id": "query", "value": {"kind": "result_sets", "sets": [rows, rows]}}],
        ))
        role_steps = session(step("rebalance", "kafka.rebalance_sync", role="consumer", barrier_file="/tmp/local",
                                  expected_min_records=1))
        check_scenario(scenario(
            "kafka", operations=[step("produce", "kafka.produce", compression="zstd", records=[record])],
            concurrency={"workers": 2, "mode": "roles", "roles": [
                {"name": name, "steps": role_steps, "expected": [{"id": "rebalance", "outcome": "ok"}]}
                for name in ("first", "second")
            ]},
            expected=[{"id": "produce", "value": {"kind": "kafka_records",
                                                 "records": [record | {"partition": 0, "offset_rel": 0}]}}],
        ))
        check_scenario(scenario(tier="crosstalk",
                                fixture={"kind": "http_server", "runner": "go", "tls": True, "graceful_drain": True}))

    def test_invalid_v2_fields_are_rejected(self):
        for fields in (
            {"soak_rounds": 0},
            {"concurrency": {"workers": 1, "mode": "identical"}},
            {"concurrency": {"workers": 17, "mode": "identical"}},
            {"concurrency": {"workers": 2, "mode": "roles"}},
            {"fixture": {"kind": "twin", "twin_id": "http.test", "sweep_points": 0}},
            {"tier": "l2", "fixture": {"kind": "compose", "service": "http",
                                       "post_check": [step("x", "http.sentinel")]}},
            {"operations": [step("rq", "http.request", method="GET", path="/", headers_wanted=["Set-Cookie"])]},
            {"operations": [step("rq", "http.request", method="GET", path="/", cancel_after_ms=0)]},
            {"expected": [{"id": "query", "value": {"kind": "result_sets", "sets": [{"kind": "void"}]}}]},
        ):
            with self.subTest(fields=fields), self.assertRaises(SchemaError):
                check_scenario(scenario(**fields))

    def test_runtime_audit_is_an_independent_veto(self):
        request = scenario().request({}, "sample")
        valid = v2_audit(observation("keel", request))
        validate(valid, "observation")
        self.assertIsNone(compare(request, {"keel": valid}))
        for field in ("fd_delta", "live_alloc_delta", "live_bytes_delta", "live_handles_delta"):
            with self.subTest(field=field):
                result = deepcopy(valid)
                result["audit"][field] = -1
                failure = compare(request, {"keel": result})
                self.assertEqual((failure.kind, failure.detail["path"]), ("audit_leak", f"audit.{field}"))
        missing = deepcopy(valid)
        del missing["audit"]["live_bytes_delta"]
        self.assertEqual(compare(request, {"keel": missing}).kind, "audit_unavailable")
        valid["audit"].update(runtime_audit=False, live_handles_delta=9)
        self.assertIsNone(compare(request, {"keel": valid}))
        valid["steps"][1].update(outcome="err", error_category="cancelled")
        validate(valid, "observation")

    def test_spec_ready_twin_can_declare_an_unavailable_oracle(self):
        twins = {"http.test": {"status": "active", "protocol": "http", "supports_go_oracle": False}}
        pending = scenario(driver_maturity="spec_ready", runners=["keel", "go"])
        self.assertEqual(check_twin_metadata(pending, twins), twins["http.test"])
        active = scenario(runners=["keel", "go"])
        with self.assertRaisesRegex(SchemaError, "does not support the Go oracle"):
            check_twin_metadata(active, twins)

    def test_namespace_comparison_keeps_fixture_projections_exact(self):
        candidate = scenario("redis", tier="l2", expected=[
            {"id": "query", "value": {"kind": "text", "val": "${namespace}:key"}},
        ])
        request = candidate.request({}, "keel_ns")
        namespaces = {"keel": "keel_ns", "go": "go_ns"}
        expected = {runner: candidate.expectations(namespace) for runner, namespace in namespaces.items()}
        results = {runner: observation(runner, request, deepcopy(projection)) for runner, projection in expected.items()}
        self.assertIsNone(compare(request, results, expected_by_runner=expected, namespaces=namespaces))
        results["keel"]["steps"][1]["value"]["val"] = "go_ns:key"
        failure = compare(request, results, expected_by_runner=expected, namespaces=namespaces)
        self.assertEqual(failure.detail["reference"], "fixture")


class StepFaultTests(unittest.TestCase):
    def test_redis_latency_is_installed_before_blpop_and_after_auth(self):
        auth = b"*2\r\n$4\r\nAUTH\r\n$5\r\nBLPOP\r\n"
        pop = b"*3\r\n$5\r\nBLPOP\r\n$3\r\nkey\r\n$1\r\n1\r\n"
        client, proxy_client = socket.socketpair()
        server, proxy_server = socket.socketpair()
        activated = Event()
        stop = Event()
        thread = Thread(target=_relay, args=(proxy_client, proxy_server, RedisBLPop(1), activated.set, stop))
        thread.start()
        try:
            with client, server, client.makefile("rb") as replies, server.makefile("rb") as requests:
                client.settimeout(2)
                server.settimeout(2)
                client.sendall(auth)
                self.assertEqual(requests.read(len(auth)), auth)
                server.sendall(b"+OK\r\n")
                self.assertEqual(replies.read(5), b"+OK\r\n")
                self.assertFalse(activated.is_set())
                client.sendall(pop[:-1])
                self.assertFalse(activated.is_set())
                client.sendall(pop[-1:])
                self.assertEqual(requests.read(len(pop)), pop)
                self.assertTrue(activated.is_set())
        finally:
            stop.set()
            thread.join(timeout=2)
            proxy_client.close()
            proxy_server.close()
        self.assertFalse(thread.is_alive())

    def test_relay_forwards_prior_reply_and_withholds_fragmented_target_reply(self):
        def pg(tag, body):
            return tag + (len(body) + 4).to_bytes(4, "big") + body

        def mysql(sequence, body):
            return len(body).to_bytes(3, "little") + bytes([sequence]) + body

        def kafka(body):
            return len(body).to_bytes(4, "big") + body

        for protocol, request, before, target in (
            (PostgresCommit(1), pg(b"Q", b"COMMIT\x00"), pg(b"N", b"notice"), pg(b"C", b"COMMIT\x00")),
            (MySQLCommit(1), mysql(0, b"\x03COMMIT"), b"", mysql(1, b"\x00ok")),
            (KafkaProduce(), kafka(b"\x00\x00\x00\x03\x00\x00\x00\x01"), b"", kafka(b"\x00\x00\x00\x01ok")),
        ):
            with self.subTest(protocol=type(protocol).__name__):
                client, proxy_client = socket.socketpair()
                server, proxy_server = socket.socketpair()
                stop, reset = Event(), Event()
                errors = []

                def relay():
                    try:
                        with proxy_client, proxy_server:
                            _relay(proxy_client, proxy_server, protocol, reset.set, stop)
                    except OSError as exc:
                        errors.append(exc)

                thread = Thread(target=relay)
                thread.start()
                try:
                    with client, server:
                        client.settimeout(2)
                        server.settimeout(2)
                        client.sendall(request[:2])
                        client.sendall(request[2:])
                        with server.makefile("rb") as stream:
                            self.assertEqual(stream.read(len(request)), request)
                        if before:
                            server.sendall(before)
                            with client.makefile("rb") as stream:
                                self.assertEqual(stream.read(len(before)), before)
                        server.sendall(target[:2])
                        self.assertFalse(reset.is_set())
                        server.sendall(target[2:])
                        self.assertEqual(client.recv(1), b"")
                        self.assertTrue(reset.is_set())
                finally:
                    stop.set()
                    thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])


class SuiteV2Tests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name).resolve()
        self.args = SimpleNamespace(artifacts_dir=self.path, junit=None, runner="keel", keelc=None,
                                    allow_not_implemented=False, strict_runtime_audit=False)
        self.suite = Suite(SimpleNamespace(name="test"), self.args)
        self.suite.binaries = {"keel": Path("keel-runner"), "go": Path("go-runner")}
        self.capabilities = patch.object(self.suite, "check_capabilities", return_value=True)
        self.capabilities.start()
        self.addCleanup(self.capabilities.stop)

    def test_sqlite_file_shared_by_workers_then_read_by_observer_and_removed(self):
        candidate = scenario("sqlite", fixture={
            "kind": "sqlite", "mode": "file", "wal": True, "read_only": True, "busy_timeout_ms": 25,
            "setup": [step("seed", "sqlite.exec", sql="CREATE TABLE t (id INTEGER)")],
            "post_check": [step("observe", "sqlite.query", sql="SELECT id FROM t")],
            "post_check_expected": [{"id": "observe", "outcome": "ok"}],
        }, concurrency={"mode": "identical", "workers": 2})
        directory = self.path / "sqlite"
        directory.mkdir()
        visits = []

        def request(_binary, runner, payload, worker_dir, suffix="", *, extra_args=()):
            target = payload["target"]
            db = Path(target["database"])
            self.assertTrue(db.is_relative_to(directory))
            self.assertEqual(target["busy_timeout_ms"], 25)
            self.assertTrue(target["wal"])
            self.assertEqual(target["read_only"], suffix != ".setup")
            if suffix == ".setup":
                db.touch()
                db.with_suffix(".db-wal").touch()
            self.assertTrue(db.is_file())
            visits.append((suffix, runner, db, worker_dir))
            return observation(runner, payload)

        with patch.object(self.suite, "_request", side_effect=request), patch.object(self.suite, "build"):
            failure, skipped, _ = self.suite._round(candidate, ["keel", "go"], directory)
        self.assertIsNone(failure)
        self.assertIsNone(skipped)
        for start, runner in ((0, "keel"), (4, "go")):
            group = visits[start:start + 4]
            self.assertEqual([visit[:2] for visit in group],
                             [(".setup", "go"), ("", runner), ("", runner), (".post_check", "go")])
            self.assertEqual(len({visit[2] for visit in group}), 1)
            self.assertFalse(group[0][2].parent.exists())
        self.assertNotEqual(visits[0][2], visits[4][2])

    def test_sqlite_oom_sweep_uses_fresh_files_and_runtime_audit(self):
        candidate = scenario("sqlite", fixture={"kind": "sqlite", "mode": "file",
                                                "sweep": "oom_alloc", "sweep_points": 2})
        directory = self.path / "sqlite-sweep"
        directory.mkdir()
        trials = {}

        def request(_binary, runner, payload, worker_dir, *, extra_args=()):
            db = Path(payload["target"]["database"])
            self.assertTrue(db.is_relative_to(worker_dir))
            db.touch()
            trials[extra_args] = db
            injected = int(bool(extra_args))
            result = v2_audit(observation(runner, payload), oom_injected=injected)
            if injected:
                result["steps"][1].update(outcome="err", error_category="oom", conn_alive_after=False)
            return result

        with patch.object(self.suite, "_request", side_effect=request):
            failure, skipped, _ = self.suite._round(candidate, ["keel"], directory)
        self.assertIsNone(failure)
        self.assertIsNone(skipped)
        self.assertEqual(set(trials), {(), ("--oom-fail-after", "0"), ("--oom-fail-after", "1")})
        self.assertEqual(len(set(trials.values())), 3)
        self.assertTrue(all(not path.parent.exists() for path in trials.values()))

    def test_independent_post_check_pass_mismatch_and_after_timeout(self):
        direct = {"host": "127.0.0.1", "port": 15432, "tls": True, "ca_file": str(self.path / "ca.pem")}
        value = {"kind": "int", "val": 1}
        candidate = scenario("pg", tier="l2", fixture={
            "kind": "compose", "service": "pg", "tls": True,
            "fault": {"type": "reset_peer", "stream": "downstream", "attributes": {"timeout": 0}},
            "post_check": [step("observe", "pg.query", sql="SELECT 1 FROM ${namespace}_table")],
            "post_check_expected": [{"id": "observe", "value": value}],
        })
        events = []

        @contextmanager
        def proxy(*_):
            events.append("proxy on")
            try:
                yield {"host": "127.0.0.1", "port": 25432}
            finally:
                events.append("proxy off")

        def request(_binary, runner, payload, _directory, suffix=""):
            if suffix == ".post_check":
                events.append("observer")
                self.assertEqual(runner, "go")
                self.assertEqual(payload["target"]["port"], 15432)
                self.assertTrue(payload["target"]["tls"])
                self.assertEqual(payload["target"]["ca_file"], direct["ca_file"])
                self.assertEqual(payload["steps"][1]["sql"], "SELECT 1 FROM test_ns_table")
                self.assertEqual([s["op"] for s in payload["steps"]], ["connect", "pg.query", "close"])
                result = observation(runner, payload, [{"id": "observe", "value": observed}])
                result["audit"].update(fd_after=3 + fd_delta, fd_before=3, fd_delta=fd_delta)
                return result
            events.append("primary")
            self.assertEqual(payload["target"]["port"], 25432)
            if timed_out:
                raise InfraError("execution timed out")
            return observation(runner, payload)

        for observed, timed_out, fd_delta, kind in (
            (value, False, 0, None),
            ({"kind": "int", "val": 2}, False, 0, "observation_mismatch"),
            (value, False, 1, "audit_leak"),
            (value, True, 0, None),
        ):
            with self.subTest(timed_out=timed_out, kind=kind), TemporaryDirectory(dir=self.path) as directory:
                events.clear()
                with (patch.object(self.suite, "_prepare_compose", return_value=("pg", direct)),
                      patch("tck.runner_bridge._fault", proxy),
                      patch.object(self.suite, "_request", side_effect=request)):
                    if timed_out:
                        with self.assertRaisesRegex(InfraError, "timed out"):
                            self.suite._run_compose(candidate, "keel", "test_ns", Path(directory))
                    else:
                        _, _, failure = self.suite._run_compose(candidate, "keel", "test_ns", Path(directory))
                        self.assertEqual(failure.kind if failure else None, kind)
                        if failure:
                            self.assertEqual(failure.detail["reference"], "post_check")
                            if fd_delta:
                                self.assertEqual(failure.detail["path"], "audit.fd_delta")
                                self.assertEqual(failure.detail["actual"], 1)
                            self.assertTrue((Path(directory) / "post_check.failure.json").is_file())
                self.assertEqual(events, ["proxy on", "primary", "proxy off", "observer"])

    def test_prefix_sweep_probes_and_checks_deterministic_offsets(self):
        candidate = scenario(fixture={"kind": "twin", "twin_id": "http.test",
                                      "sweep": "prefix_truncation", "sweep_points": 12})
        self.suite.twins = {"http.test": {"status": "active", "protocol": "http", "supports_go_oracle": True}}
        called = []

        def twin(worker, runner, namespace, directory, *, truncate_at=None, truncate_step=None):
            payload = worker.request({}, namespace)
            expected = worker.expectations(namespace)
            if truncate_at is None:
                write_json(directory / "twin.trace.json", {"bytes_tx": 100, "frames": [
                    {"direction": "tx", "start_offset": 0, "end_offset": 100, "step_index": 1},
                ]})
            else:
                called.append(truncate_at)
                self.assertEqual(truncate_step, 1)
                write_json(directory / "twin.trace.json", {"truncation": {"offset": truncate_at, "step_index": 1}})
                expected = [{"id": "query", "outcome": "err", "error_category": error}]
            return payload, observation(runner, payload, expected), None

        for error, expected_code in (("transport_error", 0), ("timeout", 1)):
            with self.subTest(error=error), TemporaryDirectory(dir=self.path) as directory:
                called.clear()
                with patch.object(self.suite, "_run_twin", side_effect=twin):
                    failure, skip = self.suite._scenario(candidate, ["keel"], Path(directory))
                self.assertIsNone(skip)
                self.assertEqual(int(failure is not None), expected_code)
                if not failure:
                    self.assertEqual(called, _sweep_offsets(100, 12))
                    self.assertEqual(len(called), 12)
                    self.assertTrue({1, 2, 3, 5, 16, 99} <= set(called))
                else:
                    self.assertEqual(failure.detail["truncate_at"], 1)
        self.assertEqual(_sweep_offsets(5, 12), [1, 2, 3, 4])

    def test_prefix_sweep_rejects_success_at_cut_and_changed_earlier_response(self):
        candidate = scenario(fixture={"kind": "twin", "twin_id": "http.test", "sweep": "prefix_truncation"},
                             operations=[step("first", "http.request"), step("cut", "http.request"),
                                         step("sentinel", "http.sentinel")])
        request = candidate.request({}, "ns")
        baseline = observation("go", request, [{"id": "first", "value": http_response("complete")}])
        result = deepcopy(baseline)
        result["steps"][3].update(outcome="err", error_category="transport_error")
        failure, _ = self.suite._check_sweep(candidate, "go", request, result, None, baseline, affected=2)
        self.assertEqual(failure.detail["step"], "cut")
        result["steps"][2].update(outcome="err", error_category="transport_error")
        self.assertEqual(self.suite._check_sweep(candidate, "go", request, result, None, baseline, affected=2),
                         (None, None))
        result["steps"][1]["value"] = http_response("partial")
        failure, _ = self.suite._check_sweep(candidate, "go", request, result, None, baseline, affected=2)
        self.assertEqual(failure.detail["step"], "first")

    def test_twin_command_passes_cut_and_oom_flags(self):
        candidate = scenario()
        self.suite.twins = {"http.test": {"twin_id": "http.test", "tls": False}}
        endpoint = {"twin_id": "http.test", "host": "127.0.0.1", "port": 8443, "tls": False, "ca_file": ""}

        @contextmanager
        def background(command, *_):
            captured.extend(command)
            yield SimpleNamespace(wait=lambda **_: 0)

        def request(_binary, runner, payload, _directory, **kwargs):
            flags.extend(kwargs.get("extra_args", ()))
            return observation(runner, payload)

        for options, trace in (({"truncate_at": 3}, {
            "twin_id": "http.test", "ok": True, "bytes_rx": 1, "bytes_tx": 3,
            "assertions": [{"ok": True, "name": "prefix_truncated", "detail": "confirmed"}],
        }), ({"oom_after": 0}, {
            "twin_id": "http.test", "ok": True, "bytes_rx": 1, "bytes_tx": 3, "assertions": [],
        })):
            with self.subTest(options=options), TemporaryDirectory(dir=self.path) as directory:
                captured, flags = [], []
                runner_dir = Path(directory)
                write_json(runner_dir / "twin.trace.json", trace)
                with (patch("tck.runner_bridge._background", background),
                      patch("tck.runner_bridge._ready", return_value=endpoint),
                      patch.object(self.suite, "_request", side_effect=request)):
                    self.suite._run_twin(candidate, "keel", "ns", runner_dir, **options)
                    if "truncate_at" in options:
                        self.assertEqual(captured[-2:], ["--truncate-at", "3"])
                        with self.assertRaisesRegex(InfraError, "did not confirm"):
                            self.suite._run_twin(candidate, "keel", "ns", runner_dir, truncate_at=2)
                    else:
                        self.assertEqual(flags, ["--oom-fail-after", "0"])

    def test_oom_sweep_success_skip_strict_leak_and_crash(self):
        candidate = scenario(fixture={"kind": "twin", "twin_id": "http.test",
                                      "sweep": "oom_alloc", "sweep_points": 4})
        payload = candidate.request({}, "ns")
        baseline = observation("keel", payload)
        calls = []

        def twin(worker, runner, namespace, directory, *, oom_after):
            calls.append(oom_after)
            if case == "crash":
                raise InfraError("Keel runner exited -6")
            result = v2_audit(observation(runner, payload))
            if case in {"skip", "strict"}:
                result["audit"]["runtime_audit"] = False
            elif oom_after == 0 and case not in {"no_hits", "ignored_hit"}:
                result["steps"][1].update(outcome="err", error_category="oom", conn_alive_after=False)
                result["audit"]["oom_injected"] = 1
            if case == "ignored_hit":
                result["audit"]["oom_injected"] = 1
            if case == "leak":
                result["audit"]["live_bytes_delta"] = 16
            return payload, result, None

        cases = {"success": (None, 4), "skip": (None, 1), "strict": ("audit_unavailable", 1),
                 "leak": ("audit_leak", 1), "crash": ("infrastructure", 1),
                 "no_hits": ("audit_unavailable", 4), "ignored_hit": ("observation_mismatch", 1)}
        for case, (kind, attempts) in cases.items():
            with self.subTest(case=case), TemporaryDirectory(dir=self.path) as directory:
                calls.clear()
                self.args.strict_runtime_audit = case == "strict"
                with patch.object(self.suite, "_run_twin", side_effect=twin):
                    failure, skipped = self.suite._sweep(candidate, "keel", "ns", Path(directory), baseline)
                self.assertEqual(failure.kind if failure else None, kind)
                self.assertEqual(bool(skipped), case == "skip")
                self.assertEqual(calls, list(range(attempts)))

    def test_oom_sweep_requires_closed_session_through_explicit_close(self):
        candidate = scenario(fixture={"kind": "twin", "twin_id": "http.test", "sweep": "oom_alloc"})
        request = candidate.request({}, "ns")
        baseline = observation("keel", request)
        result = v2_audit(observation("keel", request, [
            {"id": "connect", "outcome": "err", "error_category": "oom", "conn_alive_after": False},
            {"id": "query", "outcome": "err", "error_category": "closed", "conn_alive_after": False},
        ]), oom_injected=1)
        self.assertEqual(self.suite._check_sweep(candidate, "keel", request, result, None, baseline), (None, None))
        for index, changes, field in (
            (0, {"conn_alive_after": True}, "conn_alive_after"),
            (1, {"outcome": "ok", "error_category": "none"}, "error_category"),
            (1, {"conn_alive_after": True}, "conn_alive_after"),
            (2, {"outcome": "err", "error_category": "closed"}, "error_category"),
        ):
            with self.subTest(index=index, changes=changes):
                bad = deepcopy(result)
                bad["steps"][index].update(changes)
                failure, _ = self.suite._check_sweep(candidate, "keel", request, bad, None, baseline)
                self.assertEqual(failure.detail["step"], bad["steps"][index]["id"])
                self.assertEqual(failure.detail["path"], field)

    def test_concurrent_identical_workers_overlap_and_audit_every_round(self):
        candidate = scenario(tier="soak", soak_rounds=3, concurrency={"workers": 3, "mode": "identical"})
        barrier = Barrier(3)
        calls = []
        starts = []

        @contextmanager
        def start(_binary, directory, _runner, rounds):
            starts.append(directory)
            self.assertEqual(rounds, 3)
            yield SimpleNamespace(process=SimpleNamespace(pid=len(starts)), finish=lambda: None)

        def request(_binary, runner, payload, directory):
            barrier.wait(timeout=2)
            calls.append((payload["target"]["namespace"], directory))
            result = observation(runner, payload)
            if case == "growth" and directory.parents[1].name == "round-0002":
                result["audit"]["rss_kb_after"] += 16000
            return result

        for case in ("pass", "growth"):
            with self.subTest(case=case), TemporaryDirectory(dir=self.path) as directory:
                calls.clear()
                starts.clear()
                with (patch.object(self.suite, "_prepare_compose",
                                   return_value=("http", {"host": "127.0.0.1", "port": 18080})),
                      patch("tck.runner_bridge.SoakRunner.start", start),
                      patch.object(self.suite, "_request", side_effect=request)):
                    failure, skipped = self.suite._scenario(candidate, ["keel"], Path(directory))
                self.assertIsNone(skipped)
                evidence = json.loads((Path(directory) / "rss.json").read_text())["rss_kb_after"]
                rounds = 2 if case == "growth" else 3
                self.assertEqual((len(evidence), len(calls)), (rounds, rounds * 3))
                self.assertEqual(len({ns for ns, _ in calls}), rounds)
                self.assertEqual(len({directory for _, directory in calls}), rounds * 3)
                self.assertEqual(len(starts), 3)
                if case == "growth":
                    self.assertEqual(failure.kind, "audit_leak")
                    self.assertEqual(failure.detail["round"], 2)
                else:
                    self.assertIsNone(failure)

    def test_soak_detects_rss_growth_from_state_retained_in_one_process(self):
        candidate = scenario(tier="soak", soak_rounds=3)
        template = observation("keel", candidate.request({}, "ns"))
        runner = self.path / "soak-runner.py"
        runner.write_text("#!/usr/bin/env python3\n" + f"""
import json
from pathlib import Path
import sys

request, output = Path(sys.argv[2]), Path(sys.argv[4])
rounds = int(sys.argv[6])
assert sys.argv[5] == "--soak-rounds" and sys.argv[7:] == ["--soak-control", "stdin"]
result = {template!r}
retained = []
for _ in range(rounds):
    if not sys.stdin.buffer.read(1):
        break
    retained.append(json.loads(request.read_text())["target"]["namespace"])
    assert len(set(retained)) == len(retained)
    result["audit"]["rss_kb_after"] = 4096 + 16000 * (len(retained) - 1)
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(result))
    temporary.replace(output)
""", encoding="utf-8")
        runner.chmod(0o755)
        self.suite.binaries["keel"] = runner
        with (TemporaryDirectory(dir=self.path) as directory,
              patch.object(self.suite, "_prepare_compose",
                           return_value=("http", {"host": "127.0.0.1", "port": 18080}))):
            directory = Path(directory)
            failure, skipped = self.suite._scenario(candidate, ["keel"], directory)
            self.assertIsNone(skipped)
            self.assertEqual(failure.kind, "audit_leak")
            self.assertEqual(failure.detail["round"], 2)
            evidence = json.loads((directory / "rss.json").read_text())
            self.assertEqual(evidence["rss_kb_after"], [{"keel": [4096]}, {"keel": [20096]}])
            self.assertEqual(evidence["final_rss_kb_after"], {"keel": [20096]})
            self.assertEqual(len(evidence["runner_pids"]["keel"]), 1)

    def test_roles_share_a_barrier_namespace_and_group_with_role_specific_assertions(self):
        roles = [
            {"name": name, "steps": session(step(name, "kafka.rebalance_sync", expected_min_records=minimum)),
             "expected": [{"id": name, "value": {"kind": "int", "val": minimum}}]}
            for name, minimum in (("first", 1), ("second", 2))
        ]
        candidate = scenario("kafka", tier="l2", concurrency={"workers": 2, "mode": "roles", "roles": roles})
        barrier = Barrier(2)
        requests = []

        def request(_binary, runner, payload, _directory):
            barrier.wait(timeout=2)
            requests.append(payload)
            step_ = payload["steps"][1]
            return observation(runner, payload, [{"id": step_["id"], "value": {
                "kind": "int", "val": step_["expected_min_records"],
            }}])

        with (patch.object(self.suite, "_prepare_compose",
                           return_value=("kafka", {"host": "127.0.0.1", "port": 19092})) as prepare,
              patch.object(self.suite, "_request", side_effect=request)):
            self.assertEqual(self.suite._scenario(candidate, ["keel"], self.path), (None, None))
        prepare.assert_called_once()
        self.assertEqual({payload["steps"][1]["role"] for payload in requests}, {"first", "second"})
        self.assertEqual(len({payload["steps"][1]["barrier_file"] for payload in requests}), 1)
        self.assertEqual(len({payload["target"]["group_id"] for payload in requests}), 1)
        self.assertEqual(len({payload["target"]["topic"] for payload in requests}), 1)

    def test_https_cross_talk_passes_trust_and_waits_for_graceful_exit(self):
        candidate = scenario(tier="crosstalk", fixture={
            "kind": "http_server", "runner": "go", "tls": True, "graceful_drain": True,
        }, operations=[step("drain", "http.request", method="GET", path="/slow-drain")])
        events = []

        @contextmanager
        def background(command, *_):
            self.assertEqual(command[-4:], ["--tls-cert", str(self.path / "server.crt"),
                                            "--tls-key", str(self.path / "server.key")])

            def wait(**_):
                events.append("server exited")
                return 0
            yield SimpleNamespace(wait=wait)

        def request(_binary, runner, payload, _directory):
            self.assertTrue(payload["target"]["tls"])
            self.assertEqual(payload["target"]["ca_file"], str(self.path / "ca.pem"))
            events.append("drained")
            return observation(runner, payload, [{"id": "drain", "value": http_response(body="drained")}])

        with (patch("tck.runner_bridge._certificates", return_value=self.path),
              patch("tck.runner_bridge._ready", return_value={"host": "127.0.0.1", "port": 8443, "runner": "go"}),
              patch("tck.runner_bridge._background", background),
              patch.object(self.suite, "_request", side_effect=request)):
            _, _, failure = self.suite._run_http(candidate, "keel", "ns", self.path)
        self.assertIsNone(failure)
        self.assertEqual(events, ["drained", "server exited"])

    def test_https_fixture_keeps_the_final_response_alive_before_shutdown(self):
        candidate = scenario(tier="crosstalk", fixture={"kind": "http_server", "runner": "go", "tls": True},
                             expected=[{"id": "query", "conn_alive_after": True}])
        events = []

        @contextmanager
        def background(command, *_):
            self.assertEqual(command[command.index("--max-requests") + 1], "2")
            yield SimpleNamespace(wait=lambda **_: 0)

        def request(_binary, runner, payload, _directory):
            events.append("client finished")
            return observation(runner, payload)

        def shutdown(endpoint, _timeout):
            self.assertTrue(endpoint["tls"])
            self.assertEqual(endpoint["port"], 8443)
            events.append("shutdown")

        with (patch("tck.runner_bridge._certificates", return_value=self.path),
              patch("tck.runner_bridge._ready", return_value={"host": "127.0.0.1", "port": 8443, "runner": "go"}),
              patch("tck.runner_bridge._background", background),
              patch("tck.runner_bridge._shutdown_http", side_effect=shutdown),
              patch.object(self.suite, "_request", side_effect=request)):
            _, _, failure = self.suite._run_http(candidate, "keel", "ns", self.path)
        self.assertIsNone(failure)
        self.assertEqual(events, ["client finished", "shutdown"])

    def test_keel_http_server_audit_vetoes_successful_client(self):
        candidate = scenario(tier="crosstalk", fixture={"kind": "http_server", "runner": "keel"})
        self.suite.capabilities["keel"] = {"http": {"features": ["server_runtime_audit"]}}
        audit_path = self.path / "keel-server.audit.json"

        @contextmanager
        def background(command, *_):
            self.assertEqual(command[command.index("--audit-file") + 1], str(audit_path))

            def wait(**_):
                audit_path.write_text(json.dumps({"supported": True, "runtime_audit": True, "fd_delta": 0,
                                                 "live_alloc_delta": 0, "live_bytes_delta": 0, "live_handles_delta": 1}))
                return 0

            yield SimpleNamespace(wait=wait)

        def request(_binary, runner, payload, _directory):
            return observation(runner, payload)

        with (patch("tck.runner_bridge._ready", return_value={"host": "127.0.0.1", "port": 8080, "runner": "keel"}),
              patch("tck.runner_bridge._background", background),
              patch.object(self.suite, "_request", side_effect=request)):
            _, _, failure = self.suite._run_http(candidate, "go", "ns", self.path)
        self.assertEqual(failure.kind, "audit_leak")
        self.assertEqual(failure.detail["path"], "audit.live_handles_delta")
        self.assertEqual(failure.detail["participant"], "server")


class CertificatesTests(unittest.TestCase):
    def test_gen_certs_trusted_sans_permissions_and_reuse(self):
        script = ROOT / "docker/gen-certs.sh"
        with TemporaryDirectory() as directory:
            target = Path(directory) / "tls"
            first = subprocess.run([str(script), str(target)], capture_output=True, text=True, timeout=20)
            self.assertEqual(first.returncode, 0, first.stderr)
            ca, cert, key = (target / name for name in ("ca.pem", "server.crt", "server.key"))
            verified = subprocess.run(["openssl", "verify", "-x509_strict", "-CAfile", str(ca), str(cert)],
                                      check=True, capture_output=True, text=True, timeout=10)
            self.assertTrue(verified.stdout.rstrip().endswith(": OK"))
            spec = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                                  check=True, capture_output=True, text=True, timeout=10).stdout
            for name in ("localhost", "http", "pg", "redis", "mysql", "kafka", "kafka2"):
                self.assertRegex(spec, rf"DNS:{name}(?:,|\s)")
            self.assertIn("IP Address:127.0.0.1", spec)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            original = [path.read_bytes() for path in (ca, cert, key)]
            subprocess.run([str(script), str(target)], check=True, timeout=10)
            self.assertEqual([path.read_bytes() for path in (ca, cert, key)], original)

    def test_compose_up_runs_generation_before_ha_start(self):
        with TemporaryDirectory() as directory:
            tls = Path(directory) / "tls"
            done = SimpleNamespace(returncode=0)
            with (patch("tck.runner_bridge.TLS_DIR", tls),
                  patch("tck.runner_bridge._execute", return_value=done) as execute):
                compose_action("up", "ha")
            generator, docker = [call.args[0] for call in execute.call_args_list]
            self.assertEqual(generator, [str(ROOT / "docker/gen-certs.sh"), str(tls)])
            self.assertIn("ha", docker)
            self.assertIn("--wait", docker)


if __name__ == "__main__":
    unittest.main()
