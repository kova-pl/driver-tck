"""Exercise the public CLI with raw protocol clients on loopback."""

import base64
from contextlib import contextmanager, suppress
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from wire_twins import Twin
from wire_twins.cli import registry
from wire_twins.tcp_fault import Peer, Trace, serve

CLI = [sys.executable, "-m", "wire_twins.cli"]
TWIN_IDS = {
    "http.chunked_keepalive_fragmented",
    "http.head_and_1xx_boundary",
    "http.malformed_smuggling_reject",
    "http.tls_premature_eof",
    "http.ws_fragmented_ping_interleave",
    "http.sse_utf8_crlf_split",
    "http.multi_header_and_304",
    "http.tls_bad_cert_and_sni",
    "http.expect_100_continue",
    "pg.scram_auth_and_query",
    "pg.scram_bad_server_sig",
    "pg.extended_error_recovery",
    "pg.tx_failed_rollback_recovery",
    "pg.frame_limit_reject",
    "pg.ssl_request_refused",
    "pg.tls_scram_ok",
    "pg.async_notify_and_notice_interleave",
    "pg.extended_pipeline_batch_error",
    "pg.type_matrix_and_large_rows",
    "redis.resp3_pipeline_push_recovery",
    "redis.server_error_sync",
    "redis.malformed_frame_disconnect",
    "redis.oversize_bulk_reject",
    "redis.nesting_limit_reject",
    "redis.tls_auth_acl_error",
    "redis.multi_exec_watch_abort",
    "redis.blocking_timeout_and_push",
    "redis.pipeline_limit_1024_boundary",
    "mysql.handshake_and_query",
    "mysql.packet_16mb_boundary",
    "mysql.duplicate_key_recovery",
    "mysql.prepared_null_binary",
    "mysql.commit_disconnect_ambiguity",
    "mysql.caching_sha2_auth",
    "mysql.multi_result_set",
    "mysql.prepared_null_binary_rotation",
    "kafka.api_versions_and_metadata",
    "kafka.idempotent_duplicate_suppression",
    "kafka.ordered_headers",
    "kafka.rebalance_offset_commit",
    "kafka.produce_partial_partition_retry",
    "kafka.idempotent_ack_loss",
    "kafka.rebalance_illegal_generation",
    "kafka.ordered_headers_wire",
}
TLS_TWIN_IDS = {
    "http.tls_premature_eof", "http.tls_bad_cert_and_sni", "pg.ssl_request_refused",
    "pg.tls_scram_ok", "redis.tls_auth_acl_error",
}


def exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise EOFError(f"expected {size} bytes, received {len(data)}")
    return data


class TwinTests(unittest.TestCase):
    @contextmanager
    def start(self, twin_id, *, pattern="1,2,3", timeout="8", success=True,
              expect_traffic=True, options=()):
        with tempfile.TemporaryDirectory() as directory:
            ready_path = Path(directory, "ready.json")
            trace_path = Path(directory, "trace.json")
            with subprocess.Popen(
                CLI + ["serve", "--twin", twin_id, "--port", "0",
                       "--ready-file", str(ready_path), "--trace-file", str(trace_path),
                       "--fragment-pattern", pattern, "--timeout-sec", timeout, *options],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as process:
                try:
                    deadline = time.monotonic() + 4
                    while not ready_path.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if not ready_path.exists():
                        self.fail(trace_path.read_text() if trace_path.exists() else "ready file missing")
                    ready = json.loads(ready_path.read_text())
                    self.assertEqual(set(ready), {"host", "port", "tls", "ca_file", "twin_id"})
                    self.assertEqual(ready["twin_id"], twin_id)
                    self.assertEqual(ready["host"], "127.0.0.1")
                    self.assertGreater(ready["port"], 0)
                    self.assertFalse(ready_path.with_suffix(".json.tmp").exists())
                    trace = {}
                    yield ready, trace
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(stdout, b"")
                    self.assertEqual(stderr, b"")
                    trace.update(json.loads(trace_path.read_text()))
                    self.assertEqual(process.returncode, 0 if success else 1, trace)
                    self.assertEqual(trace["twin_id"], twin_id)
                    self.assertIs(trace["ok"], success)
                    self.assertTrue(trace["assertions"])
                    self.assertFalse(trace_path.with_suffix(".json.tmp").exists())
                    if success:
                        if expect_traffic:
                            self.assertGreater(trace["bytes_rx"], 0)
                            self.assertGreater(trace["bytes_tx"], 0)
                        self.assertEqual(
                            trace["bytes_tx"], sum(frame["bytes"] for frame in trace["frames"] if frame["direction"] == "tx")
                        )
                        self.assertTrue(all(assertion["ok"] for assertion in trace["assertions"]))
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.communicate(timeout=4)

    @contextmanager
    def connect(self, ready):
        with socket.create_connection((ready["host"], ready["port"]), timeout=4) as raw:
            if ready["tls"]:
                context = ssl.create_default_context(cafile=ready["ca_file"])
                with context.wrap_socket(
                    raw, server_hostname="localhost", suppress_ragged_eofs=False,
                ) as client:
                    with client.makefile("rb") as stream:
                        yield client, stream
            else:
                self.assertEqual(ready["ca_file"], "")
                with raw.makefile("rb") as stream:
                    yield raw, stream

    def test_cli_list(self):
        result = subprocess.run(CLI + ["list", "--json"], capture_output=True, check=True, timeout=4)
        values = json.loads(result.stdout)
        self.assertEqual({item["twin_id"] for item in values}, TWIN_IDS)
        self.assertEqual(len(values), len(TWIN_IDS))
        self.assertTrue(all(callable(twin.script) for twin in registry().values()))
        for item in values:
            fields = {"twin_id", "protocol", "description", "supports_go_oracle", "tls"}
            self.assertEqual(set(item), fields)
            self.assertEqual(item["protocol"], item["twin_id"].split(".")[0])
            self.assertIs(type(item["supports_go_oracle"]), bool)
            self.assertIs(item["tls"], item["twin_id"] in TLS_TWIN_IDS)
            self.assertTrue(item["description"])

    def test_cli_invalid_transport_options(self):
        for arguments in (
            ["--fragment-pattern", "1,0,3"], ["--fragment-pattern", "1,"],
            ["--timeout-sec", "nan"], ["--timeout-sec", "0"], ["--port", "65536"],
            ["--truncate-at", "-1"], ["--truncate-at", "one"],
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    CLI + ["serve", "--twin", "http.head_and_1xx_boundary", "--ready-file", "unused",
                           "--trace-file", "unused", *arguments],
                    capture_output=True, timeout=4,
                )
                self.assertEqual(result.returncode, 2)

    def test_accept_timeout(self):
        with self.start("http.head_and_1xx_boundary", timeout="0.15", success=False) as (_, trace):
            pass
        self.assertIn("TimeoutError", trace["assertions"][-1]["detail"])

    def test_fragmentation_and_short_writes(self):
        class ShortWriter:
            def __init__(self):
                self.fragments = []
                self.received = bytearray()

            def settimeout(self, timeout):
                pass

            def send(self, data):
                self.fragments.append(len(data))
                self.received.extend(data[:1])
                return 1

        sock = ShortWriter()
        trace = Trace("transport")
        Peer(sock, trace, (1, 2, 3), time.monotonic() + 1).send(b"1234567", "test")
        self.assertEqual(sock.fragments, [1, 2, 1, 3, 2, 1, 1])
        self.assertEqual(sock.received, b"1234567")
        self.assertEqual(trace.bytes_tx, 7)

    def test_prefix_truncation_all_protocols(self):
        cases = (
            ("http.head_and_1xx_boundary", b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n",
             b"HTTP/1.1 100 Continue\r\n\r\nHTT"),
            ("pg.scram_auth_and_query", struct.pack("!II", 8, 80877103), b"N"),
            ("redis.malformed_frame_disconnect", self.redis_request(b"GET", b"key"), b"$3\r"),
            ("mysql.handshake_and_query", b"", b"S\0\0\0\n8."),
            ("kafka.api_versions_and_metadata",
             struct.pack("!ihhih", 10, 18, 0, 42, 0), b"\0\0\0\x16\0\0"),
        )
        for twin_id, request, prefix in cases:
            with self.subTest(twin=twin_id):
                with self.start(twin_id, options=("--truncate-at", str(len(prefix))),
                                expect_traffic=bool(request)) as (ready, trace):
                    with self.connect(ready) as (client, stream):
                        if request:
                            client.sendall(request)
                        self.assertEqual(stream.read(), prefix)
                self.assertEqual(trace["bytes_tx"], len(prefix))
                self.assertEqual(trace["assertions"][-1]["name"], "prefix_truncated")

    def test_prefix_zero_and_tls_close_notify(self):
        for twin_id, prefix in (
            ("http.head_and_1xx_boundary", b""),
            ("http.tls_premature_eof", b""),
            ("http.tls_premature_eof", b"HTTP/1."),
        ):
            with self.subTest(twin=twin_id, prefix=prefix), self.start(
                twin_id, options=("--truncate-at", str(len(prefix))), expect_traffic=bool(prefix),
            ) as (ready, trace):
                with self.connect(ready) as (client, stream):
                    if prefix:
                        client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    self.assertEqual(stream.read(), prefix)
            if ready["tls"]:
                self.assertIn("TLS close_notify", {frame["name"] for frame in trace["frames"]})

    def test_bad_cert_flag_rejects_hostname(self):
        with self.start("http.tls_premature_eof", options=("--bad-cert",),
                        expect_traffic=False) as (ready, trace):
            self.assertTrue(ready["tls"])
            with self.assertRaisesRegex(ssl.SSLCertVerificationError, "Hostname mismatch"):
                with self.connect(ready):
                    self.fail("TLS accepted the wrong hostname")
        self.assertEqual((trace["bytes_rx"], trace["bytes_tx"]), (0, 0))
        self.assertFalse(Path(ready["ca_file"]).exists())

    def test_prefix_tls_closes_with_a_pipelined_request_waiting(self):
        with self.start("http.tls_premature_eof", options=("--truncate-at", "3")) as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n" * 3)
                self.assertEqual(stream.read(), b"HTT")
        self.assertEqual(trace["assertions"][-1]["name"], "prefix_truncated")
        self.assertIn("TLS close_notify", {frame["name"] for frame in trace["frames"]})

    def test_bad_cert_detects_client_accepting_wrong_identity(self):
        with self.start("http.tls_premature_eof", options=("--bad-cert",),
                        success=False) as (ready, trace):
            context = ssl.create_default_context(cafile=ready["ca_file"])
            with socket.create_connection((ready["host"], ready["port"]), timeout=4) as raw:
                with context.wrap_socket(raw, server_hostname="wrong.example.invalid") as client:
                    self.assertEqual(client.getpeercert()["subjectAltName"], (("DNS", "wrong.example.invalid"),))
        self.assertEqual(trace["assertions"][-1]["name"], "tls_handshake")

    def test_tls_raw_tcp_eof(self):
        def script(peer):
            peer.send(b"payload", "TLS application frame")
            peer.half_close()
            peer.check("read_half_open", peer.read_exact(3, "TLS application ACK") == b"ack")

        # The transport exposes raw TCP half-close separately from TLS close_notify.
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor() as executor:
            ready_path = Path(directory, "ready.json")
            trace_path = Path(directory, "trace.json")
            future = executor.submit(serve, Twin("test.raw_eof", "raw EOF", script, tls=True),
                                     0, ready_path, trace_path, (1,), 4)
            while not ready_path.exists() and not future.done():
                time.sleep(0.01)
            with self.connect(json.loads(ready_path.read_text())) as (client, stream):
                self.assertEqual(exact(stream, 7), b"payload")
                client.sendall(b"ack")
                with self.assertRaises(ssl.SSLEOFError):
                    client.recv(1)
            self.assertTrue(future.result(timeout=5))
            trace = json.loads(trace_path.read_text())
            self.assertIn("TCP SHUT_WR", {frame["name"] for frame in trace["frames"]})

    def http_head(self, stream, status):
        self.assertEqual(stream.readline(), status + b"\r\n")
        headers = {}
        while (line := stream.readline()) != b"\r\n":
            self.assertTrue(line.endswith(b"\r\n"), line)
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        return headers

    def http_sentinel(self, client, stream):
        client.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        headers = self.http_head(stream, b"HTTP/1.1 200 OK")
        self.assertEqual(headers[b"content-length"], b"2")
        self.assertEqual(exact(stream, 2), b"ok")
        self.assertEqual(select.select([client], [], [], 0.05)[0], [])

    def test_http_chunked(self):
        with self.start("http.chunked_keepalive_fragmented", pattern="single-byte") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(
                    b"POST /echo-body HTTP/1.1\r\nHost: localhost\r\n"
                    b"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"
                )
                self.assertEqual(self.http_head(stream, b"HTTP/1.1 100 Continue"), {})
                client.sendall(b"2;part=1\r\non\r\n4\r\netwo\r\n0\r\nX-Request: done\r\n\r\n")
                headers = self.http_head(stream, b"HTTP/1.1 200 OK")
                self.assertEqual(headers[b"transfer-encoding"], b"chunked")
                self.assertEqual(headers[b"trailer"], b"X-TCK-Checksum")
                for chunk_head, payload in ((b'5;tag="a b"', b"alpha"), (b"4;part=2", b"beta"), (b"5", b"gamma")):
                    self.assertEqual(stream.readline(), chunk_head + b"\r\n")
                    self.assertEqual(exact(stream, len(payload) + 2), payload + b"\r\n")
                self.assertEqual(stream.readline(), b"0\r\n")
                self.assertEqual(stream.readline(), b"X-TCK-Checksum: demo\r\n")
                self.assertEqual(stream.readline(), b"\r\n")
                self.http_sentinel(client, stream)

    def test_http_chunked_rejects_wrong_target_or_body(self):
        for path, chunks, assertion in (
            (b"/wrong", b"", "http.request"),
            (b"/echo-body", b"0\r\n\r\n", "http.chunked_body_received"),
            (b"/echo-body", b"6\r\ntw oon\r\n0\r\n\r\n", "http.chunked_body_received"),
        ):
            with self.subTest(path=path, chunks=chunks):
                with self.start("http.chunked_keepalive_fragmented", success=False) as (ready, trace):
                    with self.connect(ready) as (client, _):
                        client.sendall(b"POST " + path + b" HTTP/1.1\r\nHost: localhost\r\n"
                                       b"Transfer-Encoding: chunked\r\n\r\n" + chunks)
                self.assertEqual(trace["assertions"][-1]["name"], assertion)

    def test_http_head_and_interim(self):
        with self.start("http.head_and_1xx_boundary") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(b"HEAD /head-check HTTP/1.1\r\nHost: localhost\r\n\r\n")
                self.assertEqual(self.http_head(stream, b"HTTP/1.1 100 Continue"), {})
                headers = self.http_head(stream, b"HTTP/1.1 200 OK")
                self.assertGreater(int(headers[b"content-length"]), 0)
                self.http_sentinel(client, stream)

    def test_http_conflicting_framing(self):
        with self.start("http.malformed_smuggling_reject") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                headers = self.http_head(stream, b"HTTP/1.1 200 OK")
                self.assertEqual(headers[b"content-length"], b"1")
                self.assertEqual(headers[b"transfer-encoding"], b"chunked")

    def test_http_tls_truncation(self):
        with self.start("http.tls_premature_eof") as (ready, trace):
            with self.connect(ready) as (client, _):
                client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                with http.client.HTTPResponse(client) as response:
                    response.begin()
                    self.assertEqual(response.length, 100)
                    with self.assertRaises(http.client.IncompleteRead) as error:
                        response.read()
                    self.assertEqual(error.exception.partial, b"0123456789")
                    self.assertEqual(error.exception.expected, 90)
                client.unwrap().close()
            self.assertTrue(ready["tls"])
        self.assertIn("TLS close_notify", {frame["name"] for frame in trace["frames"]})

    def test_http_websocket_fragment_ping_and_masked_client_frames(self):
        def masked(flags, payload):
            mask = b"mask"
            return bytes([flags, 0x80 | len(payload)]) + mask + bytes(
                value ^ mask[index % 4] for index, value in enumerate(payload)
            )

        for pong, success in ((b"tck-ping", True), (b"wrong", False)):
            with self.subTest(pong=pong):
                with self.start("http.ws_fragmented_ping_interleave", success=success) as (ready, trace):
                    with self.connect(ready) as (client, stream):
                        client.sendall(
                            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\n"
                            b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                        )
                        headers = self.http_head(stream, b"HTTP/1.1 101 Switching Protocols")
                        self.assertEqual(headers[b"sec-websocket-accept"], b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                        for flags, payload in ((1, b"fragmented "), (0x89, b"tck-ping"), (0x80, "猫🚀".encode())):
                            self.assertEqual(exact(stream, 2 + len(payload)), bytes([flags, len(payload)]) + payload)
                        text = "echo 世界".encode()
                        client.sendall(masked(0x01, text[:6]) + masked(0x80, text[6:]) + masked(0x82, b"a\0b"))
                        client.sendall(masked(0x8A, pong))
                        if success:
                            client.sendall(masked(0x88, b"\x03\xe8"))
                            self.assertEqual(exact(stream, 4), b"\x88\x02\x03\xe8")
                        self.assertEqual(stream.read(1), b"")
                self.assertIn("http.ws_normal_close" if success else "http.ws_pong_payload",
                              {item["name"] for item in trace["assertions"]})
                self.assertEqual(sum(frame["name"] == "WS client mask" for frame in trace["frames"]), 5 if success else 4)

    def test_http_sse_split_crlf_and_utf8(self):
        with self.start("http.sse_utf8_crlf_split", pattern="4096") as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
                headers = self.http_head(stream, b"HTTP/1.1 200 OK")
                self.assertEqual(headers[b"content-type"], b"text/event-stream; charset=utf-8")
                data = exact(stream, int(headers[b"content-length"])).decode("utf-8")
                self.assertEqual(data.split("\r\n\r\n"), [
                    "id: 1\r\nevent: greeting\r\ndata: Keel 猫\r\ndata: launch 🚀\r\nretry: 1500",
                    "id: 2\r\ndata: second", "id: 3\r\nevent: done\r\ndata: third", "",
                ])
                self.assertEqual(stream.read(), b"")
        segments = [bytes.fromhex(frame["head_hex"]) for frame in trace["frames"] if "SSE segment" in frame["name"]]
        self.assertTrue(segments[0].endswith(b"\r") and segments[1].startswith(b"\n"))
        for left, character, split in ((1, "猫", 1), (2, "🚀", 2)):
            utf8 = character.encode()
            self.assertTrue(segments[left].endswith(utf8[:split]))
            self.assertTrue(segments[left + 1].startswith(utf8[split:]))

    def test_http_repeated_headers_and_bodyless_304(self):
        with self.start("http.multi_header_and_304") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(b"GET /multi-cookie HTTP/1.1\r\nHost: localhost\r\n\r\n")
                with http.client.HTTPResponse(client) as response:
                    response.begin()
                    self.assertEqual(response.headers.get_all("Set-Cookie"), ["a=1; Path=/", "b=2; Path=/"])
                    self.assertEqual(response.read(), b"ok")
                client.sendall(b"GET /status/304 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                self.assertEqual(self.http_head(stream, b"HTTP/1.1 304 Not Modified"), {b"etag": b'"tck"'})
                self.http_sentinel(client, stream)

    def test_http_bad_certificate_and_sni(self):
        with self.start("http.tls_bad_cert_and_sni", expect_traffic=False) as (ready, trace):
            with self.assertRaises(ssl.SSLCertVerificationError):
                with self.connect(ready):
                    self.fail("TLS accepted the wrong hostname")
        self.assertEqual((trace["bytes_rx"], trace["bytes_tx"]), (0, 0))
        self.assertIn({"name": "tls_sni", "ok": True, "detail": "'localhost'"}, trace["assertions"])

    def test_http_expect_interim_before_body_and_sentinel(self):
        for framing, body in ((b"Content-Length: 6", b"onetwo"),
                              (b"Transfer-Encoding: chunked", b"3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n")):
            with self.subTest(framing=framing), self.start("http.expect_100_continue") as (ready, _):
                with self.connect(ready) as (client, stream):
                    client.sendall(b"POST /echo-body HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n"
                                   + framing + b"\r\n\r\n")
                    self.assertEqual(self.http_head(stream, b"HTTP/1.1 100 Continue"), {})
                    client.sendall(body)
                    headers = self.http_head(stream, b"HTTP/1.1 200 OK")
                    self.assertEqual(exact(stream, int(headers[b"content-length"])), b"ok")
                    self.http_sentinel(client, stream)

    def test_http_expect_rejects_body_sent_with_headers(self):
        with self.start("http.expect_100_continue", success=False) as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(b"POST /echo-body HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n"
                               b"Content-Length: 6\r\n\r\nonetwo")
                with suppress(ConnectionResetError):
                    self.assertEqual(stream.read(), b"")
        self.assertEqual(trace["bytes_tx"], 0)
        self.assertTrue(any(item["name"] == "http.expect_no_early_body" and not item["ok"]
                            for item in trace["assertions"]))

    @staticmethod
    def pg_message(tag, data=b""):
        return tag + struct.pack("!I", len(data) + 4) + data

    def pg_read(self, stream, tag):
        actual, size = struct.unpack("!cI", exact(stream, 5))
        self.assertEqual(actual, tag)
        self.assertGreaterEqual(size, 4)
        return exact(stream, size - 4)

    def pg_start(self, client, *, ssl_request=False):
        if ssl_request:
            client.sendall(struct.pack("!II", 8, 80877103))
            self.assertEqual(client.recv(1), b"N")
        fields = b"user\0tck\0database\0tck\0client_encoding\0UTF8\0\0"
        client.sendall(struct.pack("!II", 8 + len(fields), 196608) + fields)

    def pg_login_ok(self, stream):
        self.assertEqual(self.pg_read(stream, b"R"), bytes(4))
        settings = {}
        for _ in range(7):
            key, value, empty = self.pg_read(stream, b"S").split(b"\0")
            self.assertEqual(empty, b"")
            settings[key] = value
        self.assertEqual(settings[b"client_encoding"], b"UTF8")
        self.assertEqual(settings[b"server_version"], b"16.0")
        self.assertEqual(self.pg_read(stream, b"K"), struct.pack("!II", 1234, 5678))
        self.assertEqual(self.pg_read(stream, b"Z"), b"I")

    def pg_scram(self, client, stream, *, valid_proof=True):
        self.assertEqual(self.pg_read(stream, b"R"), b"\0\0\0\x0aSCRAM-SHA-256\0\0")
        first = b"n=tck,r=CLIENTnonce"
        initial = b"n,," + first
        client.sendall(self.pg_message(
            b"p", b"SCRAM-SHA-256\0" + struct.pack("!i", len(initial)) + initial,
        ))
        challenge = self.pg_read(stream, b"R")
        self.assertEqual(challenge[:4], b"\0\0\0\x0b")
        nonce, salt, iterations = challenge[4:].split(b",")
        self.assertTrue(nonce.startswith(b"r=CLIENTnonce"))
        self.assertGreater(len(nonce), len(b"r=CLIENTnonce"))
        self.assertTrue(salt.startswith(b"s="))
        self.assertEqual(iterations, b"i=4096")

        salted = hashlib.pbkdf2_hmac("sha256", b"tck", base64.b64decode(salt[2:]), 4096)
        final = b"c=biws," + nonce
        transcript = first + b"," + challenge[4:] + b"," + final
        key = hmac.new(salted, b"Client Key", "sha256").digest()
        signature = hmac.new(hashlib.sha256(key).digest(), transcript, "sha256").digest()
        proof = (int.from_bytes(key) ^ int.from_bytes(signature)).to_bytes(32)
        if not valid_proof:
            proof = bytes(32)
        client.sendall(self.pg_message(b"p", final + b",p=" + base64.b64encode(proof)))
        if valid_proof:
            server_key = hmac.new(salted, b"Server Key", "sha256").digest()
            return hmac.new(server_key, transcript, "sha256").digest()

    def pg_columns(self, stream, columns):
        data = self.pg_read(stream, b"T")
        self.assertEqual(struct.unpack("!H", data[:2])[0], len(columns))
        remaining = data[2:]
        for name, oid, width in columns:
            got, separator, remaining = remaining.partition(b"\0")
            self.assertEqual((got, separator), (name, b"\0"))
            self.assertEqual(struct.unpack("!IhIhih", remaining[:18]), (0, 0, oid, width, -1, 0))
            remaining = remaining[18:]
        self.assertEqual(remaining, b"")

    def pg_values(self, stream, *values):
        expected = struct.pack("!H", len(values))
        for value in values:
            expected += struct.pack("!i", -1 if value is None else len(value)) + (value or b"")
        self.assertEqual(self.pg_read(stream, b"D"), expected)

    def pg_sentinel(self, client, stream):
        client.sendall(self.pg_message(b"Q", b"SELECT 'keel_sync_ok' AS sentinel\0"))
        self.pg_columns(stream, [(b"sentinel", 25, -1)])
        self.pg_values(stream, b"keel_sync_ok")
        self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 1\0")
        self.assertEqual(self.pg_read(stream, b"Z"), b"I")

    def pg_extended_request(self, client, sql, values, *, separate_prepare=False, flush=False):
        statement = b"named" if separate_prepare else b""
        parse = self.pg_message(b"P", statement + b"\0" + sql + b"\0\0\0")
        if separate_prepare:
            client.sendall(parse + self.pg_message(b"D", b"S" + statement + b"\0") + self.pg_message(b"S"))
        fields = b"".join(struct.pack("!i", -1 if value is None else len(value)) + (value or b"") for value in values)
        bind = self.pg_message(b"B", b"\0" + statement + b"\0\0\0" + struct.pack("!H", len(values)) + fields + b"\0\0")
        execute = self.pg_message(b"D", b"P\0") + self.pg_message(b"E", bytes(5))
        operation = bind + execute + self.pg_message(b"H" if flush else b"S")
        if not separate_prepare:
            client.sendall(parse + operation)
        return operation

    def pg_duplicate(self, stream):
        error = self.pg_read(stream, b"E")
        fields = error[:-2].split(b"\0")
        self.assertTrue(error.endswith(b"\0\0"))
        self.assertIn(b"SERROR", fields)
        self.assertIn(b"C23505", fields)
        self.assertTrue(any(field.startswith(b"Mduplicate key") for field in fields))

    def test_pg_scram_and_queries(self):
        with self.start("pg.scram_auth_and_query") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client, ssl_request=True)
                signature = self.pg_scram(client, stream)
                self.assertEqual(self.pg_read(stream, b"R"), bytes([0, 0, 0, 12]) + b"v=" + base64.b64encode(signature))
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b"SELECT id, name FROM users ORDER BY id\0"))
                self.pg_columns(stream, [(b"id", 20, 8), (b"name", 25, -1)])
                self.pg_values(stream, b"7", "Keel 猫".encode())
                self.pg_values(stream, b"-9223372036854775808", None)
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 2\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")

                literal = b"O'Brien; -- kept as bytes"
                operation = self.pg_extended_request(
                    client, b"SELECT $1::text AS value, $2::text AS optional", [literal, None],
                    separate_prepare=True,
                )
                self.assertEqual(self.pg_read(stream, b"1"), b"")
                self.assertEqual(self.pg_read(stream, b"t"), struct.pack("!HII", 2, 25, 25))
                self.pg_columns(stream, [(b"value", 25, -1), (b"optional", 25, -1)])
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                client.sendall(operation)
                self.assertEqual(self.pg_read(stream, b"2"), b"")
                self.pg_columns(stream, [(b"value", 25, -1), (b"optional", 25, -1)])
                self.pg_values(stream, literal, None)
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 1\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    def test_pg_scram_bad_signature(self):
        with self.start("pg.scram_bad_server_sig") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                signature = self.pg_scram(client, stream)
                final = self.pg_read(stream, b"R")
                self.assertEqual(final[:6], b"\0\0\0\x0cv=")
                corrupted = base64.b64decode(final[6:], validate=True)
                self.assertEqual(corrupted[0] ^ signature[0], 1)
                self.assertEqual(corrupted[1:], signature[1:])

    def test_pg_scram_rejects_bad_client_proof(self):
        with self.start("pg.scram_auth_and_query", success=False) as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_scram(client, stream, valid_proof=False)
                self.assertEqual(stream.read(1), b"")

    def test_pg_extended_error_recovery(self):
        with self.start("pg.extended_error_recovery") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                self.pg_extended_request(client, b"INSERT INTO t VALUES ($1)", [b"duplicate"], flush=True)
                for tag in (b"1", b"2", b"n"):
                    self.assertEqual(self.pg_read(stream, tag), b"")
                self.pg_duplicate(stream)
                client.sendall(self.pg_message(b"S"))
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    def test_pg_tx_rollback_recovery(self):
        with self.start("pg.tx_failed_rollback_recovery") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b"BEGIN\0"))
                self.assertEqual(self.pg_read(stream, b"C"), b"BEGIN\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"T")
                client.sendall(self.pg_message(b"Q", b"INSERT INTO t VALUES ('duplicate')\0"))
                self.pg_duplicate(stream)
                self.assertEqual(self.pg_read(stream, b"Z"), b"E")
                client.sendall(self.pg_message(b"Q", b"ROLLBACK\0"))
                self.assertEqual(self.pg_read(stream, b"C"), b"ROLLBACK\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    def test_pg_frame_limit(self):
        with self.start("pg.frame_limit_reject") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b"SELECT 1\0"))
                self.pg_columns(stream, [(f"c{i}".encode(), 25, -1) for i in range(4097)])

    def test_pg_ssl_request_refused_requires_disconnect(self):
        for close in (True, False):
            with self.subTest(close=close), self.start("pg.ssl_request_refused", success=close) as (ready, _):
                self.assertTrue(ready["tls"])
                with socket.create_connection((ready["host"], ready["port"]), timeout=4) as client:
                    client.sendall(struct.pack("!II", 8, 80877103))
                    self.assertEqual(client.recv(1), b"N")
                    if close:
                        client.shutdown(socket.SHUT_WR)
                    else:
                        client.sendall(b"\0")
                    self.assertEqual(client.recv(1), b"")

    def test_pg_tls_upgrade_scram_and_sentinel(self):
        for bad in (False, True):
            options = ("--bad-cert",) if bad else ()
            with self.subTest(bad=bad), self.start("pg.tls_scram_ok", options=options) as (ready, _):
                self.assertTrue(ready["tls"])
                context = ssl.create_default_context(cafile=ready["ca_file"])
                with socket.create_connection((ready["host"], ready["port"]), timeout=4) as raw:
                    raw.sendall(struct.pack("!II", 8, 80877103))
                    self.assertEqual(raw.recv(1), b"S")
                    if bad:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            context.wrap_socket(raw, server_hostname="localhost").close()
                        continue
                    with context.wrap_socket(raw, server_hostname="localhost") as client, client.makefile("rb") as stream:
                        self.pg_start(client)
                        signature = self.pg_scram(client, stream)
                        self.assertEqual(self.pg_read(stream, b"R"), b"\0\0\0\x0cv=" + base64.b64encode(signature))
                        self.pg_login_ok(stream)
                        client.sendall(self.pg_message(b"Q", b"SELECT 1 AS n\0"))
                        self.pg_columns(stream, [(b"n", 20, 8)])
                        self.pg_values(stream, b"1")
                        self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 1\0")
                        self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                        self.pg_sentinel(client, stream)

    def test_pg_async_frames_between_result_messages(self):
        with self.start("pg.async_notify_and_notice_interleave") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b'LISTEN "my_events"\0'))
                self.assertEqual(self.pg_read(stream, b"C"), b"LISTEN\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                client.sendall(self.pg_message(b"Q", b"SELECT 1 AS n\0"))
                self.pg_columns(stream, [(b"n", 20, 8)])
                self.assertEqual(self.pg_read(stream, b"N"), b"SNOTICE\0VNOTICE\0C00000\0Mwire notice\0\0")
                self.pg_values(stream, b"1")
                self.assertEqual(self.pg_read(stream, b"A"), struct.pack("!I", 1234) + b"my_events\0wire notification\0")
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 1\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    def test_pg_extended_pipeline_ignores_batches_until_sync(self):
        def execute(name, sql, *, binary=False):
            return (
                self.pg_message(b"P", name + b"\0" + sql + b"\0\0\0")
                + self.pg_message(b"B", name + b"\0" + name + b"\0" + bytes(4)
                                  + (b"\0\1\0\1" if binary else bytes(2)))
                + self.pg_message(b"D", b"P" + name + b"\0")
                + self.pg_message(b"E", name + bytes(5))
            )

        with self.start("pg.extended_pipeline_batch_error") as (ready, trace):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(
                    execute(b"one", b"SELECT 1", binary=True)
                    + execute(b"two", b"INSERT INTO t VALUES (1)")
                    + execute(b"three", b"SELECT 9")
                    + self.pg_message(b"S")
                )
                for tag in (b"1", b"2"):
                    self.assertEqual(self.pg_read(stream, tag), b"")
                self.assertEqual(self.pg_read(stream, b"T"), b"\0\1n\0" + struct.pack("!IhIhih", 0, 0, 20, 8, -1, 1))
                self.pg_values(stream, struct.pack("!q", 1))
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 1\0")
                for tag in (b"1", b"2", b"n"):
                    self.assertEqual(self.pg_read(stream, tag), b"")
                self.pg_duplicate(stream)
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)
        self.assertEqual(sum("ignored after error" in frame["name"] for frame in trace["frames"]), 4)

    def test_pg_type_matrix_and_all_250_rows(self):
        with self.start("pg.type_matrix_and_large_rows", pattern="single-byte") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b"SELECT * FROM type_matrix\0"))
                self.pg_columns(stream, [
                    (b"min_i64", 20, 8), (b"max_i64", 20, 8), (b"decimal", 1700, -1),
                    (b"float8", 701, 8), (b"payload", 17, -1), (b"utf8", 25, -1),
                    (b"nullable", 25, -1), (b"row_no", 20, 8),
                ])
                for index in range(1, 251):
                    self.pg_values(stream, b"-9223372036854775808", b"9223372036854775807", b"1234567890.0123456789",
                                   b"NaN", b"\\x00ff0d0a", "猫🚀".encode(), None, str(index).encode())
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 250\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    def test_pg_matrix_followed_by_large_field_query(self):
        with self.start("pg.type_matrix_and_large_rows", pattern="1024") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.pg_start(client)
                self.pg_login_ok(stream)
                client.sendall(self.pg_message(b"Q", b"SELECT '-9223372036854775808'::int8 AS min_i8\0"))
                self.pg_columns(stream, [
                    (b"min_i8", 20, 8), (b"max_i8", 20, 8), (b"precise", 1700, -1), (b"nan", 701, 8),
                    (b"pos_inf", 701, 8), (b"neg_inf", 701, 8), (b"binary", 17, -1), (b"instant", 1184, 8),
                    (b"document", 3802, -1), (b"identifier", 2950, 16), (b"numbers", 1007, -1), (b"utf8", 25, -1),
                ])
                for _ in range(250):
                    row = self.pg_read(stream, b"D")
                    self.assertIn(b"{1,NULL,-3}", row)
                    self.assertIn("naïve 東京 🙂".encode(), row)
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 250\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                client.sendall(self.pg_message(b"Q", b"SELECT repeat('x', 65536) AS payload FROM generate_series(1, 4)\0"))
                self.pg_columns(stream, [(b"payload", 25, -1)])
                for _ in range(4):
                    self.pg_values(stream, b"x" * 65536)
                self.assertEqual(self.pg_read(stream, b"C"), b"SELECT 4\0")
                self.assertEqual(self.pg_read(stream, b"Z"), b"I")
                self.pg_sentinel(client, stream)

    @staticmethod
    def redis_request(*args):
        return b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(arg), arg) for arg in args)

    def redis_sentinel(self, client, stream):
        client.sendall(self.redis_request(b"PING", b"keel_sync_ok"))
        self.assertEqual(exact(stream, 19), b"$12\r\nkeel_sync_ok\r\n")

    def test_redis_resp3_pipeline(self):
        with self.start("redis.resp3_pipeline_push_recovery") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"HELLO", b"3"))
                hello = b"%3\r\n+server\r\n+redis\r\n+version\r\n+7.2.0\r\n+proto\r\n:3\r\n"
                self.assertEqual(exact(stream, len(hello)), hello)
                client.sendall(self.redis_request(b"PING"))
                self.assertEqual(stream.readline(), b"+PONG\r\n")

                value = b"a\x00b\r\nc"
                client.sendall(self.redis_request(b"SET", b"key", value))
                self.assertEqual(stream.readline(), b"+OK\r\n")
                client.sendall(self.redis_request(b"GET", b"key"))
                self.assertEqual(exact(stream, 12), b"$6\r\n" + value + b"\r\n")

                commands = (
                    (b"PING",), (b"GET", b"key"), (b"HGET", b"key", b"field"),
                    (b"INCR", b"counter"), (b"GET", b"missing"),
                )
                client.sendall(b"".join(self.redis_request(*args) for args in commands))
                self.assertEqual(stream.readline(), b"+PONG\r\n")
                self.assertEqual(exact(stream, 21), b">2\r\n+notice\r\n+push1\r\n")
                self.assertEqual(exact(stream, 12), b"$6\r\n" + value + b"\r\n")
                self.assertEqual(stream.readline(), b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
                self.assertEqual(stream.readline(), b":1\r\n")
                self.assertEqual(stream.readline(), b"_\r\n")
                self.redis_sentinel(client, stream)

    def test_redis_server_error_sync(self):
        with self.start("redis.server_error_sync") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"HELLO", b"2"))
                hello = b"*6\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nversion\r\n$5\r\n7.2.0\r\n$5\r\nproto\r\n:2\r\n"
                self.assertEqual(exact(stream, len(hello)), hello)
                client.sendall(self.redis_request(b"UNKNOWN"))
                self.assertEqual(stream.readline(), b"-ERR unknown command\r\n")
                self.redis_sentinel(client, stream)

    def test_redis_malformed_bulk(self):
        with self.start("redis.malformed_frame_disconnect") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"GET", b"key"))
                self.assertEqual(stream.readline(), b"$3\r\n")
                self.assertEqual(exact(stream, 5), b"one\rX")

    def test_redis_oversized_bulk(self):
        with self.start("redis.oversize_bulk_reject") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"GET", b"key"))
                header = stream.readline()
                self.assertEqual(header, b"$16777217\r\n")
                self.assertEqual(int(header[1:-2]), 2**24 + 1)

    def test_redis_nesting_limit(self):
        with self.start("redis.nesting_limit_reject") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"GET", b"tck"))
                self.assertEqual([stream.readline() for _ in range(33)], [b"*1\r\n"] * 33)
                self.assertEqual(stream.readline(), b"+leaf\r\n")

    def test_disconnect_assertion_rejects_further_commands(self):
        with self.start("redis.malformed_frame_disconnect", success=False) as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"GET", b"key"))
                self.assertEqual(exact(stream, 9), b"$3\r\none\rX")
                client.sendall(self.redis_request(b"PING"))
                try:
                    self.assertEqual(stream.read(1), b"")
                except ConnectionResetError:
                    pass
        self.assertEqual(trace["assertions"][-1]["name"], "redis.closed_after_malformed_bulk")
        self.assertIn("unexpected trailing byte", trace["assertions"][-1]["detail"])

    def test_redis_tls_auth_acl_error_and_reauthentication(self):
        with self.start("redis.tls_auth_acl_error") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.assertIsInstance(client, ssl.SSLSocket)
                client.sendall(self.redis_request(b"AUTH", b"tck_ro", b"wrong-tck-password"))
                self.assertTrue(stream.readline().startswith(b"-WRONGPASS "))
                client.sendall(self.redis_request(b"AUTH", b"tck_ro", b"tck_ro_pass"))
                self.assertEqual(stream.readline(), b"+OK\r\n")
                client.sendall(self.redis_request(b"FLUSHALL"))
                self.assertTrue(stream.readline().startswith(b"-NOPERM "))
                self.redis_sentinel(client, stream)

    def test_redis_transaction_watch_abort_in_resp2_and_resp3(self):
        for version, null in ((b"2", b"*-1\r\n"), (b"3", b"_\r\n")):
            with self.subTest(version=version), self.start("redis.multi_exec_watch_abort") as (ready, _):
                with self.connect(ready) as (client, stream):
                    if version == b"3":
                        client.sendall(self.redis_request(b"HELLO", b"3"))
                        hello = b"%3\r\n+server\r\n+redis\r\n+version\r\n+7.2.0\r\n+proto\r\n:3\r\n"
                        self.assertEqual(exact(stream, len(hello)), hello)
                    key = b"k" if version == b"2" else b"watched"
                    commands = [
                        ((b"WATCH", key), b"+OK\r\n"), ((b"MULTI",), b"+OK\r\n"),
                        ((b"SET", key, b"v"), b"+QUEUED\r\n"), ((b"EXEC",), null),
                    ]
                    if version == b"3":
                        commands.extend([((b"MULTI",), b"+OK\r\n"), ((b"DISCARD",), b"+OK\r\n")])
                    for args, response in commands:
                        client.sendall(self.redis_request(*args))
                        self.assertEqual(stream.readline(), response)
                    self.redis_sentinel(client, stream)

    def test_redis_blpop_push_then_null(self):
        with self.start("redis.blocking_timeout_and_push") as (ready, _):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"HELLO", b"3"))
                hello = b"%3\r\n+server\r\n+redis\r\n+version\r\n+7.2.0\r\n+proto\r\n:3\r\n"
                self.assertEqual(exact(stream, len(hello)), hello)
                client.sendall(self.redis_request(b"BLPOP", b"k", b"0.01"))
                self.assertEqual(exact(stream, 24), b">2\r\n+notice\r\n+push1\r\n_\r\n")
                self.redis_sentinel(client, stream)

    def test_redis_pipeline_exact_1024_boundary_and_sentinel(self):
        with self.start("redis.pipeline_limit_1024_boundary") as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"INCR", b"n") * 1024)
                self.assertEqual([stream.readline() for _ in range(1024)],
                                 [b":%d\r\n" % index for index in range(1, 1025)])
                self.redis_sentinel(client, stream)
        self.assertEqual(sum("pipeline reply " in frame["name"] for frame in trace["frames"]), 1024)
        with self.start("redis.pipeline_limit_1024_boundary", success=False) as (ready, trace):
            with self.connect(ready) as (client, stream):
                client.sendall(self.redis_request(b"PING") * 1023 + self.redis_request(b"PING", b"keel_sync_ok"))
                self.assertEqual(stream.read(), b"")
        self.assertEqual(trace["assertions"][-1]["name"], "redis.pipeline_before_sentinel")

    @staticmethod
    def mysql_send(client, sequence, payload):
        client.sendall(len(payload).to_bytes(3, "little") + bytes([sequence]))
        client.sendall(payload)

    def mysql_read(self, stream, sequence):
        header = exact(stream, 4)
        self.assertEqual(header[3], sequence)
        return exact(stream, int.from_bytes(header[:3], "little"))

    def mysql_login(self, client, stream, *, clear=False, caching_sha2=False):
        greeting = self.mysql_read(stream, 0)
        self.assertEqual(greeting[0], 10)
        version, sep, fields = greeting[1:].partition(b"\0")
        self.assertTrue(version.startswith(b"8.0."))
        self.assertEqual(sep, b"\0")
        self.assertEqual(fields[:4], b"\1\0\0\0")
        self.assertEqual(fields[12], 0)
        low, charset, status, high, auth_len = struct.unpack("<HBHHB", fields[13:21])
        flags = low | high << 16
        self.assertEqual((charset, status, auth_len), (45, 2, 21))
        self.assertEqual(fields[21:31], bytes(10))
        advertised = b"caching_sha2_password" if caching_sha2 else b"mysql_native_password"
        self.assertEqual(fields[43:], b"\0" + advertised + b"\0")
        salt = fields[4:12] + fields[31:43]
        self.assertEqual(len(salt), 20)

        if caching_sha2:
            first = hashlib.sha256(b"tck").digest()
            other = hashlib.sha256(hashlib.sha256(first).digest() + salt).digest()
        else:
            first = hashlib.sha1(b"tck").digest()
            other = hashlib.sha1(salt + hashlib.sha1(first).digest()).digest()
        plugin = b"mysql_clear_password" if clear else advertised
        auth = b"tck\0" if clear else (int.from_bytes(first) ^ int.from_bytes(other)).to_bytes(len(first))
        response = struct.pack("<IIB", flags, 64 * 1024 * 1024, 45) + bytes(23)
        response += b"tck\0" + bytes([len(auth)]) + auth + b"tck\0" + plugin + b"\0"
        self.mysql_send(client, 1, response)
        if caching_sha2:
            self.assertEqual(self.mysql_read(stream, 2), b"\x01\x03")
        self.assertEqual(self.mysql_read(stream, 3 if caching_sha2 else 2), b"\0\0\0\2\0\0\0")
        return flags

    def mysql_columns(self, stream, sequence, name, field_type, width):
        self.assertEqual(self.mysql_read(stream, sequence), b"\1")
        fields = self.mysql_read(stream, sequence + 1)
        prefix = b"\3def\0\0\0" + bytes([len(name)]) + name + b"\0"
        self.assertTrue(fields.startswith(prefix))
        self.assertEqual(struct.unpack("<BHIBHBH", fields[len(prefix):]), (12, 45, width, field_type, 0, 0, 0))
        self.assertEqual(self.mysql_read(stream, sequence + 2), b"\xfe\0\0\2\0")

    def mysql_sentinel(self, client, stream):
        self.mysql_send(client, 0, b"\x03SELECT 'keel_sync_ok' AS sentinel")
        self.mysql_columns(stream, 1, b"sentinel", 253, 12)
        self.assertEqual(self.mysql_read(stream, 4), b"\x0ckeel_sync_ok")
        self.assertEqual(self.mysql_read(stream, 5), b"\xfe\0\0\2\0")

    def test_mysql_handshake_and_query(self):
        for clear in (False, True):
            with self.subTest(clear=clear), self.start("mysql.handshake_and_query") as (ready, _):
                with self.connect(ready) as (client, stream):
                    self.mysql_login(client, stream, clear=clear)
                    self.mysql_send(client, 0, b"\x03SELECT 1 AS n")
                    self.mysql_columns(stream, 1, b"n", 3, 11)
                    self.assertEqual(self.mysql_read(stream, 4), b"\x011")
                    self.assertEqual(self.mysql_read(stream, 5), b"\xfe\0\0\2\0")
                    self.mysql_sentinel(client, stream)

    def test_mysql_large_packet_framing(self):
        with self.start("mysql.packet_16mb_boundary") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.mysql_login(client, stream)
                boundary = (1 << 24) - 1
                sql = b"\x03SELECT 1"
                self.mysql_send(client, 0, sql.ljust(boundary, b" "))
                self.mysql_send(client, 1, b"")
                self.mysql_columns(stream, 2, b"payload", 251, boundary)
                for seq, byte, extra in ((5, b"a", 0), (7, b"b", 1)):
                    row = self.mysql_read(stream, seq)
                    self.assertEqual(len(row), boundary)
                    self.assertEqual(row[0], 253)
                    self.assertEqual(int.from_bytes(row[1:4], "little"), boundary - 4 + extra)
                    self.assertEqual(row.count(byte, 4), boundary - 4)
                    self.assertEqual(self.mysql_read(stream, seq + 1), byte * extra)
                self.assertEqual(self.mysql_read(stream, 9), b"\xfe\0\0\2\0")
                self.mysql_sentinel(client, stream)

    def test_mysql_caching_sha2_fast_auth_and_query(self):
        with self.start("mysql.caching_sha2_auth") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.mysql_login(client, stream, caching_sha2=True)
                self.mysql_send(client, 0, b"\x03SELECT 1 AS n")
                self.mysql_columns(stream, 1, b"n", 3, 11)
                self.assertEqual(self.mysql_read(stream, 4), b"\x011")
                self.assertEqual(self.mysql_read(stream, 5), b"\xfe\0\0\2\0")
                self.mysql_sentinel(client, stream)

    def test_mysql_multi_result_continues_sequence_and_clears_status(self):
        for query, first, second in (
            (b"SELECT 1 AS first; SELECT 2 AS second", b"first", (b"second", 3, 11, b"2")),
            (b"SELECT 1 AS n; SELECT 'sec;ond' AS value", b"n", (b"value", 253, 7, b"sec;ond")),
        ):
            with self.subTest(query=query), self.start("mysql.multi_result_set") as (ready, _):
                with self.connect(ready) as (client, stream):
                    flags = self.mysql_login(client, stream)
                    self.assertEqual(flags & 0x30000, 0x30000)
                    self.mysql_send(client, 0, b"\x03" + query)
                    self.mysql_columns(stream, 1, first, 3, 11)
                    self.assertEqual(self.mysql_read(stream, 4), b"\x011")
                    self.assertEqual(self.mysql_read(stream, 5), b"\xfe\0\0\x0a\0")
                    name, kind, width, value = second
                    self.mysql_columns(stream, 6, name, kind, width)
                    self.assertEqual(self.mysql_read(stream, 9), bytes([len(value)]) + value)
                    self.assertEqual(self.mysql_read(stream, 10), b"\xfe\0\0\2\0")
                    self.mysql_sentinel(client, stream)

    def test_mysql_prepared_null_binary_rotation_reuses_statement_and_types(self):
        with self.start("mysql.prepared_null_binary_rotation") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.mysql_login(client, stream)
                self.mysql_send(client, 0, b"\x16SELECT ? AS first, ? AS second, ? AS payload, ? AS unsigned_value")
                self.assertEqual(self.mysql_read(stream, 1), struct.pack("<BIHHBH", 0, 1, 4, 4, 0, 0))
                definitions = [self.mysql_read(stream, sequence) for sequence in range(2, 6)]
                self.assertEqual(self.mysql_read(stream, 6), b"\xfe\0\0\2\0")
                self.assertEqual([self.mysql_read(stream, sequence) for sequence in range(7, 11)], definitions)
                self.assertEqual(self.mysql_read(stream, 11), b"\xfe\0\0\2\0")
                self.assertEqual(struct.unpack("<BHIBHBH", definitions[3][-13:]), (12, 45, 20, 8, 32, 0, 0))
                blob_and_uint = b"\x06a\0b\r\nc" + struct.pack("<Q", 2**64 - 1)
                for position in (0, 1):
                    bound = b"\1\xfd\0\xfd\0\xfc\0\x08\x80" if position == 0 else b"\0"
                    self.mysql_send(client, 0, struct.pack("<BIBIB", 0x17, 1, 0, 1, 1 << position)
                                    + bound + b"\0" + blob_and_uint)
                    self.assertEqual(self.mysql_read(stream, 1), b"\4")
                    self.assertEqual([self.mysql_read(stream, sequence) for sequence in range(2, 6)], definitions)
                    self.assertEqual(self.mysql_read(stream, 6), b"\xfe\0\0\2\0")
                    self.assertEqual(self.mysql_read(stream, 7), bytes([0, 1 << (position + 2), 0]) + blob_and_uint)
                    self.assertEqual(self.mysql_read(stream, 8), b"\xfe\0\0\2\0")
                self.mysql_send(client, 0, struct.pack("<BI", 0x19, 1))
                self.mysql_sentinel(client, stream)

    def test_mysql_duplicate_key_error_prepared_and_simple_recovery(self):
        for prepared in (False, True):
            with self.subTest(prepared=prepared), self.start("mysql.duplicate_key_recovery") as (ready, _):
                with self.connect(ready) as (client, stream):
                    self.mysql_login(client, stream)
                    if prepared:
                        self.mysql_send(client, 0, b"\x16INSERT INTO tck_keys VALUES (?)")
                        self.assertEqual(self.mysql_read(stream, 1), struct.pack("<BIHHBH", 0, 1, 0, 1, 0, 0))
                        self.assertIn(b"?", self.mysql_read(stream, 2))
                        self.assertEqual(self.mysql_read(stream, 3), b"\xfe\0\0\2\0")
                        self.mysql_send(client, 0, struct.pack("<BIBIBB", 0x17, 1, 0, 1, 0, 1)
                                        + b"\x08\0" + struct.pack("<q", 1))
                    else:
                        self.mysql_send(client, 0, b"\x03INSERT INTO tck_keys VALUES (1)")
                    error = self.mysql_read(stream, 1)
                    self.assertEqual(error[:9], b"\xff\x26\x04#23000")
                    self.assertIn(b"Duplicate entry", error[9:])
                    if prepared:
                        self.mysql_send(client, 0, struct.pack("<BI", 0x19, 1))
                    self.mysql_sentinel(client, stream)

    def test_mysql_commit_disconnect_without_reply(self):
        for begin in (b"BEGIN", b"START TRANSACTION"):
            with self.subTest(begin=begin), self.start("mysql.commit_disconnect_ambiguity") as (ready, _):
                with self.connect(ready) as (client, stream):
                    self.mysql_login(client, stream)
                    self.mysql_send(client, 0, b"\x03" + begin)
                    self.assertEqual(self.mysql_read(stream, 1), b"\0\0\0\3\0\0\0")
                    self.mysql_send(client, 0, b"\x03INSERT INTO tck_keys VALUES (1)")
                    self.assertEqual(self.mysql_read(stream, 1), b"\0\1\0\3\0\0\0")
                    self.mysql_send(client, 0, b"\x03COMMIT")
                    self.assertEqual(stream.read(), b"")

    @staticmethod
    def kafka_send(client, key, version, correlation, body, *, flexible=False):
        header = struct.pack("!hhi", key, version, correlation) + b"\0\x03tck"
        header += b"\0" if flexible else b""
        data = header + body
        client.sendall(struct.pack("!i", len(data)) + data)

    def kafka_read(self, stream, correlation):
        size = struct.unpack("!i", exact(stream, 4))[0]
        actual = struct.unpack("!i", exact(stream, 4))[0]
        self.assertEqual(actual, correlation)
        return exact(stream, size - 4)

    def test_kafka_api_versions_and_metadata(self):
        with self.start("kafka.api_versions_and_metadata") as (ready, _):
            with self.connect(ready) as (client, stream):
                self.kafka_send(client, 18, 0, 100, b"")
                versions = b"\0\0\0\0\0\2" + struct.pack("!6h", 3, 0, 9, 18, 0, 4)
                self.assertEqual(self.kafka_read(stream, 100), versions)
                self.kafka_send(client, 3, 0, 101, b"\0\0\0\0")
                expected = (
                    struct.pack("!iih", 1, 1, 9) + b"127.0.0.1"
                    + struct.pack("!iihh", ready["port"], 1, 0, 3) + b"tck"
                    + struct.pack("!ihiiiiii", 1, 0, 0, 1, 1, 1, 1, 1)
                )
                self.assertEqual(self.kafka_read(stream, 101), expected)
                self.kafka_send(client, 3, 0, 102, b"\0\0\0\1\0\x03tck")
                self.assertEqual(self.kafka_read(stream, 102), expected)

    def test_kafka_metadata_without_a_separate_topic_probe_fails(self):
        for followup in (None, b"\0\0\0\0"):
            with self.subTest(followup=followup):
                with self.start("kafka.api_versions_and_metadata", success=False) as (ready, trace):
                    with self.connect(ready) as (client, stream):
                        self.kafka_send(client, 18, 0, 100, b"")
                        self.kafka_read(stream, 100)
                        self.kafka_send(client, 3, 0, 101, b"\0\0\0\1\0\x03tck")
                        self.kafka_read(stream, 101)
                        if followup is not None:
                            self.kafka_send(client, 3, 0, 102, followup)
                            self.kafka_read(stream, 102)
                self.assertEqual(trace["assertions"][-1]["name"], "kafka.same_connection_sentinel")

    def test_kafka_flexible_and_unsupported_version(self):
        with self.start("kafka.api_versions_and_metadata") as (ready, _):
            with self.connect(ready) as (client, stream):
                software = b"\x04tck\x021\0"
                self.kafka_send(client, 18, 6, 100, software, flexible=True)
                self.assertEqual(self.kafka_read(stream, 100), struct.pack("!hihhh", 35, 1, 18, 0, 4))
                self.kafka_send(client, 18, 4, 101, software, flexible=True)
                self.assertEqual(
                    self.kafka_read(stream, 101),
                    b"\0\0\3" + struct.pack("!hhhBhhhB", 3, 0, 9, 0, 18, 0, 4, 0) + bytes(5),
                )
                self.kafka_send(client, 3, 0, 102, bytes(4))
                self.kafka_read(stream, 102)
                self.kafka_send(client, 3, 9, 103, b"\2\4tck\0\1\0\0\0", flexible=True)
                expected = (
                    bytes(5) + b"\2" + struct.pack("!i", 1) + b"\x0a127.0.0.1"
                    + struct.pack("!i", ready["port"]) + b"\0\0\x09keel-tck"
                    + struct.pack("!i", 1) + b"\2\0\0\4tck\0\2"
                    + struct.pack("!hiii", 0, 0, 1, 0)
                    + b"\2\0\0\0\1\2\0\0\0\1\1\0"
                    + b"\x80\0\0\0\0\x80\0\0\0\0"
                )
                self.assertEqual(self.kafka_read(stream, 103), expected)

    @staticmethod
    def kafka_string(data):
        return struct.pack("!h", len(data)) + data

    @staticmethod
    def kafka_crc32c(data):
        # Checksum in the normal bit order, reversing the bits of each octet.
        remainder = 0xFFFFFFFF
        for octet in data:
            remainder ^= int(f"{octet:08b}"[::-1], 2) << 24
            for _ in range(8):
                high = remainder & 0x80000000
                remainder = ((remainder << 1) & 0xFFFFFFFF) ^ (0x1EDC6F41 if high else 0)
        return int(f"{remainder ^ 0xFFFFFFFF:032b}"[::-1], 2)

    def kafka_batch(self, rows, *, pid=-1, sequence=-1):
        def field(value):
            return b"\1" if value is None else bytes([len(value) * 2]) + value

        data = struct.pack("!hiqqqhii", 0, len(rows) - 1, 0, 0, pid, -1 if pid < 0 else 0, sequence, len(rows))
        for offset, (key, value, headers) in enumerate(rows):
            record = bytes([0, 0, offset * 2]) + field(key) + field(value) + bytes([len(headers) * 2])
            record += b"".join(field(name) + field(header) for name, header in headers)
            data += bytes([len(record) * 2]) + record
        batch = struct.pack("!iBI", -1, 2, self.kafka_crc32c(data)) + data
        return struct.pack("!qi", 0, len(batch)) + batch

    def kafka_bootstrap(self, client, stream, *, produce=True):
        self.kafka_send(client, 18, 0, 1, b"")
        versions = self.kafka_read(stream, 1)
        error, count = struct.unpack("!hi", versions[:6])
        self.assertEqual(error, 0)
        supported = {key: (minimum, maximum) for key, minimum, maximum in struct.iter_unpack("!hhh", versions[6:])}
        self.assertEqual(count, len(supported))
        if produce:
            self.assertEqual(supported[0], (3, 9))
            self.assertIn(22, supported)
        self.kafka_send(client, 3, 0, 2, bytes(4))
        metadata = self.kafka_read(stream, 2)
        self.assertIn(b"\0\x03tck", metadata)
        return metadata

    def kafka_produce(self, client, correlation, partitions, *, flexible=False):
        if flexible:
            body = b"\0" + struct.pack("!hi", -1, 1000) + b"\2\4tck" + bytes([len(partitions) + 1])
            for index, batch in partitions.items():
                size = len(batch) + 1
                length = bytes([size]) if size < 128 else bytes([(size & 127) | 128, size >> 7])
                body += struct.pack("!i", index) + length + batch + b"\0"
            body += bytes(2)
        else:
            body = struct.pack("!hhi", -1, -1, 1000) + struct.pack("!i", 1) + self.kafka_string(b"tck")
            body += struct.pack("!i", len(partitions))
            for index, batch in partitions.items():
                body += struct.pack("!ii", index, len(batch)) + batch
        self.kafka_send(client, 0, 9 if flexible else 3, correlation, body, flexible=flexible)

    def kafka_produce_reply(self, stream, correlation, errors, *, flexible=False):
        result = self.kafka_read(stream, correlation)
        if flexible:
            expected = b"\0\2\4tck" + bytes([len(errors) + 1])
        else:
            expected = struct.pack("!i", 1) + self.kafka_string(b"tck") + struct.pack("!i", len(errors))
        for index, error in errors.items():
            expected += struct.pack("!ihqq", index, error, -1 if error else 0, -1)
            if flexible:
                expected += bytes(8) + b"\1\0\0"
        self.assertEqual(result, expected + (bytes(6) if flexible else bytes(4)))

    def kafka_fetch(self, client, stream, correlation, high_watermark, *, version=4):
        body = struct.pack("!iiiiB", -1, 0, 0, 65536, 0)
        if version == 11:
            body += struct.pack("!ii", 0, -1)
        body += struct.pack("!i", 1) + self.kafka_string(b"tck") + struct.pack("!ii", 1, 0)
        if version == 11:
            body += struct.pack("!i", -1)
        body += bytes(8)
        if version == 11:
            body += struct.pack("!q", -1)
        body += struct.pack("!i", 65536)
        if version == 11:
            body += bytes(6)
        self.kafka_send(client, 1, version, correlation, body)
        result = self.kafka_read(stream, correlation)
        expected = bytes(10 if version == 11 else 4)
        expected += struct.pack("!i", 1) + self.kafka_string(b"tck")
        expected += struct.pack("!iihqq", 1, 0, 0, high_watermark, high_watermark)
        if version == 11:
            expected += bytes(8)
        expected += struct.pack("!i", -1) * (2 if version == 11 else 1)
        self.assertTrue(result.startswith(expected))
        records = result[len(expected) + 4:]
        self.assertEqual(struct.unpack("!i", result[len(expected):len(expected) + 4])[0], len(records))
        return records

    def kafka_sentinel(self, client, stream, correlation):
        self.kafka_send(client, 3, 0, correlation, struct.pack("!i", 1) + self.kafka_string(b"tck"))
        self.assertIn(b"\0\x03tck", self.kafka_read(stream, correlation))

    def test_kafka_partial_produce_retries_only_failed_partition(self):
        first = self.kafka_batch([(b"a", b"first", ())])
        second = self.kafka_batch([(b"b", b"second", ())])
        for retry, success in (({1: second}, True), ({0: first, 1: second}, False)):
            with self.subTest(retry=list(retry)):
                with self.start("kafka.produce_partial_partition_retry", success=success) as (ready, trace):
                    with self.connect(ready) as (client, stream):
                        metadata = self.kafka_bootstrap(client, stream)
                        self.assertIn(b"\0\x03tck" + struct.pack("!i", 2), metadata)
                        self.kafka_produce(client, 3, {0: first, 1: second}, flexible=True)
                        self.kafka_produce_reply(stream, 3, {0: 0, 1: 6}, flexible=True)
                        self.kafka_sentinel(client, stream, 4)  # metadata refresh before retrying
                        self.kafka_produce(client, 5, retry)
                        if success:
                            self.kafka_produce_reply(stream, 5, {1: 0})
                            self.kafka_sentinel(client, stream, 6)
                        else:
                            self.assertEqual(stream.read(), b"")
                self.assertIn("kafka.retry_only_partition_1", {item["name"] for item in trace["assertions"]})

    def test_kafka_idempotent_ack_loss_reconnects_with_same_identity(self):
        rows = [(b"k", b"value", ((b"source", b"tck"),))]
        for twin_id, retry_sequence, flexible in (
            ("kafka.idempotent_ack_loss", 0, True),
            ("kafka.idempotent_ack_loss", 1, False),
            ("kafka.idempotent_duplicate_suppression", 0, False),
        ):
            with self.subTest(twin=twin_id, retry_sequence=retry_sequence):
                with self.start(twin_id, success=retry_sequence == 0) as (ready, trace):
                    with self.connect(ready) as (client, stream):
                        self.kafka_bootstrap(client, stream)
                        body = (b"\0" + struct.pack("!iqh", 5000, -1, -1) + b"\0" if flexible
                                else struct.pack("!hi", -1, 5000))
                        self.kafka_send(client, 22, 4 if flexible else 0, 3, body, flexible=flexible)
                        response = self.kafka_read(stream, 3)
                        if flexible:
                            self.assertEqual((response[0], response[-1]), (0, 0))
                            response = response[1:-1]
                        throttle, error, pid, epoch = struct.unpack("!ihqh", response)
                        self.assertEqual((throttle, error, epoch), (0, 0, 0))
                        self.assertGreaterEqual(pid, 0)
                        self.kafka_produce(client, 4, {0: self.kafka_batch(rows, pid=pid, sequence=0)})
                        self.assertEqual(stream.read(), b"")
                    with self.connect(ready) as (client, stream):
                        self.kafka_bootstrap(client, stream)
                        batch = self.kafka_batch(rows, pid=pid, sequence=retry_sequence)
                        self.kafka_produce(client, 5, {0: batch})
                        if retry_sequence:
                            self.assertEqual(stream.read(), b"")
                        else:
                            self.kafka_produce_reply(stream, 5, {0: 0})
                            records = self.kafka_fetch(client, stream, 6, 1)
                            self.assertEqual(records, batch[:12] + bytes(4) + batch[16:])
                            self.kafka_sentinel(client, stream, 7)
                self.assertEqual([frame["name"] for frame in trace["frames"] if frame["direction"] == "event"],
                                 ["TCP dropped before response", "TCP reconnected"])

    def test_kafka_group_illegal_generation_renews_before_commit(self):
        for twin_id, error, retry_generation in (
            ("kafka.rebalance_illegal_generation", 22, 2),
            ("kafka.rebalance_illegal_generation", 22, 1),
            ("kafka.rebalance_offset_commit", 0, 0),
        ):
            success = retry_generation != 1
            with (self.subTest(twin=twin_id, generation=retry_generation),
                  self.start(twin_id, success=success) as (ready, trace)):
                with self.connect(ready) as (client, stream):
                    self.kafka_bootstrap(client, stream, produce=False)
                    group = self.kafka_string(b"testgroup")
                    self.kafka_send(client, 10, 1, 3, group + b"\0")
                    coordinator = bytes(6) + struct.pack("!hi", -1, 1) + self.kafka_string(b"127.0.0.1")
                    self.assertEqual(self.kafka_read(stream, 3), coordinator + struct.pack("!i", ready["port"]))

                    protocol = self.kafka_string(b"range")
                    metadata = struct.pack("!hi", 0, 1) + self.kafka_string(b"tck") + struct.pack("!i", -1)
                    protocols = protocol + struct.pack("!i", len(metadata)) + metadata
                    join = group + struct.pack("!ii", 1000, 1000) + b"\0\0\xff\xff"
                    join += self.kafka_string(b"consumer") + struct.pack("!i", 1) + protocols
                    self.kafka_send(client, 11, 5, 4, join)
                    member = self.kafka_string(b"tck-member")
                    self.assertEqual(
                        self.kafka_read(stream, 4),
                        struct.pack("!ihi", 0, 0, 1) + protocol + member * 2
                        + struct.pack("!i", 1) + member + b"\xff\xff" + protocols[len(protocol):],
                    )
                    identity = group + struct.pack("!i", 1) + member + b"\xff\xff"
                    assignment = struct.pack("!hi", 0, 1) + self.kafka_string(b"tck") + struct.pack("!iii", 1, 0, -1)
                    assignment_field = struct.pack("!i", len(assignment)) + assignment
                    self.kafka_send(client, 14, 3, 5, identity + struct.pack("!i", 1) + member + assignment_field)
                    self.assertEqual(self.kafka_read(stream, 5), bytes(6) + assignment_field)

                    self.kafka_fetch(client, stream, 6, 3, version=11)
                    commit = identity + struct.pack("!i", 1) + self.kafka_string(b"tck")
                    commit += struct.pack("!iiqih", 1, 0, 3, -1, -1)
                    self.kafka_send(client, 8, 7, 7, commit)
                    self.assertEqual(self.kafka_read(stream, 7), struct.pack("!ii", 0, 1) + self.kafka_string(b"tck")
                                     + struct.pack("!iih", 1, 0, error))
                    if error:
                        rejoin = group + struct.pack("!ii", 1000, 1000) + member + b"\xff\xff"
                        rejoin += self.kafka_string(b"consumer") + struct.pack("!i", 1) + protocols
                        self.kafka_send(client, 11, 5, 8, rejoin)
                        self.assertEqual(
                            self.kafka_read(stream, 8),
                            struct.pack("!ihi", 0, 0, 2) + protocol + member * 2
                            + struct.pack("!i", 1) + member + b"\xff\xff" + protocols[len(protocol):],
                        )
                        renewed = group + struct.pack("!i", 2) + member + b"\xff\xff"
                        self.kafka_send(client, 14, 3, 9, renewed + struct.pack("!i", 1) + member + assignment_field)
                        self.assertEqual(self.kafka_read(stream, 9), bytes(6) + assignment_field)
                        retry = (renewed if success else identity) + commit[len(identity):]
                        self.kafka_send(client, 8, 7, 10, retry)
                        if success:
                            self.assertEqual(self.kafka_read(stream, 10), struct.pack("!ii", 0, 1)
                                             + self.kafka_string(b"tck") + struct.pack("!iih", 1, 0, 0))
                            self.kafka_sentinel(client, stream, 11)
                            self.kafka_send(client, 13, 2, 12, group + member)
                            self.assertEqual(self.kafka_read(stream, 12), bytes(6))
                    else:
                        self.kafka_sentinel(client, stream, 8)
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(stream.read(), b"")
            if not success:
                self.assertTrue(any(a["name"] == "kafka.group_identity" and not a["ok"] for a in trace["assertions"]))

    def test_kafka_ordered_headers_fetch_and_tombstone(self):
        self.assertEqual(self.kafka_crc32c(b"123456789"), 0xE3069283)
        headers = ((b"dup", b"first"), (b"bin", b"\0\xff"), (b"dup", b"last"))
        rows = [(b"key", b"", headers)]
        for twin_id, with_tombstone, produce_tombstone in (
            ("kafka.ordered_headers_wire", True, True),
            ("kafka.ordered_headers_wire", True, False),
            ("kafka.ordered_headers", False, False),
        ):
            missing = with_tombstone and not produce_tombstone
            with (self.subTest(twin=twin_id, produce_tombstone=produce_tombstone),
                  self.start(twin_id, success=not missing) as (ready, trace)):
                with self.connect(ready) as (client, stream):
                    self.kafka_bootstrap(client, stream)
                    tombstone = (b"key", None, headers)
                    batch = self.kafka_batch(rows + ([tombstone] if produce_tombstone else []))
                    self.kafka_produce(client, 3, {0: batch})
                    if missing:
                        self.assertEqual(stream.read(), b"")
                    else:
                        self.kafka_produce_reply(stream, 3, {0: 0})
                        records = self.kafka_fetch(client, stream, 4, 2 if with_tombstone else 1)
                        self.assertEqual(records, batch[:12] + bytes(4) + batch[16:])
                        self.kafka_sentinel(client, stream, 5)
            if missing:
                self.assertTrue(any(a["name"] == "kafka.produced_tombstone" and not a["ok"]
                                    for a in trace["assertions"]))


if __name__ == "__main__":
    unittest.main()
