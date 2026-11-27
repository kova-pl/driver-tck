"""Single-peer TCP/TLS transport, fault injection, and bounded wire traces."""

from contextlib import ExitStack
from dataclasses import dataclass, field
import itertools
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

HOST = "127.0.0.1"


class WireError(Exception):
    """A wire assertion failed."""


@dataclass
class Trace:
    twin_id: str
    assertions: list = field(default_factory=list)
    frames: list = field(default_factory=list)
    bytes_rx: int = 0
    bytes_tx: int = 0

    def check(self, name, ok, detail=""):
        self.assertions.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            raise WireError(f"{name}: {detail}")

    def frame(self, direction, name, data):
        self.frames.append({
            "direction": direction,
            "name": name,
            "bytes": len(data),
            "head_hex": data[:64].hex(),
        })

    def result(self):
        return {
            "twin_id": self.twin_id,
            "ok": bool(self.assertions) and all(item["ok"] for item in self.assertions),
            "assertions": self.assertions,
            "bytes_rx": self.bytes_rx,
            "bytes_tx": self.bytes_tx,
            "frames": self.frames,
        }


class Peer:
    def __init__(self, sock, trace, fragment_pattern, deadline):
        self.sock = sock
        self.trace = trace
        self.check = trace.check
        self.fragment_sizes = itertools.cycle(fragment_pattern)
        self.read_size = max(fragment_pattern)
        self.deadline = deadline
        self.buffer = bytearray()

    def _set_timeout(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("twin deadline expired")
        self.sock.settimeout(remaining)

    def _recv(self, count):
        self._set_timeout()
        data = self.sock.recv(count)
        self.trace.bytes_rx += len(data)
        return data

    def read_exact(self, count, name="bytes", *, eof_ok=False):
        size = min(count, len(self.buffer))
        data = self.buffer[:size]
        del self.buffer[:size]
        # Large data frames still use partial reads without millions of syscalls.
        read_size = 65536 if count >= 65536 else self.read_size
        while len(data) < count:
            part = self._recv(min(read_size, count - len(data)))
            if eof_ok and not part and not data:
                return None
            self.check_eof(part, name, len(data))
            data.extend(part)
        self.trace.frame("rx", name, data)
        return bytes(data)

    def read_until(self, delimiter, name, limit=65536):
        start = 0
        while True:
            index = self.buffer.find(delimiter, start)
            if index >= 0:
                end = index + len(delimiter)
                self.check_limit(end <= limit, name, limit)
                data = bytes(self.buffer[:end])
                del self.buffer[:end]
                self.trace.frame("rx", name, data)
                return data
            self.check_limit(len(self.buffer) < limit, name, limit)
            start = max(0, len(self.buffer) - len(delimiter) + 1)
            part = self._recv(min(self.read_size, limit - len(self.buffer)))
            self.check_eof(part, name, len(self.buffer))
            self.buffer.extend(part)

    def check_eof(self, part, name, received):
        if not part:
            self.check(name, False, f"unexpected EOF after {received} bytes")

    def check_limit(self, within_limit, name, limit):
        if not within_limit:
            self.check(name, False, f"delimiter missing within {limit} bytes")

    def send(self, data, name, *, bulk=False):
        view = memoryview(data)
        sent = 0
        try:
            while sent < len(view):
                size = 65536 if bulk else next(self.fragment_sizes)
                end = min(sent + size, len(view))
                while sent < end:
                    self._set_timeout()
                    count = self.sock.send(view[sent:end])
                    if not count:
                        raise ConnectionError("zero-byte socket write")
                    self.trace.bytes_tx += count
                    sent += count
        finally:
            self.trace.frame("tx", name, view[:sent])

    def expect_disconnect(self, name="peer_disconnect"):
        if self.buffer:
            self.check(name, False, f"unexpected trailing bytes: {self.buffer[:32].hex()}")
        try:
            trailing = self._recv(1)
            detail = "peer EOF"
        except (ConnectionResetError, ssl.SSLEOFError):
            trailing = b""
            detail = "peer reset or TLS EOF"
        if trailing:
            self.trace.frame("rx", "unexpected trailing byte", trailing)
            detail = f"unexpected trailing byte: {trailing.hex()}"
        self.check(name, not trailing, detail)

    def half_close(self):
        # Bypass SSLSocket.shutdown so the read half still decodes TLS records.
        socket.socket.shutdown(self.sock, socket.SHUT_WR)
        self.trace.frame("event", "TCP SHUT_WR", b"")

    def close_tls(self):
        """Send close_notify and await the peer's TLS shutdown or disconnect."""
        self._set_timeout()
        self.trace.frame("event", "TLS close_notify", b"")
        try:
            raw = self.sock.unwrap()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
            self.check("tls_shutdown", True, "peer disconnected during TLS shutdown")
        else:
            # unwrap transfers ownership of the descriptor to the plain socket.
            raw.close()
            self.check("tls_shutdown", True, "peer acknowledged TLS close_notify")


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def localhost_tls(directory, timeout):
    cert = Path(directory) / "localhost.pem"
    key = Path(directory) / "localhost-key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True, capture_output=True, timeout=timeout,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context, str(cert)


def serve(twin, port, ready_file, trace_file, fragment_pattern, timeout, *, tls_dir=None):
    trace = Trace(twin.twin_id)
    try:
        with ExitStack() as resources:
            context, ca_file = None, ""
            if twin.tls:
                directory = resources.enter_context(
                    tempfile.TemporaryDirectory(prefix="keel-tck-tls-", dir=tls_dir)
                )
                context, ca_file = localhost_tls(directory, timeout)

            listener = resources.enter_context(socket.socket())
            listener.bind((HOST, port))
            listener.listen(1)
            listener.settimeout(timeout)
            deadline = time.monotonic() + timeout
            atomic_json(ready_file, {
                "host": HOST,
                "port": listener.getsockname()[1],
                "tls": twin.tls,
                "ca_file": ca_file,
                "twin_id": twin.twin_id,
            })

            conn, _ = listener.accept()
            resources.enter_context(conn)
            listener.close()
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if context is not None:
                conn.settimeout(max(0.001, deadline - time.monotonic()))
                conn = resources.enter_context(context.wrap_socket(conn, server_side=True))
            twin.script(Peer(conn, trace, fragment_pattern, deadline))
            trace.check("script_completed", True)
    except WireError:
        pass
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        trace.assertions.append({
            "name": "transport_or_framing", "ok": False,
            "detail": f"{type(error).__name__}: {error}",
        })
    finally:
        result = trace.result()
        atomic_json(trace_file, result)
    return result["ok"]
