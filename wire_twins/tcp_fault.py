"""Single-peer TCP/TLS transport, fault injection, and bounded wire traces."""

from contextlib import ExitStack
from dataclasses import dataclass, field
import itertools
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import tempfile
import time

HOST = "127.0.0.1"


class WireError(Exception):
    """A wire assertion failed."""


class FaultComplete(Exception):
    """The selected transport fault ended the script successfully."""


@dataclass
class Trace:
    twin_id: str
    assertions: list = field(default_factory=list)
    frames: list = field(default_factory=list)
    bytes_rx: int = 0
    bytes_tx: int = 0
    truncation: dict | None = None

    def check(self, name, ok, detail=""):
        self.assertions.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            raise WireError(f"{name}: {detail}")

    def frame(self, direction, name, data, **metadata):
        self.frames.append({
            "direction": direction,
            "name": name,
            "bytes": len(data),
            "head_hex": data[:64].hex(),
            **metadata,
        })

    def result(self):
        return {
            "twin_id": self.twin_id,
            "ok": bool(self.assertions) and all(item["ok"] for item in self.assertions),
            "assertions": self.assertions,
            "bytes_rx": self.bytes_rx,
            "bytes_tx": self.bytes_tx,
            "frames": self.frames,
            "truncation": self.truncation,
        }


class Peer:
    def __init__(self, sock, trace, fragment_pattern, deadline, *, listener=None,
                 tls_context=None, bad_cert=False, truncate_at=None, truncate_step=None):
        self.sock = sock
        self.trace = trace
        self.check = trace.check
        self.fragment_sizes = itertools.cycle(fragment_pattern)
        self.read_size = max(fragment_pattern)
        self.deadline = deadline
        self.buffer = bytearray()
        self.listener = listener
        self.tls_context = tls_context
        self.bad_cert = bad_cert
        self.truncate_at = truncate_at
        self.truncate_step = truncate_step
        self.sockets = None
        self.response_step = None

    def next_request(self, *, eof_ok):
        if self.sockets is None:
            return True
        while self.sockets or not eof_ok:
            timeout = max(0, self.deadline - time.monotonic())
            readable, _, _ = select.select([*self.sockets, self.listener], [], [], timeout)
            if not readable:
                raise TimeoutError("waiting for Kafka request")
            for conn in readable:
                if conn == self.listener:
                    self.sockets.append(accept(self.listener, self.deadline))
                    continue
                try:
                    ready = conn.recv(1, socket.MSG_PEEK)
                except ConnectionResetError:
                    ready = b""
                if ready:
                    self.sock = conn
                    return True
                self.sockets.remove(conn)
                conn.close()
        return False

    def close_request_socket(self):
        self.sockets.remove(self.sock)
        self.sock.close()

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
        start = self.trace.bytes_tx
        view = memoryview(data)
        if self.truncate_at is not None:
            view = view[:self.truncate_at - self.trace.bytes_tx]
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
            self.trace.frame("tx", name, view[:sent], start_offset=start,
                             end_offset=self.trace.bytes_tx, step_index=self.response_step)
        # At a frame boundary, the next send identifies the affected step.
        if self.truncate_at == self.trace.bytes_tx and (
            sent < len(data) or self.truncate_step in (None, self.response_step)
        ):
            self.truncate_response()

    def truncate_response(self):
        if isinstance(self.sock, ssl.SSLSocket):
            self.sock.setblocking(False)
            while True:
                try:
                    # Send close_notify without waiting for the client's reply.
                    self.sock = self.sock.unwrap()
                    break
                except ssl.SSLWantWriteError:
                    remaining = max(0, self.deadline - time.monotonic())
                    if not select.select([], [self.sock], [], remaining)[1]:
                        raise TimeoutError("TLS close_notify write deadline expired") from None
                except ssl.SSLWantReadError:
                    break
                except ssl.SSLError as error:
                    # An already-pipelined request can arrive while OpenSSL
                    # tries to read the reciprocal alert after sending ours.
                    if error.reason != "APPLICATION_DATA_AFTER_CLOSE_NOTIFY":
                        raise
                    break
            self.trace.frame("event", "TLS close_notify", b"")
        socket.socket.shutdown(self.sock, socket.SHUT_WR)
        self.sock.close()
        self.trace.truncation = {"offset": self.trace.bytes_tx, "step_index": self.response_step}
        self.check("prefix_truncated", True, f"{self.trace.bytes_tx} response bytes")
        raise FaultComplete

    def reconnect(self):
        self.check("reconnect_available", self.listener is not None and not self.buffer)
        self.sock.close()
        self.trace.frame("event", "TCP dropped before response", b"")
        self.sock = accept(self.listener, self.deadline)
        self.trace.frame("event", "TCP reconnected", b"")
        if self.tls_context is not None:
            self.start_tls()

    def start_tls(self, *, expected_sni=None):
        self.check("tls_upgrade_ready", self.tls_context is not None and not self.buffer)
        self._set_timeout()
        self.sock = self.tls_context.wrap_socket(self.sock, server_side=True, do_handshake_on_connect=False)
        prior_rx = self.trace.bytes_rx
        try:
            self.sock.do_handshake()
        except ssl.SSLError as error:
            if not self.bad_cert:
                raise
            self.check("tls_certificate_rejected", error.reason in {
                "SSLV3_ALERT_BAD_CERTIFICATE", "SSLV3_ALERT_CERTIFICATE_UNKNOWN",
                "TLSV1_ALERT_UNKNOWN_CA",
            }, str(error))
            self.check("tls_zero_application_bytes", self.trace.bytes_rx == prior_rx)
            if expected_sni is not None:
                self.check("tls_sni", self.sock.tck_sni == expected_sni, repr(self.sock.tck_sni))
            raise FaultComplete from None
        self.check("tls_handshake", not self.bad_cert, "client accepted the bad certificate" if self.bad_cert else self.sock.version())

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


def localhost_tls(directory, *, bad_cert=False):
    # Public, loopback-only test credentials. The exported trust anchor exists
    # for the lifetime of this run, including when it has the wrong identity.
    fixtures = Path(__file__).with_name("test_certs")
    name = "wrong-host.pem" if bad_cert else "localhost.pem"
    cert = shutil.copyfile(fixtures / name, Path(directory) / name)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, fixtures / "server-key.pem")

    def store_sni(sock, hostname, _context):
        sock.tck_sni = hostname

    context.sni_callback = store_sni
    return context, str(cert)


def accept(listener, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("twin deadline expired")
    listener.settimeout(remaining)
    conn, _ = listener.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return conn


def serve(twin, port, ready_file, trace_file, fragment_pattern, timeout, *,
          tls_dir=None, truncate_at=None, truncate_step=None, bad_cert=False, go_oracle=False):
    trace = Trace(twin.twin_id)
    try:
        with ExitStack() as resources:
            bad_cert = bad_cert or twin.bad_cert
            tls = twin.tls or bad_cert
            context, ca_file = None, ""
            if tls:
                directory = resources.enter_context(
                    tempfile.TemporaryDirectory(prefix="keel-tck-tls-", dir=tls_dir)
                )
                context, ca_file = localhost_tls(directory, bad_cert=bad_cert)

            listener = resources.enter_context(socket.socket())
            listener.bind((HOST, port))
            go_script = twin.go_script if go_oracle else None
            listener.listen(8 if go_script else 1)
            deadline = time.monotonic() + timeout
            atomic_json(ready_file, {
                "host": HOST,
                "port": listener.getsockname()[1],
                "tls": tls,
                "ca_file": ca_file,
                "twin_id": twin.twin_id,
            })

            conn = accept(listener, deadline)
            if not twin.reconnect and not go_script:
                listener.close()
            peer = Peer(conn, trace, fragment_pattern, deadline, listener=listener if twin.reconnect or go_script else None,
                        tls_context=context, bad_cert=bad_cert, truncate_at=truncate_at, truncate_step=truncate_step)
            if go_script:
                peer.sockets = [conn]
            try:
                if tls and not twin.starttls:
                    peer.start_tls()
                if truncate_at == 0 and not twin.starttls:
                    peer.truncate_response()
                (go_script or twin.script)(peer)
                trace.check("script_completed", True)
            finally:
                peer.sock.close()
                for conn in peer.sockets or ():
                    conn.close()
    except FaultComplete:
        pass
    except WireError:
        pass
    except (OSError, ValueError) as error:
        trace.assertions.append({
            "name": "transport_or_framing", "ok": False,
            "detail": f"{type(error).__name__}: {error}",
        })
    finally:
        result = trace.result()
        atomic_json(trace_file, result)
    return result["ok"]
