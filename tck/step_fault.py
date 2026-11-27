"""Relay plaintext fixture traffic and activate faults at protocol boundaries."""

from contextlib import contextmanager, ExitStack
import select
import socket
import struct
from threading import Event, Lock, Thread


def _postgres_frame(data):
    if len(data) < 5:
        return None
    size = int.from_bytes(data[1:5], "big")
    if size < 4:
        raise OSError("invalid PostgreSQL backend message length")
    return size + 1


def _mysql_frame(data):
    if len(data) >= 4:
        return 4 + int.from_bytes(data[:3], "little")
    return None


def _kafka_frame(data):
    if len(data) < 4:
        return None
    size = int.from_bytes(data[:4], "big")
    if size < 4:
        raise OSError("invalid Kafka frame length")
    return size + 4


class PostgresCommit:
    client_frame = None
    server_frame = staticmethod(_postgres_frame)

    def __init__(self, index):
        self.remaining = index

    def server_message(self, frame):
        if frame[0] == ord("C") and frame[5:] == b"COMMIT\x00":
            self.remaining -= 1
            return self.remaining == 0
        return False


class MySQLCommit:
    client_frame = server_frame = staticmethod(_mysql_frame)

    def __init__(self, index):
        self.remaining = index
        self.pending = False

    def client_message(self, frame):
        if frame[3] == 0 and frame[4:5] == b"\x03" and frame[5:].strip().upper() == b"COMMIT":
            self.remaining -= 1
            self.pending = self.remaining == 0

    def server_message(self, frame):
        if self.pending and frame[3] == 1:
            self.pending = False
            return frame[4:5] == b"\x00"
        return False


class KafkaProduce:
    client_frame = server_frame = staticmethod(_kafka_frame)

    def __init__(self):
        self.correlation_ids = set()

    def client_message(self, frame):
        # API key zero is Produce. The correlation ID stays in the same place
        # in classic and flexible request and response headers.
        if len(frame) >= 12 and frame[4:6] == b"\x00\x00":
            self.correlation_ids.add(bytes(frame[8:12]))

    def server_message(self, frame):
        return bytes(frame[4:8]) in self.correlation_ids


def _redis_length(data, offset, marker):
    end = data.find(b"\r\n", offset)
    if end == -1 and len(data) - offset <= 12:
        return None
    digits = data[offset + 1:end]
    if end == -1 or data[offset:offset + 1] != marker or not digits.isdigit() or len(digits) > 8:
        raise OSError("invalid Redis command length")
    return int(digits), end + 2


class RedisBLPop:
    server_frame = server_message = None

    def __init__(self, index):
        self.remaining = index

    @staticmethod
    def client_frame(data):
        header = _redis_length(data, 0, b"*")
        if header is None:
            return None
        count, offset = header
        if not 0 < count <= 1024:
            raise OSError("invalid Redis command argument count")
        for _ in range(count):
            arg = _redis_length(data, offset, b"$")
            if arg is None:
                return None
            size, start = arg
            offset = start + size + 2
            if offset > 16 * 1024 * 1024:
                raise OSError("Redis command exceeds relay limit")
            if offset > len(data):
                return None
            if data[offset - 2:offset] != b"\r\n":
                raise OSError("invalid Redis command argument terminator")
        return offset

    def client_message(self, frame):
        _, offset = _redis_length(frame, 0, b"*")
        size, start = _redis_length(frame, offset, b"$")
        if frame[start:start + size].upper() == b"BLPOP":
            self.remaining -= 1
            return self.remaining == 0
        return False


def _relay(client, server, protocol, reset, stop):
    directions = {
        client: (server, protocol.client_frame, getattr(protocol, "client_message", None), bytearray()),
        server: (client, protocol.server_frame, protocol.server_message, bytearray()),
    }
    while not stop.is_set():
        readable, _, _ = select.select([client, server], [], [], 0.05)
        for source in readable:
            data = source.recv(65536)
            if not data:
                return
            destination, measure, observe, pending = directions[source]
            if measure is None:
                destination.sendall(data)
                continue
            pending.extend(data)
            forwarded = 0
            while forwarded < len(pending):
                size = measure(pending[forwarded:])
                if size is None or forwarded + size > len(pending):
                    break
                end = forwarded + size
                if observe(pending[forwarded:end]):
                    if forwarded:
                        destination.sendall(pending[:forwarded])
                    reset()
                    if source is client:
                        # Install downstream latency before Redis can reply.
                        del pending[:forwarded]
                        end -= forwarded
                        destination.sendall(pending[:end])
                        del pending[:end]
                        forwarded = 0
                        continue
                    # Close with a TCP reset instead of forwarding the held reply.
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    return
                forwarded = end
            if forwarded:
                destination.sendall(pending[:forwarded])
                del pending[:forwarded]


@contextmanager
def relay_fault(routes, protocol_factory, timeout, *, multi_connection=False):
    """Expose one local listener per (port, upstream, toxic installer) route."""
    stop = Event()
    activated = Event()
    activation_lock = Lock()
    errors = []

    def serve(listener, upstream, install):
        peers = []

        def handle(client):
            def reset():
                with activation_lock:
                    if not activated.is_set():
                        install()
                        activated.set()

            try:
                with client, socket.create_connection((upstream["host"], upstream["port"]), timeout) as server:
                    client.settimeout(timeout)
                    _relay(client, server, protocol_factory(), reset, stop)
            except (BrokenPipeError, ConnectionResetError) as exc:
                if not multi_connection and not activated.is_set():
                    errors.append(exc)
            except (OSError, RuntimeError) as exc:
                errors.append(exc)

        try:
            while not stop.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                if not multi_connection:
                    handle(client)
                    return
                peer = Thread(target=handle, args=(client,))
                peers.append(peer)
                peer.start()
        finally:
            for peer in peers:
                peer.join()

    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.create_server(("127.0.0.1", port))) for port, _, _ in routes]
        servers = []
        try:
            for listener, (_, upstream, install) in zip(listeners, routes):
                listener.settimeout(0.1)
                server = Thread(target=serve, args=(listener, upstream, install))
                server.start()
                servers.append(server)
            yield {"host": "127.0.0.1", "port": listeners[0].getsockname()[1]}
        finally:
            stop.set()
            for server in servers:
                server.join()
    if errors:
        raise errors[0]
    if not activated.is_set():
        raise OSError("session ended before the requested wire fault could be triggered")
