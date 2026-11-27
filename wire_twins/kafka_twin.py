"""Kafka length-prefixed ApiVersions and Metadata exchanges."""

import io
import re
import struct

from . import Twin

METADATA = 3
API_VERSIONS = 18
VERSIONS = {METADATA: 9, API_VERSIONS: 4}
BROKER_ID = 1


class Request(io.BytesIO):
    def take(self, size):
        if size < 0:
            raise ValueError("negative Kafka field length")
        data = self.read(size)
        if len(data) != size:
            raise ValueError("truncated Kafka request field")
        return data

    def number(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def uvarint(self):
        value = 0
        for shift in range(0, 35, 7):
            byte = self.number("!B")
            value |= (byte & 127) << shift
            if byte < 128 and value < 2**32:
                return value
        raise ValueError("invalid Kafka unsigned varint")

    def string(self, *, compact=False, nullable=False):
        size = self.uvarint() - 1 if compact else self.number("!h")
        if size == -1 and nullable:
            return None
        return self.take(size)

    def tags(self):
        previous = -1
        for _ in range(self.uvarint()):
            tag = self.uvarint()
            if tag <= previous:
                raise ValueError("unordered Kafka tagged fields")
            previous = tag
            self.take(self.uvarint())

    def finish(self):
        if self.read(1):
            raise ValueError("trailing Kafka request bytes")


def uvarint(value):
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def length(count, compact):
    return uvarint(count + 1) if compact else struct.pack("!i", count)


def string(data, compact):
    size = -1 if data is None else len(data)
    prefix = uvarint(size + 1) if compact else struct.pack("!h", size)
    return prefix + (data or b"")


def tags(compact):
    return b"\0" if compact else b""


def receive(peer, expected, *, eof_ok=False):
    prefix = peer.read_exact(4, "Kafka request length", eof_ok=eof_ok)
    if prefix is None:
        return None
    size = struct.unpack("!i", prefix)[0]
    peer.check("kafka.request_length", 10 <= size <= 65536, str(size))
    request = Request(peer.read_exact(size, "Kafka request body"))
    key, version, correlation = struct.unpack("!hhi", request.take(8))
    peer.check("kafka.api_key", key == expected, f"expected {expected}, got {key}")
    peer.check("kafka.api_version", version >= 0, str(version))
    client_id = request.string(nullable=True)
    if client_id is not None:
        client_id.decode()
    return request, version, correlation


def respond(peer, correlation, data, name, *, compact_header=False):
    response = struct.pack("!i", correlation) + tags(compact_header) + data
    peer.send(struct.pack("!i", len(response)) + response, name)


def api_versions_response(version, *, error=0):
    compact = version >= 3
    versions = VERSIONS.items() if not error else [(API_VERSIONS, VERSIONS[API_VERSIONS])]
    entries = b"".join(struct.pack("!hhh", key, 0, maximum) + tags(compact) for key, maximum in versions)
    throttle = bytes(4) if version >= 1 else b""
    return struct.pack("!h", error) + length(len(versions), compact) + entries + throttle + tags(compact)


def api_versions(peer):
    while True:
        request, version, correlation = receive(peer, API_VERSIONS)
        if version > VERSIONS[API_VERSIONS]:
            respond(peer, correlation, api_versions_response(0, error=35), "Kafka unsupported ApiVersions")
            continue
        if version >= 3:
            request.tags()
            software = request.string(compact=True)
            software_version = request.string(compact=True)
            peer.check("kafka.client_software", bool(software and software_version))
            request.tags()
        request.finish()
        respond(peer, correlation, api_versions_response(version), f"Kafka ApiVersions v{version}")
        return


def metadata_topics(peer, request, version):
    compact = version >= 9
    if compact:
        request.tags()
    count = request.uvarint() - 1 if compact else request.number("!i")
    peer.check("kafka.metadata_topic_count", (-1 if version else 0) <= count <= 128)
    topics = []
    for _ in range(count):
        topic = request.string(compact=compact)
        peer.check("kafka.topic_name", bool(re.fullmatch(rb"[a-zA-Z0-9._-]{1,249}", topic)))
        topics.append(topic)
        if compact:
            request.tags()
    boolean_fields = 3 if version >= 8 else int(version >= 4)
    peer.check("kafka.metadata_request_flags", all(flag in (0, 1) for flag in request.take(boolean_fields)))
    if compact:
        request.tags()
    request.finish()
    return None if count == -1 or (version == 0 and count == 0) else topics


def metadata_response(host, port, topics, version):
    compact = version >= 9
    broker_id = struct.pack("!i", BROKER_ID)
    broker = broker_id + string(host, compact) + struct.pack("!i", port)
    if version >= 1:
        broker += string(None, compact)
    data = bytearray(bytes(4) if version >= 3 else b"")
    data.extend(length(1, compact) + broker + tags(compact))
    if version >= 2:
        data.extend(string(b"keel-tck", compact))
    if version >= 1:
        data.extend(broker_id)
    data.extend(length(len(topics), compact))

    partition = struct.pack("!hii", 0, 0, BROKER_ID)
    if version >= 7:
        partition += bytes(4)
    partition += (length(1, compact) + broker_id) * 2
    if version >= 5:
        partition += length(0, compact)
    partition += tags(compact)
    operations = struct.pack("!i", -(2**31)) if version >= 8 else b""

    for topic in topics:
        data.extend(bytes(2) + string(topic, compact))
        if version >= 1:
            data.append(0)
        data.extend(length(1, compact) + partition + operations + tags(compact))
    data.extend(operations + tags(compact))
    return data


def api_versions_and_metadata(peer):
    api_versions(peer)
    host, port = peer.sock.getsockname()
    bootstrap = True
    sentinel_seen = False
    exchange = receive(peer, METADATA)
    while exchange is not None:
        request, version, correlation = exchange
        peer.check("kafka.metadata_version", version <= VERSIONS[METADATA], str(version))
        topics = metadata_topics(peer, request, version)
        if not bootstrap and topics == [b"tck"]:
            sentinel_seen = True
        bootstrap = False
        respond(
            peer, correlation, metadata_response(host.encode(), port, [b"tck"] if topics is None else topics, version),
            f"Kafka Metadata v{version}", compact_header=version >= 9,
        )
        exchange = receive(peer, METADATA, eof_ok=True)
    peer.check("kafka.same_connection_sentinel", sentinel_seen,
               "expected a separate Metadata request for topic tck after bootstrap")


TWINS = (
    Twin("kafka.api_versions_and_metadata", "Kafka ApiVersions and single-broker Metadata over one socket", api_versions_and_metadata),
    Twin("kafka.idempotent_duplicate_suppression", "Lost produce acknowledgement and explicit replay of the same producer sequence", None, supports_go_oracle=False),
    Twin("kafka.ordered_headers", "Ordered produce and fetch with header bytes", None, supports_go_oracle=False),
    Twin("kafka.rebalance_offset_commit", "Consumer reassignment and offset commit", None, supports_go_oracle=False),
)
