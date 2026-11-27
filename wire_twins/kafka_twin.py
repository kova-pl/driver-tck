"""Kafka length-prefixed broker exchanges and deterministic retry scripts."""

from dataclasses import dataclass
import io
import re
import struct
import time

from . import Twin

PRODUCE = 0
FETCH = 1
LIST_OFFSETS = 2
METADATA = 3
OFFSET_COMMIT = 8
OFFSET_FETCH = 9
FIND_COORDINATOR = 10
JOIN_GROUP = 11
HEARTBEAT = 12
LEAVE_GROUP = 13
SYNC_GROUP = 14
API_VERSIONS = 18
INIT_PRODUCER_ID = 22
VERSIONS = {METADATA: (0, 9), API_VERSIONS: (0, 4)}
PRODUCER_APIS = {PRODUCE: (3, 9), FETCH: (0, 11), INIT_PRODUCER_ID: (0, 4)}
GROUP_APIS = {
    FETCH: (0, 11), FIND_COORDINATOR: (0, 3), JOIN_GROUP: (0, 5), SYNC_GROUP: (0, 3),
    OFFSET_COMMIT: (1, 7), HEARTBEAT: (0, 3), LEAVE_GROUP: (0, 2),
}
BROKER_ID = 1
PRODUCER_ID = 901
NOT_LEADER_FOR_PARTITION = 6
ILLEGAL_GENERATION = 22
MEMBER_ID = b"tck-member"
GENERATION = 1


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

    def signed_varint(self, *, width=5):
        value = 0
        for index in range(width):
            byte = self.number("!B")
            value |= (byte & 127) << (7 * index)
            if byte < 128 and value < 1 << (32 if width == 5 else 64):
                return (value >> 1) ^ -(value & 1)
        raise ValueError("invalid Kafka signed varint")

    def record_bytes(self, *, nullable=True):
        size = self.signed_varint()
        return None if size == -1 and nullable else self.take(size)

    def string(self, *, compact=False, nullable=False):
        size = self.uvarint() - 1 if compact else self.number("!h")
        if size == -1 and nullable:
            return None
        return self.take(size)

    def bytes_field(self, *, compact=False, nullable=False):
        size = self.uvarint() - 1 if compact else self.number("!i")
        if size == -1 and nullable:
            return None
        return self.take(size)

    def count(self, compact=False, *, maximum=128):
        count = self.uvarint() - 1 if compact else self.number("!i")
        if not 0 <= count <= maximum:
            raise ValueError(f"invalid Kafka array count: {count}")
        return count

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


def receive_request(peer, *, eof_ok=False):
    if not peer.next_request(eof_ok=eof_ok):
        return None
    prefix = peer.read_exact(4, "Kafka request length", eof_ok=eof_ok)
    if prefix is None:
        return None
    size = struct.unpack("!i", prefix)[0]
    peer.check("kafka.request_length", 10 <= size <= 65536, str(size))
    request = Request(peer.read_exact(size, "Kafka request body"))
    key, version, correlation = struct.unpack("!hhi", request.take(8))
    peer.check("kafka.api_version", version >= 0, str(version))
    client_id = request.string(nullable=True)
    if client_id is not None:
        client_id.decode()
    return key, request, version, correlation


def receive(peer, expected, *, eof_ok=False):
    exchange = receive_request(peer, eof_ok=eof_ok)
    if exchange is not None:
        key, *fields = exchange
        peer.check("kafka.api_key", key == expected, f"expected {expected}, got {key}")
        return fields


def respond(peer, correlation, data, name, *, compact_header=False):
    response = struct.pack("!i", correlation) + tags(compact_header) + data
    peer.send(struct.pack("!i", len(response)) + response, name)


def api_versions_response(version, apis, *, error=0):
    compact = version >= 3
    versions = apis.items() if not error else [(API_VERSIONS, apis[API_VERSIONS])]
    entries = b"".join(struct.pack("!hhh", key, *bounds) + tags(compact) for key, bounds in versions)
    throttle = bytes(4) if version >= 1 else b""
    return struct.pack("!h", error) + length(len(versions), compact) + entries + throttle + tags(compact)


def respond_api_versions(peer, request, version, correlation, apis):
    if version > apis[API_VERSIONS][1]:
        respond(peer, correlation, api_versions_response(0, apis, error=35), "Kafka unsupported ApiVersions")
        return False
    if version >= 3:
        request.tags()
        software = request.string(compact=True)
        software_version = request.string(compact=True)
        peer.check("kafka.client_software", bool(software and software_version))
        request.tags()
    request.finish()
    respond(peer, correlation, api_versions_response(version, apis), f"Kafka ApiVersions v{version}")
    return True


def api_versions(peer, apis=VERSIONS):
    while True:
        request, version, correlation = receive(peer, API_VERSIONS)
        if respond_api_versions(peer, request, version, correlation, apis):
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


def metadata_response(host, port, topics, version, partition_count=1, leader_epoch=0):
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

    partitions = bytearray(length(partition_count, compact))
    for index in range(partition_count):
        partitions.extend(struct.pack("!hii", 0, index, BROKER_ID))
        if version >= 7:
            partitions.extend(struct.pack("!i", leader_epoch if index == 1 else 0))
        partitions.extend((length(1, compact) + broker_id) * 2)
        if version >= 5:
            partitions.extend(length(0, compact))
        partitions.extend(tags(compact))
    operations = struct.pack("!i", -(2**31)) if version >= 8 else b""

    for topic in topics:
        data.extend(bytes(2) + string(topic, compact))
        if version >= 1:
            data.append(0)
        data.extend(partitions + operations + tags(compact))
    data.extend(operations + tags(compact))
    return data


def api_versions_and_metadata(peer):
    peer.response_step = 0
    api_versions(peer)
    host, port = peer.sock.getsockname()
    bootstrap = True
    sentinel_seen = False
    exchange = receive(peer, METADATA)
    while exchange is not None:
        request, version, correlation = exchange
        peer.check("kafka.metadata_version", version <= VERSIONS[METADATA][1], str(version))
        topics = metadata_topics(peer, request, version)
        if not bootstrap and topics == [b"tck"]:
            peer.response_step = 1
            sentinel_seen = True
        bootstrap = False
        respond(
            peer, correlation, metadata_response(host.encode(), port, [b"tck"] if topics is None else topics, version),
            f"Kafka Metadata v{version}", compact_header=version >= 9,
        )
        exchange = receive(peer, METADATA, eof_ok=True)
    peer.check("kafka.same_connection_sentinel", sentinel_seen,
               "expected a separate Metadata request for topic tck after bootstrap")


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def varint(value):
    return uvarint((value << 1) ^ (value >> 31))


def bytes_field(data):
    return struct.pack("!i", len(data)) + data


@dataclass(frozen=True)
class Record:
    key: bytes | None
    value: bytes | None
    headers: tuple[tuple[bytes, bytes | None], ...]


@dataclass(frozen=True)
class Batch:
    identity: tuple[int, int, int]
    records: tuple[Record, ...]
    wire: bytes

    def at_offset(self, offset):
        # The broker assigns the base offset and the leader epoch. Both fields
        # precede the checksummed portion of a magic-2 record batch.
        return struct.pack("!q", offset) + self.wire[8:12] + bytes(4) + self.wire[16:]


def read_batches(peer, data):
    source = Request(data)
    batches = []
    while source.tell() < len(data):
        start = source.tell()
        source.take(8)
        batch = Request(source.take(source.number("!i")))
        batch.take(4)
        magic = batch.number("!B")
        checksum = batch.number("!I")
        payload = batch.read()
        peer.check("kafka.record_batch_crc32c", magic == 2 and crc32c(payload) == checksum)
        batch = Request(payload)
        attributes, last_delta, _, _, pid, epoch, sequence, count = struct.unpack("!hiqqqhii", batch.take(40))
        peer.check("kafka.record_batch_layout", attributes == 0 and 0 < count <= 1024 and last_delta == count - 1)
        records = []
        for offset in range(count):
            record = Request(batch.take(batch.signed_varint()))
            flags = record.number("!b")
            record.signed_varint(width=10)  # timestamp delta
            peer.check("kafka.record_offset", flags == 0 and record.signed_varint() == offset)
            key, value = record.record_bytes(), record.record_bytes()
            header_count = record.signed_varint()
            peer.check("kafka.record_header_count", 0 <= header_count <= 128)
            headers = tuple((record.record_bytes(nullable=False), record.record_bytes())
                            for _ in range(header_count))
            record.finish()
            records.append(Record(key, value, headers))
        batch.finish()
        batches.append(Batch((pid, epoch, sequence), tuple(records), data[start:source.tell()]))
    peer.check("kafka.produce_has_records", bool(batches))
    return batches


def fixture_batch(records):
    def field(value):
        return b"\x01" if value is None else varint(len(value)) + value

    payload = struct.pack("!hiqqqhii", 0, len(records) - 1, 0, 0, -1, -1, -1, len(records))
    for index, record in enumerate(records):
        body = b"\0\0" + varint(index) + field(record.key) + field(record.value) + varint(len(record.headers))
        body += b"".join(field(key) + field(value) for key, value in record.headers)
        payload += varint(len(body)) + body
    body = struct.pack("!iBI", 0, 2, crc32c(payload)) + payload
    wire = struct.pack("!qi", 0, len(body)) + body
    return Batch((-1, -1, -1), tuple(records), wire)


class Broker:
    def __init__(self, peer, apis, *, partitions=1):
        self.peer = peer
        self.apis = VERSIONS | apis
        self.partitions = partitions
        self.topic = b"tck"
        self.leader_epoch = 0
        self.log = {index: [] for index in range(partitions)}

    def bootstrap(self):
        api_versions(self.peer, self.apis)
        self.metadata(*receive(self.peer, METADATA), bootstrap=True)

    def metadata(self, request, version, correlation, *, bootstrap=False):
        self.check_version(METADATA, version)
        topics = metadata_topics(self.peer, request, version)
        if bootstrap and topics and len(topics) == 1:
            self.topic = topics[0]
        host, port = self.peer.sock.getsockname()
        data = metadata_response(host.encode(), port, topics if topics is not None else [self.topic],
                                 version, self.partitions, self.leader_epoch)
        respond(self.peer, correlation, data, f"Kafka Metadata v{version}", compact_header=version >= 9)
        return topics

    def check_version(self, key, version):
        low, high = self.apis[key]
        self.peer.check("kafka.supported_version", low <= version <= high, f"API {key} v{version}")

    def request(self, *expected, metadata=True, eof_ok=False):
        while True:
            exchange = receive_request(self.peer, eof_ok=eof_ok)
            if exchange is None:
                return None
            key, request, version, correlation = exchange
            if key in expected:
                self.check_version(key, version)
                return key, request, version, correlation
            if key == API_VERSIONS:
                respond_api_versions(self.peer, request, version, correlation, self.apis)
            elif key == METADATA and metadata:
                self.metadata(request, version, correlation)
            else:
                self.peer.check("kafka.api_key", False, f"expected one of {expected}, got {key}")

    def init_producer_id(self, request, version, correlation):
        compact = version >= 2
        if compact:
            request.tags()
        transactional_id = request.string(compact=compact, nullable=True)
        timeout = request.number("!i")
        identity = (request.number("!q"), request.number("!h")) if version >= 3 else (-1, -1)
        if compact:
            request.tags()
        request.finish()
        self.peer.check("kafka.init_producer_id", transactional_id is None and timeout >= 0 and identity == (-1, -1))
        data = struct.pack("!ihqh", 0, 0, PRODUCER_ID, 0) + tags(compact)
        respond(self.peer, correlation, data, "Kafka InitProducerId", compact_header=compact)

    def produce(self, *, allow_init=False):
        while True:
            expected = (PRODUCE, INIT_PRODUCER_ID) if allow_init else (PRODUCE,)
            key, request, version, correlation = self.request(*expected)
            if key == PRODUCE:
                break
            self.init_producer_id(request, version, correlation)
            allow_init = False
        compact = version >= 9
        if compact:
            request.tags()
        tx_id = request.string(compact=compact, nullable=True)
        acks, timeout = struct.unpack("!hi", request.take(6))
        self.peer.check("kafka.produce_acknowledgements", tx_id is None and acks in (-1, 1) and timeout >= 0)
        self.peer.check("kafka.produce_single_topic", request.count(compact) == 1)
        self.peer.check("kafka.produce_topic", request.string(compact=compact) == self.topic)
        partitions = {}
        for _ in range(request.count(compact)):
            index = request.number("!i")
            self.peer.check("kafka.produce_partition", index in self.log and index not in partitions, str(index))
            partitions[index] = read_batches(self.peer, request.bytes_field(compact=compact))
            if compact:
                request.tags()
        if compact:
            request.tags()
            request.tags()
        request.finish()
        return partitions, version, correlation

    def produce_response(self, version, correlation, errors):
        compact = version >= 9
        data = length(1, compact) + string(self.topic, compact) + length(len(errors), compact)
        for index, error in errors.items():
            data += struct.pack("!ihqq", index, error, -1 if error else 0, -1)
            if version >= 5:
                data += struct.pack("!q", 0)
            if version >= 8:
                data += length(0, compact) + string(None, compact)
            data += tags(compact)
        data += tags(compact) + bytes(4) + tags(compact)
        respond(self.peer, correlation, data, "Kafka Produce", compact_header=compact)

    def fetch(self, request, version, correlation):
        replica, wait, minimum = struct.unpack("!iii", request.take(12))
        maximum = request.number("!i") if version >= 3 else 2**31 - 1
        isolation = request.number("!b") if version >= 4 else 0
        self.peer.check("kafka.fetch_consumer", replica == -1 and wait >= 0 and 0 <= minimum <= maximum
                        and isolation in (0, 1))
        if version >= 7:
            request.take(8)  # client session id and epoch; server uses full fetches
        response = bytearray(bytes(4) if version >= 1 else b"")
        if version >= 7:
            response.extend(bytes(6))  # error code and session ID
        topic_count = request.count()
        response.extend(struct.pack("!i", topic_count))
        served_records = False
        for _ in range(topic_count):
            topic, count = request.string(), request.count()
            self.peer.check("kafka.fetch_topic", topic == self.topic, repr(topic))
            response.extend(string(topic, False) + struct.pack("!i", count))
            for _ in range(count):
                index = request.number("!i")
                if version >= 9:
                    request.take(4)  # current leader epoch
                offset = request.number("!q")
                if version >= 5:
                    request.take(8)  # client log start offset
                size = request.number("!i")
                self.peer.check("kafka.fetch_partition", index in self.log and size > 0 and offset >= 0, str(index))
                high_watermark = 0
                batches = bytearray()
                for batch in self.log[index]:
                    base = high_watermark
                    high_watermark += len(batch.records)
                    if high_watermark > offset:
                        batches.extend(batch.at_offset(base))
                served_records |= bool(batches)
                response.extend(struct.pack("!ihq", index, 0, high_watermark))
                if version >= 4:
                    response.extend(struct.pack("!q", high_watermark))
                if version >= 5:
                    response.extend(bytes(8))  # log start offset
                if version >= 4:
                    response.extend(struct.pack("!i", -1))  # no aborted transactions
                if version >= 11:
                    response.extend(struct.pack("!i", -1))  # no preferred read replica
                response.extend(bytes_field(batches))
        if version >= 7:
            for _ in range(request.count()):
                request.string()
                request.take(4 * request.count())
        if version >= 11:
            request.string()  # rack ID
        request.finish()
        if self.peer.sockets is not None and not served_records:
            time.sleep(min(wait / 1000, 0.025))
        respond(self.peer, correlation, response, "Kafka Fetch")
        return served_records

    def fetch_and_sentinel(self, *, require_fetch):
        fetched = False
        while True:
            exchange = receive_request(self.peer, eof_ok=True)
            if exchange is None:
                self.peer.check("kafka.required_fetch", fetched or not require_fetch)
                self.peer.check("kafka.same_connection_sentinel", not require_fetch,
                                "expected topic Metadata after Fetch")
                return
            key, request, version, correlation = exchange
            self.peer.check("kafka.post_produce_api", key in (FETCH, METADATA), str(key))
            if key == FETCH:
                self.check_version(key, version)
                fetched |= self.fetch(request, version, correlation)
            elif self.metadata(request, version, correlation) == [self.topic] and (fetched or not require_fetch):
                self.peer.check("kafka.same_connection_sentinel", True, self.topic.decode())
                return


def produce_partial_partition_retry(peer):
    broker = Broker(peer, PRODUCER_APIS, partitions=2)
    broker.bootstrap()
    first, version, correlation = broker.produce(allow_init=True)
    peer.check("kafka.initial_partitions", set(first) == {0, 1}, repr(list(first)))
    broker.log[0] = first[0]
    broker.produce_response(version, correlation, {0: 0, 1: NOT_LEADER_FOR_PARTITION})
    broker.leader_epoch = 1
    retry, version, correlation = broker.produce()
    peer.check("kafka.retry_only_partition_1", set(retry) == {1}, repr(list(retry)))
    batches_match(peer, first[1], retry[1])
    broker.log[1] = retry[1]
    broker.produce_response(version, correlation, {1: 0})
    broker.fetch_and_sentinel(require_fetch=False)


def batches_match(peer, original, retry):
    peer.check("kafka.retry_identity_and_records", [(batch.identity, batch.records) for batch in original]
               == [(batch.identity, batch.records) for batch in retry])


def idempotent_ack_loss(peer):
    broker = Broker(peer, PRODUCER_APIS)
    _, request, version, correlation = broker.request(INIT_PRODUCER_ID)
    broker.init_producer_id(request, version, correlation)
    first, _, _ = broker.produce()
    peer.check("kafka.idempotent_produce_partition", set(first) == {0})
    batch, *following = first[0]
    peer.check("kafka.original_producer_sequence", not following and batch.identity == (PRODUCER_ID, 0, 0),
               repr(batch.identity))
    broker.log[0] = first[0]
    peer.reconnect()
    retry, version, correlation = broker.produce()
    peer.check("kafka.idempotent_retry_partition", set(retry) == {0})
    batches_match(peer, first[0], retry[0])
    broker.produce_response(version, correlation, {0: 0})
    broker.fetch_and_sentinel(require_fetch=False)


def ordered_records(peer, *, tombstones):
    broker = Broker(peer, PRODUCER_APIS)
    broker.bootstrap()
    partitions, version, correlation = broker.produce(allow_init=True)
    peer.check("kafka.ordered_headers_partition", set(partitions) == {0})
    batches = partitions[0]
    records = [record for batch in batches for record in batch.records]
    peer.check("kafka.produced_headers", any(record.headers for record in records))
    if tombstones:
        peer.check("kafka.produced_tombstone", any(record.value is None for record in records))
    broker.log[0] = batches
    broker.produce_response(version, correlation, {0: 0})
    broker.fetch_and_sentinel(require_fetch=True)


def ordered_headers_wire(peer):
    ordered_records(peer, tombstones=True)


def ordered_headers(peer):
    ordered_records(peer, tombstones=False)


class ConsumerGroup:
    def __init__(self, broker):
        self.broker = broker
        self.peer = broker.peer
        self.group_id = None
        self.instance_id = None
        self.generation = GENERATION

    def find_coordinator(self, exchange=None):
        _, request, version, correlation = exchange or self.broker.request(FIND_COORDINATOR)
        compact = version >= 3
        if compact:
            request.tags()
        self.group_id = request.string(compact=compact)
        key_type = request.number("!B") if version else 0
        if compact:
            request.tags()
        request.finish()
        self.peer.check("kafka.coordinator_group", self.group_id and key_type == 0)
        host, port = self.peer.sock.getsockname()
        prefix = bytes(6) + string(None, compact) if version else bytes(2)
        data = prefix + struct.pack("!i", BROKER_ID) + string(host.encode(), compact)
        data += struct.pack("!i", port) + tags(compact)
        respond(self.peer, correlation, data, "Kafka FindCoordinator", compact_header=compact)

    def join(self, exchange=None):
        _, request, version, correlation = exchange or self.broker.request(JOIN_GROUP)
        self.peer.check("kafka.join_group_id", request.string() == self.group_id)
        timeout = request.number("!i")
        rebalance_timeout = request.number("!i") if version >= 1 else timeout
        member_id = request.string()
        if version >= 5:
            self.instance_id = request.string(nullable=True)
        protocol_type = request.string()
        protocols = [(request.string(), request.bytes_field()) for _ in range(request.count())]
        request.finish()
        self.peer.check("kafka.join_group", timeout > 0 and rebalance_timeout > 0 and member_id in (b"", MEMBER_ID)
                        and protocol_type == b"consumer" and bool(protocols))
        protocol, metadata = protocols[0]
        data = bytes(4) if version >= 2 else b""
        data += struct.pack("!hi", 0, self.generation) + string(protocol, False)
        data += string(MEMBER_ID, False) * 2 + struct.pack("!i", 1) + string(MEMBER_ID, False)
        if version >= 5:
            data += string(self.instance_id, False)
        respond(self.peer, correlation, data + bytes_field(metadata), "Kafka JoinGroup")

    def identity(self, request, *, static):
        group_id = request.string()
        generation = request.number("!i")
        member_id = request.string()
        instance = request.string(nullable=True) if static else None
        self.peer.check("kafka.group_identity", (group_id, generation, member_id)
                        == (self.group_id, self.generation, MEMBER_ID) and (not static or instance == self.instance_id))

    def sync(self, exchange=None):
        _, request, version, correlation = exchange or self.broker.request(SYNC_GROUP)
        self.identity(request, static=version >= 3)
        assignments = [(request.string(), request.bytes_field()) for _ in range(request.count())]
        request.finish()
        self.peer.check("kafka.sync_assignments", not assignments or [member for member, _ in assignments] == [MEMBER_ID])
        partitions = list(range(self.broker.partitions))
        assignment = (struct.pack("!hi", 0, 1) + string(self.broker.topic, False)
                      + struct.pack("!i", len(partitions))
                      + b"".join(struct.pack("!i", index) for index in partitions) + struct.pack("!i", -1))
        if assignments:
            sent = Request(assignments[0][1])
            sent.number("!h")
            self.peer.check("kafka.sync_assignment_topic", sent.count() == 1 and sent.string() == self.broker.topic)
            self.peer.check("kafka.sync_assignment_partition", sorted(sent.number("!i") for _ in range(sent.count()))
                            == partitions)
            sent.bytes_field(nullable=True)
            sent.finish()
            assignment = assignments[0][1]
        prefix = bytes(6) if version else bytes(2)
        respond(self.peer, correlation, prefix + bytes_field(assignment), "Kafka SyncGroup")

    def offset_commit(self, request, version, correlation, error):
        self.identity(request, static=version >= 7)
        if 2 <= version <= 4:
            request.take(8)  # retention time
        self.peer.check("kafka.commit_single_topic", request.count() == 1)
        self.peer.check("kafka.commit_topic", request.string() == self.broker.topic)
        self.peer.check("kafka.commit_single_partition", request.count() == 1)
        index, offset = struct.unpack("!iq", request.take(12))
        self.peer.check("kafka.commit_partition", index == 0 and offset >= 0)
        if version == 1:
            request.take(8)  # commit timestamp
        if version >= 6:
            request.take(4)  # committed leader epoch
        request.string(nullable=True)
        request.finish()
        prefix = bytes(4) if version >= 3 else b""
        data = prefix + struct.pack("!i", 1) + string(self.broker.topic, False) + struct.pack("!iih", 1, index, error)
        respond(self.peer, correlation, data, "Kafka OffsetCommit")
        return offset

    def leave(self, exchange=None):
        _, request, version, correlation = exchange or self.broker.request(LEAVE_GROUP, metadata=False)
        self.peer.check("kafka.leave_group_identity", (request.string(), request.string()) == (self.group_id, MEMBER_ID))
        request.finish()
        respond(self.peer, correlation, bytes(6) if version else bytes(2), "Kafka LeaveGroup")

    def run(self, *, recover=False):
        self.find_coordinator()
        self.join()
        self.sync()
        self.broker.log[0] = [fixture_batch([
            Record(b"key", value, ((b"source", b"tck"),)) for value in (b"first", b"second", b"third")
        ])]
        fetched = False
        while True:
            key, request, version, correlation = self.broker.request(OFFSET_COMMIT, FETCH, HEARTBEAT)
            if key == OFFSET_COMMIT:
                self.peer.check("kafka.commit_after_fetch", fetched)
                offset = self.offset_commit(request, version, correlation, ILLEGAL_GENERATION if recover else 0)
                self.peer.check("kafka.commit_next_offset", offset == 3, str(offset))
                break
            if key == FETCH:
                fetched |= self.broker.fetch(request, version, correlation)
            else:
                self.identity(request, static=version >= 3)
                request.finish()
                respond(self.peer, correlation, bytes(6) if version else bytes(2), "Kafka Heartbeat")
        if not recover:
            self.broker.fetch_and_sentinel(require_fetch=False)
            return
        self.generation += 1
        self.join()
        self.sync()
        _, request, version, correlation = self.broker.request(OFFSET_COMMIT)
        retried = self.offset_commit(request, version, correlation, 0)
        self.peer.check("kafka.retry_same_offset", retried == offset, str(retried))
        _, request, version, correlation = self.broker.request(METADATA)
        topics = self.broker.metadata(request, version, correlation)
        self.peer.check("kafka.same_connection_sentinel", topics == [self.broker.topic])
        self.leave()
        self.peer.expect_disconnect("kafka.closed_after_leave")


def rebalance_illegal_generation(peer):
    ConsumerGroup(Broker(peer, GROUP_APIS)).run(recover=True)


def rebalance_offset_commit(peer):
    ConsumerGroup(Broker(peer, GROUP_APIS)).run()


GO_GROUP_APIS = GROUP_APIS | {LIST_OFFSETS: (4, 4), OFFSET_FETCH: (5, 5)}


class GoBroker(Broker):
    """franz-go separates bootstrap, data, and coordinator sockets."""

    def bootstrap(self):
        super().bootstrap()
        self.probe_socket = self.peer.sock

    def list_offsets(self, request, correlation):
        replica, isolation = struct.unpack("!ib", request.take(5))
        self.peer.check("kafka.offset_consumer", replica == -1 and isolation in (0, 1))
        self.peer.check("kafka.offset_topic", request.count() == 1 and request.string() == self.topic)
        data = bytearray(bytes(4) + struct.pack("!i", 1) + string(self.topic, False))
        count = request.count()
        data.extend(struct.pack("!i", count))
        for _ in range(count):
            index, _, timestamp = struct.unpack("!iiq", request.take(16))
            self.peer.check("kafka.offset_partition", index in self.log and timestamp in (-2, -1))
            offset = sum(len(batch.records) for batch in self.log[index]) if timestamp == -1 else 0
            epoch = self.leader_epoch if index == 1 else 0
            data.extend(struct.pack("!ihqqi", index, 0, -1, offset, epoch))
        request.finish()
        respond(self.peer, correlation, data, "Kafka ListOffsets")

    def run_group(self, *, commit=False, recover=False):
        group = ConsumerGroup(self)
        fetched = committed = rejected = synced = left = sentinel = False
        events = (FIND_COORDINATOR, JOIN_GROUP, SYNC_GROUP, OFFSET_FETCH, LIST_OFFSETS,
                  FETCH, HEARTBEAT, OFFSET_COMMIT, METADATA, LEAVE_GROUP)
        while exchange := self.request(*events, eof_ok=left):
            key, request, version, correlation = exchange
            if key == FIND_COORDINATOR:
                group.find_coordinator(exchange)
            elif key == JOIN_GROUP:
                if rejected:
                    self.peer.check("kafka.group_rejoins_once", group.generation == GENERATION)
                    group.generation += 1
                group.join(exchange)
                synced = False
            elif key == SYNC_GROUP:
                group.sync(exchange)
                synced = True
            elif key == OFFSET_FETCH:
                self.peer.check("kafka.offset_fetch_group", synced and request.string() == group.group_id)
                self.peer.check("kafka.offset_fetch_topic", request.count() == 1 and request.string() == self.topic)
                partitions = [request.number("!i") for _ in range(request.count())]
                self.peer.check("kafka.offset_fetch_partitions", sorted(partitions) == list(self.log))
                request.finish()
                data = (bytes(4) + struct.pack("!i", 1) + string(self.topic, False)
                        + struct.pack("!i", len(partitions)))
                for index in partitions:
                    data += struct.pack("!iqihh", index, 3 if committed else -1, -1, -1, 0)
                respond(self.peer, correlation, data + bytes(2), "Kafka OffsetFetch")
            elif key == LIST_OFFSETS:
                self.list_offsets(request, correlation)
            elif key == FETCH:
                try:
                    fetched |= self.fetch(request, version, correlation)
                except (BrokenPipeError, ConnectionResetError):
                    # franz-go can cancel its background poll during Close.
                    if not sentinel:
                        raise
                    self.peer.close_request_socket()
            elif key == HEARTBEAT:
                group.identity(request, static=version >= 3)
                request.finish()
                respond(self.peer, correlation, bytes(6) if version else bytes(2), "Kafka Heartbeat")
            elif key == OFFSET_COMMIT:
                self.peer.check("kafka.commit_after_fetch", fetched and commit and not committed and synced)
                if rejected:
                    self.peer.check("kafka.retry_with_new_generation", group.generation > GENERATION)
                error = ILLEGAL_GENERATION if recover and not rejected else 0
                offset = group.offset_commit(request, version, correlation, error)
                self.peer.check("kafka.commit_next_offset", offset == 3, str(offset))
                committed, rejected = error == 0, rejected or bool(error)
            elif key == METADATA:
                topics = self.metadata(request, version, correlation)
                if self.peer.sock is self.probe_socket and topics == [self.topic] and fetched and (not commit or committed):
                    self.peer.check("kafka.same_connection_sentinel", True, self.topic.decode())
                    sentinel = True
            elif key == LEAVE_GROUP:
                self.peer.check("kafka.leave_after_sentinel", sentinel)
                group.leave(exchange)
                left = True
        self.peer.check("kafka.group_closed_after_sentinel", left and sentinel and (not recover or rejected))


def go_producer(peer, *, fault=None, tombstones=False):
    partial = fault == "partial"
    broker = GoBroker(peer, PRODUCER_APIS | GO_GROUP_APIS, partitions=2 if partial else 1)
    broker.bootstrap()
    first, version, correlation = broker.produce(allow_init=True)
    peer.check("kafka.initial_partitions", sorted(first) == list(broker.log), repr(list(first)))
    broker.log[0] = first[0]
    if fault == "ack_loss":
        batch, *remaining = first[0]
        peer.check("kafka.original_producer_sequence", not remaining and batch.identity == (PRODUCER_ID, 0, 0))
        original_socket = peer.sock
        peer.close_request_socket()
        peer.trace.frame("event", "TCP dropped before response", b"")
        retry, version, correlation = broker.produce()
        peer.check("kafka.ack_loss_reconnect", peer.sock is not original_socket)
        peer.check("kafka.idempotent_retry_partition", list(retry) == [0])
        batches_match(peer, first[0], retry[0])
        broker.produce_response(version, correlation, {0: 0})
    elif partial:
        broker.produce_response(version, correlation, {0: 0, 1: NOT_LEADER_FOR_PARTITION})
        broker.leader_epoch = 1
        retry, version, correlation = broker.produce()
        peer.check("kafka.retry_only_partition_1", list(retry) == [1])
        batches_match(peer, first[1], retry[1])
        broker.log[1] = retry[1]
        broker.produce_response(version, correlation, {1: 0})
    else:
        records = [record for batch in first[0] for record in batch.records]
        peer.check("kafka.produced_headers", any(record.headers for record in records))
        if tombstones:
            peer.check("kafka.produced_tombstone", any(record.value is None for record in records))
        broker.produce_response(version, correlation, {0: 0})
    broker.run_group()


def go_ack_loss(peer):
    go_producer(peer, fault="ack_loss")


def go_partial_retry(peer):
    go_producer(peer, fault="partial")


def go_ordered_tombstones(peer):
    go_producer(peer, tombstones=True)


def go_group(peer, *, recover=False):
    broker = GoBroker(peer, GO_GROUP_APIS)
    broker.bootstrap()
    broker.log[0] = [fixture_batch([
        Record(b"key", value, ((b"source", b"tck"),)) for value in (b"first", b"second", b"third")
    ])]
    broker.run_group(commit=True, recover=recover)


def go_group_recovery(peer):
    go_group(peer, recover=True)


TWINS = (
    Twin("kafka.api_versions_and_metadata", "Kafka ApiVersions and single-broker Metadata over one socket", api_versions_and_metadata),
    Twin("kafka.idempotent_duplicate_suppression", "Lost produce acknowledgement and explicit replay of the same producer sequence",
         idempotent_ack_loss, reconnect=True, go_script=go_ack_loss),
    Twin("kafka.ordered_headers", "Ordered produce and fetch with header bytes", ordered_headers, go_script=go_producer),
    Twin("kafka.rebalance_offset_commit", "Consumer reassignment and offset commit", rebalance_offset_commit, go_script=go_group),
    Twin("kafka.produce_partial_partition_retry", "Retry only partition 1 after its NotLeaderForPartition response",
         produce_partial_partition_retry, go_script=go_partial_retry),
    Twin("kafka.idempotent_ack_loss", "Replay the same producer ID, epoch, sequence, and records on reconnect",
         idempotent_ack_loss, reconnect=True, go_script=go_ack_loss),
    Twin("kafka.rebalance_illegal_generation", "Rejoin after IllegalGeneration and retry the offset commit on the renewed generation",
         rebalance_illegal_generation, go_script=go_group_recovery),
    Twin("kafka.ordered_headers_wire", "Produce and fetch ordered headers and a null-value tombstone",
         ordered_headers_wire, go_script=go_ordered_tombstones),
)
