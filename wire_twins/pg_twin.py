"""PostgreSQL v3 scripted startup, SCRAM, queries, and recovery."""

import base64
import hashlib
import hmac
import re
import struct

from . import Twin

SENTINEL_SQL = b"SELECT 'keel_sync_ok' AS sentinel"
SALT = b"keel-tck-scram-salt"
ITERATIONS = 4096
INT8 = 20
TEXT = 25


class Message:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, count):
        end = self.offset + count
        if count < 0 or end > len(self.data):
            raise ValueError("invalid PostgreSQL field length")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, fmt):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def string(self):
        end = self.data.find(b"\0", self.offset)
        if end < 0:
            raise ValueError("missing PostgreSQL string terminator")
        return self.take(end - self.offset + 1)[:-1]

    def finish(self):
        if self.offset != len(self.data):
            raise ValueError("trailing PostgreSQL message bytes")


def send(peer, tag, data=b"", name=None):
    peer.send(tag + struct.pack("!I", len(data) + 4) + data, name or f"PG {tag.decode()}")


def receive(peer, expected=None):
    tag, length = struct.unpack("!cI", peer.read_exact(5, "PG frontend header"))
    peer.check("pg.message_length", 4 <= length <= 1024 * 1024, str(length))
    if expected is not None:
        peer.check("pg.message_tag", tag == expected, f"expected {expected!r}, got {tag!r}")
    return tag, peer.read_exact(length - 4, f"PG {tag!r} payload")


def startup(peer):
    while True:
        length, code = struct.unpack("!II", peer.read_exact(8, "PG startup header"))
        if length == 8 and code in (80877103, 80877104):
            peer.send(b"N", "PG no TLS/GSS upgrade")
            continue
        peer.check("pg.startup_version", code == 196608 and 9 <= length <= 65536)
        break
    fields = Message(peer.read_exact(length - 8, "PG startup parameters"))
    params = {}
    while key := fields.string():
        peer.check("pg.unique_startup_key", key not in params, repr(key))
        params[key] = fields.string()
    fields.finish()
    peer.check("pg.startup_user", params.get(b"user") == b"tck", repr(params.get(b"user")))


def auth(peer, code, data=b""):
    send(peer, b"R", struct.pack("!I", code) + data, f"PG authentication {code}")


def ready(peer, status=b"I"):
    send(peer, b"Z", status, f"PG ReadyForQuery {status.decode()}")


def startup_ok(peer):
    auth(peer, 0)
    for key, value in (
        (b"server_version", b"16.0"),
        (b"server_encoding", b"UTF8"),
        (b"client_encoding", b"UTF8"),
        (b"DateStyle", b"ISO, MDY"),
        (b"integer_datetimes", b"on"),
        (b"standard_conforming_strings", b"on"),
        (b"TimeZone", b"UTC"),
    ):
        send(peer, b"S", key + b"\0" + value + b"\0", "PG ParameterStatus")
    send(peer, b"K", struct.pack("!II", 1234, 5678), "PG BackendKeyData")
    ready(peer)


def scram(peer, *, bad_signature=False):
    auth(peer, 10, b"SCRAM-SHA-256\0\0")
    _, data = receive(peer, b"p")
    initial = Message(data)
    mechanism = initial.string()
    first = initial.take(initial.number("!i"))
    initial.finish()
    peer.check("pg.scram_mechanism", mechanism == b"SCRAM-SHA-256")
    match = re.fullmatch(rb"([ny],,)(n=(?:tck)?,r=([!-+\x2d-~]+))", first)
    peer.check("pg.scram_client_first", match is not None, repr(first))
    gs2_header, first_bare, nonce = match.groups()
    nonce += b"keel-tck-server"
    challenge = b"r=%s,s=%s,i=%d" % (nonce, base64.b64encode(SALT), ITERATIONS)
    auth(peer, 11, challenge)

    _, final = receive(peer, b"p")
    final_without_proof, sep, proof = final.partition(b",p=")
    expected = b"c=%s,r=%s" % (base64.b64encode(gs2_header), nonce)
    peer.check("pg.scram_channel_binding_and_nonce", bool(sep) and final_without_proof == expected)
    transcript = b",".join((first_bare, challenge, final_without_proof))
    salted = hashlib.pbkdf2_hmac("sha256", b"tck", SALT, ITERATIONS)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    stored_key = hashlib.sha256(client_key).digest()
    client_signature = hmac.digest(stored_key, transcript, "sha256")
    expected_proof = bytes(a ^ b for a, b in zip(client_key, client_signature, strict=True))
    peer.check("pg.scram_client_proof", hmac.compare_digest(proof, base64.b64encode(expected_proof)))
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    signature = hmac.digest(server_key, transcript, "sha256")
    if bad_signature:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    auth(peer, 12, b"v=" + base64.b64encode(signature))


def sql_string(data):
    message = Message(data)
    sql = message.string()
    message.finish()
    return sql


def query(peer, expected=None):
    _, data = receive(peer, b"Q")
    sql = sql_string(data)
    peer.check("pg.simple_query", bool(sql) and (expected is None or sql == expected), repr(sql))
    return sql


def complete(peer, command):
    send(peer, b"C", command + b"\0", "PG CommandComplete")


def description(peer, columns, formats=()):
    formats = formats or (0,) * len(columns)
    data = bytearray(struct.pack("!H", len(columns)))
    for (name, oid), fmt in zip(columns, formats, strict=True):
        data.extend(name + b"\0")
        data.extend(struct.pack("!IhIhih", 0, 0, oid, 8 if oid == INT8 else -1, -1, fmt))
    send(peer, b"T", data, "PG RowDescription")


def data_row(peer, values):
    data = bytearray(struct.pack("!H", len(values)))
    for value in values:
        data.extend(struct.pack("!i", -1 if value is None else len(value)))
        if value is not None:
            data.extend(value)
    send(peer, b"D", data, "PG DataRow")


def duplicate_key(peer):
    send(
        peer, b"E", b"SERROR\0VERROR\0C23505\0Mduplicate key value violates unique constraint\0\0",
        "PG ErrorResponse 23505",
    )


def parse(peer, data):
    message = Message(data)
    name, sql = message.string(), message.string()
    count = message.number("!H")
    types = tuple(message.number("!I") for _ in range(count))
    message.finish()
    peer.check("pg.parse_sql", bool(sql) and sql != SENTINEL_SQL, repr(sql))
    return name, sql, types


def bind(peer, data, statement, columns):
    message = Message(data)
    portal, name = message.string(), message.string()
    count = message.number("!H")
    parameter_formats = [message.number("!H") for _ in range(count)]
    count = message.number("!H")
    values = []
    for _ in range(count):
        length = message.number("!i")
        values.append(None if length == -1 else message.take(length))
    count = message.number("!H")
    formats = tuple(message.number("!H") for _ in range(count))
    message.finish()
    peer.check("pg.bind_statement", name == statement, repr(name))
    peer.check("pg.bind_parameter_formats", len(parameter_formats) in (0, 1, len(values)) and not any(parameter_formats))
    peer.check("pg.bind_result_formats", count in (0, 1, len(columns)) and all(code in (0, 1) for code in formats))
    return portal, values, formats * len(columns) if count == 1 else formats


def extended(peer, columns=(), *, error_status=None, first=None):
    """Run one extended operation, including a separate prepare/describe exchange."""
    statement = portal = None
    formats = ()
    values = None
    executed = False
    since_sync = set()
    while True:
        tag, data = first if first is not None else receive(peer)
        first = None
        if tag in (b"P", b"B", b"E"):
            peer.check("pg.extended_message_order", tag not in since_sync and not executed, repr(tag))
            since_sync.add(tag)

        if tag == b"P":
            statement, sql, types = parse(peer, data)
            parameters = max(map(int, re.findall(rb"\$([1-9][0-9]*)", sql)), default=0)
            peer.check("pg.parameter_count", parameters <= 65535)
            types = tuple(oid or TEXT for oid in types) or (TEXT,) * parameters
            send(peer, b"1", name="PG ParseComplete")
        elif tag == b"B":
            peer.check("pg.bind_after_parse", statement is not None)
            portal, values, formats = bind(peer, data, statement, columns)
            peer.check("pg.bind_parameter_count", len(values) == len(types))
            send(peer, b"2", name="PG BindComplete")
        elif tag == b"D":
            peer.check("pg.describe_before_execute", not executed)
            if statement is not None and data == b"S" + statement + b"\0":
                send(peer, b"t", struct.pack("!H", len(types)) + b"".join(
                    struct.pack("!I", oid) for oid in types
                ), "PG ParameterDescription")
                row_formats = ()
            else:
                peer.check("pg.describe_portal", portal is not None and data == b"P" + portal + b"\0")
                row_formats = formats
            if columns:
                description(peer, columns, row_formats)
            else:
                send(peer, b"n", name="PG NoData")
        elif tag == b"E":
            peer.check("pg.execute_portal", portal is not None and data == portal + b"\0\0\0\0\0")
            executed = True
            if error_status is not None:
                duplicate_key(peer)
            else:
                peer.check("pg.extended_result_values", len(values) == len(columns))
                data_row(peer, values)
                complete(peer, b"SELECT 1")
        elif tag == b"S":
            peer.check("pg.sync", not data and statement is not None)
            status = error_status if executed else b"T" if error_status == b"E" else b"I"
            ready(peer, status or b"I")
            if executed:
                return
            since_sync.clear()
        elif tag == b"H":
            peer.check("pg.flush", not data)
        else:
            peer.check("pg.extended_tag", False, repr(tag))


def sentinel(peer):
    query(peer, SENTINEL_SQL)
    description(peer, [(b"sentinel", TEXT)])
    data_row(peer, [b"keel_sync_ok"])
    complete(peer, b"SELECT 1")
    ready(peer)
    peer.check("pg.same_connection_sentinel", True, SENTINEL_SQL.decode())


def scram_auth_and_query(peer):
    startup(peer)
    scram(peer)
    startup_ok(peer)

    sql = query(peer)
    peer.check("pg.select_query", sql.upper().startswith(b"SELECT "), repr(sql))
    description(peer, [(b"id", INT8), (b"name", TEXT)])
    data_row(peer, [b"7", "Keel 猫".encode()])
    data_row(peer, [b"-9223372036854775808", None])
    complete(peer, b"SELECT 2")
    ready(peer)
    extended(peer, [(b"value", TEXT), (b"optional", TEXT)])
    sentinel(peer)


def scram_bad_server_sig(peer):
    startup(peer)
    scram(peer, bad_signature=True)
    peer.expect_disconnect("pg.closed_without_query_after_bad_signature")


def extended_error_recovery(peer):
    startup(peer)
    startup_ok(peer)
    extended(peer, error_status=b"I")
    sentinel(peer)


def tx_failed_rollback_recovery(peer):
    startup(peer)
    startup_ok(peer)
    query(peer, b"BEGIN")
    complete(peer, b"BEGIN")
    ready(peer, b"T")

    tag, data = receive(peer)
    if tag == b"Q":
        sql = sql_string(data)
        peer.check("pg.failing_query", bool(sql) and sql != b"ROLLBACK", repr(sql))
        duplicate_key(peer)
        ready(peer, b"E")
    else:
        extended(peer, error_status=b"E", first=(tag, data))

    query(peer, b"ROLLBACK")
    complete(peer, b"ROLLBACK")
    ready(peer)
    sentinel(peer)


def frame_limit_reject(peer):
    startup(peer)
    startup_ok(peer)
    query(peer)
    description(peer, [(f"c{i}".encode(), TEXT) for i in range(4097)])
    peer.expect_disconnect("pg.closed_after_4097_column_description")


TWINS = (
    Twin("pg.scram_auth_and_query", "Verified SCRAM-SHA-256, simple and extended rows, and sentinel", scram_auth_and_query),
    Twin("pg.scram_bad_server_sig", "Verified SCRAM proof followed by a corrupted server signature", scram_bad_server_sig),
    Twin("pg.extended_error_recovery", "Extended query SQLSTATE 23505, Sync, and same-socket sentinel", extended_error_recovery),
    Twin("pg.tx_failed_rollback_recovery", "Transaction enters failed state, rolls back, and serves sentinel", tx_failed_rollback_recovery),
    Twin("pg.frame_limit_reject", "RowDescription with 4097 columns", frame_limit_reject, supports_go_oracle=False),
)
