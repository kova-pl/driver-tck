"""MySQL v10 login, transaction, and resultset scripts."""

import hashlib
import hmac
import re
import struct

from . import Twin

MAX_PACKET = 0xFFFFFF
NATIVE = b"mysql_native_password"
CLEAR = b"mysql_clear_password"
CACHING_SHA2 = b"caching_sha2_password"
CHALLENGE = b"tck-seedabcdefghijkl"
SENTINEL_SQL = b"SELECT 'keel_sync_ok' AS sentinel"

CONNECT_WITH_DB = 1 << 3
PROTOCOL_41 = 1 << 9
SECURE_CONNECTION = 1 << 15
MULTI_STATEMENTS = 1 << 16
MULTI_RESULTS = 1 << 17
PLUGIN_AUTH = 1 << 19
LENENC_AUTH = 1 << 21
CAPABILITIES = 1 | CONNECT_WITH_DB | PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH | LENENC_AUTH

OK = b"\x00\x00\x00\x02\x00\x00\x00"
EOF_PACKET = b"\xfe\x00\x00\x02\x00"
SERVER_MORE_RESULTS_EXISTS = 0x0008
DUPLICATE_KEY = b"\xff" + struct.pack("<H", 1062) + b"#23000Duplicate entry '1' for key 'PRIMARY'"
STRING_TYPES = (15, 249, 250, 251, 252, 253, 254)
SELECT_LITERAL = re.compile(rb"\s*SELECT\s+([+-]?\d+|'(?:[^']|'')*')(?:\s+AS\s+([A-Za-z_]\w*))?\s*", re.IGNORECASE)


def receive_message(peer, sequence):
    parts = []
    while True:
        header = peer.read_exact(4, "MySQL packet header")
        size = int.from_bytes(header[:3], "little")
        peer.check("mysql.packet_sequence", header[3] == sequence, f"expected {sequence}, got {header[3]}")
        sequence = (sequence + 1) % 256
        parts.append(peer.read_exact(size, "MySQL packet payload"))
        if size < MAX_PACKET:
            return b"".join(parts), sequence
        peer.check("mysql.message_limit", len(parts) < 3)


def send_message(peer, data, sequence, name):
    data = memoryview(data)
    while True:
        part, data = data[:MAX_PACKET], data[MAX_PACKET:]
        length = len(part)
        header = length.to_bytes(3, "little") + bytes([sequence])
        peer.send(header, f"MySQL {name} packet header")
        if part:
            peer.send(part, f"MySQL {name} packet payload", bulk=length >= 65536)
        sequence = (sequence + 1) % 256
        if length < MAX_PACKET:
            return sequence


def lenenc(number):
    if number < 251:
        return bytes([number])
    if number < 1 << 16:
        return b"\xfc" + number.to_bytes(2, "little")
    return b"\xfd" + number.to_bytes(3, "little")


def length_field(data):
    if not data:
        raise ValueError("missing MySQL length")
    width = {252: 2, 253: 3, 254: 8}.get(data[0], 0)
    if (not width and data[0] >= 251) or len(data) <= width:
        raise ValueError("invalid MySQL length-encoded integer")
    return (int.from_bytes(data[1:1 + width], "little") if width else data[0],
            data[1 + width:])


def nul_field(data):
    value, separator, rest = data.partition(b"\0")
    if not separator:
        raise ValueError("unterminated MySQL string")
    return value, rest


def native_password():
    first = hashlib.sha1(b"tck").digest()
    second = hashlib.sha1(first).digest()
    challenge_hash = hashlib.sha1(CHALLENGE + second).digest()
    return bytes(a ^ b for a, b in zip(first, challenge_hash, strict=True))


def caching_sha2_password():
    first = hashlib.sha256(b"tck").digest()
    second = hashlib.sha256(first).digest()
    challenge_hash = hashlib.sha256(second + CHALLENGE).digest()
    return bytes(a ^ b for a, b in zip(first, challenge_hash, strict=True))


def login(peer, *, auth_plugin=NATIVE, capabilities=CAPABILITIES):
    greeting = (
        b"\x0a8.0.36-keel-tck\0" + struct.pack("<I", 1) + CHALLENGE[:8] + b"\0"
        + struct.pack("<HBHHB", capabilities & 0xFFFF, 45, 2, capabilities >> 16, 21)
        + bytes(10) + CHALLENGE[8:] + b"\0" + auth_plugin + b"\0"
    )
    send_message(peer, greeting, 0, "handshake v10")
    response, sequence = receive_message(peer, 1)
    peer.check("mysql.handshake_response_size", len(response) >= 32)
    flags = struct.unpack_from("<I", response)[0]
    peer.check("mysql.protocol_41", flags & PROTOCOL_41)
    peer.check("mysql.login_reserved_bytes", response[9:32] == bytes(23))
    user, rest = nul_field(response[32:])
    peer.check("mysql.login_user", user == b"tck", repr(user))

    if flags & (LENENC_AUTH | SECURE_CONNECTION):
        if flags & LENENC_AUTH:
            size, rest = length_field(rest)
        else:
            peer.check("mysql.auth_length", bool(rest))
            size, rest = rest[0], rest[1:]
        peer.check("mysql.auth_payload_size", size <= len(rest))
        password, rest = rest[:size], rest[size:]
    else:
        password, rest = nul_field(rest)

    if flags & CONNECT_WITH_DB:
        database, rest = nul_field(rest)
        peer.check("mysql.login_database", database == b"tck", repr(database))
    plugin = NATIVE
    if flags & PLUGIN_AUTH:
        plugin, rest = nul_field(rest)
    peer.check("mysql.login_consumed", not rest, repr(rest))
    allowed = (CACHING_SHA2,) if auth_plugin == CACHING_SHA2 else (NATIVE, CLEAR)
    peer.check("mysql.auth_plugin", plugin in allowed, repr(plugin))
    if plugin == CACHING_SHA2:
        expected = caching_sha2_password()
    elif plugin == NATIVE:
        expected = native_password()
    else:
        expected = b"tck\0"
    peer.check("mysql.password", hmac.compare_digest(password, expected))
    if plugin == CACHING_SHA2:
        sequence = send_message(peer, b"\x01\x03", sequence, "caching SHA-2 fast authentication")
    send_message(peer, OK, sequence, "login OK")


def query(peer, expected=None):
    message, sequence = receive_message(peer, 0)
    sql = message[1:]
    peer.check(
        "mysql.com_query",
        message.startswith(b"\x03") and bool(sql) and (expected is None or sql == expected),
        repr(sql[:128]),
    )
    return sql, sequence


def column(name, field_type, length, charset=45, flags=0):
    strings = (b"def", b"", b"", b"", name, b"")
    return b"".join(lenenc(len(value)) + value for value in strings) + struct.pack(
        "<BHIBHBH", 12, charset, length, field_type, flags, 0, 0,
    )


def resultset(peer, sequence, columns, rows, *, more=False, binary=False):
    sequence = send_message(peer, lenenc(len(columns)), sequence, "column count")
    for definition in columns:
        sequence = send_message(peer, definition, sequence, "column definition")
    sequence = send_message(peer, EOF_PACKET, sequence, "column EOF")
    for value in rows:
        row = value if binary else lenenc(len(value)) + value
        sequence = send_message(peer, row, sequence, "binary row" if binary else "text row")
    eof = struct.pack("<BHH", 0xFE, 0, 2 | SERVER_MORE_RESULTS_EXISTS) if more else EOF_PACKET
    return send_message(peer, eof, sequence, "rows EOF")


def sentinel(peer):
    _, sequence = query(peer, SENTINEL_SQL)
    resultset(peer, sequence, [column(b"sentinel", 253, 12)], [b"keel_sync_ok"])
    peer.check("mysql.same_connection_sentinel", True, SENTINEL_SQL.decode())


def handshake_and_query(peer):
    peer.response_step = 0
    login(peer)
    select_one_and_sentinel(peer)


def select_one_and_sentinel(peer):
    peer.response_step = 1
    sql, sequence = query(peer)
    peer.check("mysql.select_query", sql.upper().startswith(b"SELECT "), repr(sql[:128]))
    resultset(peer, sequence, [column(b"n", 3, 11)], [b"1"])
    peer.response_step = 2
    sentinel(peer)


def packet_16mb_boundary(peer):
    login(peer)
    _, sequence = query(peer)
    # Both fields have four length-prefix bytes. The first logical row lands
    # exactly on the packet boundary. The second needs a one-byte continuation.
    rows = (byte * (MAX_PACKET - 4 + extra) for extra, byte in enumerate((b"a", b"b")))
    resultset(peer, sequence, [column(b"payload", 251, MAX_PACKET)], rows)
    sentinel(peer)


def prepare(peer, sql, statement_id, params, columns, *, first=None):
    message, sequence = receive_message(peer, 0) if first is None else first
    valid_sql = (message[1:].upper().startswith(b"SELECT ") and message.count(b"?") == len(params)
                 if sql is None else message[1:] == sql)
    peer.check("mysql.com_stmt_prepare", message.startswith(b"\x16") and valid_sql, repr(message))
    header = struct.pack("<BIHHBH", 0, statement_id, len(columns), len(params), 0, 0)
    sequence = send_message(peer, header, sequence, "prepare OK")
    for definitions in (params, columns):
        for definition in definitions:
            sequence = send_message(peer, definition, sequence, "prepare definition")
        if definitions:
            sequence = send_message(peer, EOF_PACKET, sequence, "prepare EOF")


def execute(peer, statement_id, null_bitmap):
    message, sequence = receive_message(peer, 0)
    prefix = struct.pack("<BIBIBB", 0x17, statement_id, 0, 1, null_bitmap, 1)
    peer.check("mysql.com_stmt_execute", message.startswith(prefix), repr(message[:len(prefix)]))
    return message[len(prefix):], sequence


def close_statement(peer, statement_id):
    message, _ = receive_message(peer, 0)
    peer.check("mysql.com_stmt_close", message == struct.pack("<BI", 0x19, statement_id))


def duplicate_key_recovery(peer):
    login(peer)
    message, sequence = receive_message(peer, 0)
    prepared = message.startswith(b"\x16")
    if prepared:
        prepare(peer, b"INSERT INTO tck_keys VALUES (?)", 1, [column(b"?", 8, 20)], [], first=(message, sequence))
        parameters, sequence = execute(peer, 1, 0)
        peer.check("mysql.duplicate_key_parameter", parameters == b"\x08\x00" + struct.pack("<q", 1))
    else:
        peer.check("mysql.duplicate_key_insert", message.upper().startswith(b"\x03INSERT "), repr(message))
    send_message(peer, DUPLICATE_KEY, sequence, "duplicate key error")
    if prepared:
        close_statement(peer, 1)
    sentinel(peer)


def prepared_null_binary(peer):
    login(peer)
    payload = b"a\0b\r\nc"
    parameter = column(b"?", 252, len(payload), charset=63)
    columns = [column(name, 252, len(payload), charset=63) for name in (b"first", b"second")]
    for position in (0, 1):
        statement_id = position + 1
        prepare(peer, b"SELECT ? AS first, ? AS second", statement_id, [parameter] * 2, columns)
        parameters, sequence = execute(peer, statement_id, 1 << position)
        wire_value = lenenc(len(payload)) + payload
        peer.check("mysql.prepared_binary_parameter", len(parameters) == 4 + len(wire_value)
                   and parameters[2 * (1 - position)] in STRING_TYPES
                   and parameters[4:] == wire_value, repr(parameters))
        row = bytes([0, 1 << (position + 2)]) + wire_value
        resultset(peer, sequence, columns, [row], binary=True)
        close_statement(peer, statement_id)
    sentinel(peer)


def commit_disconnect_ambiguity(peer):
    login(peer)
    sql, sequence = query(peer)
    peer.check("mysql.begin_transaction", sql.upper() in (b"BEGIN", b"START TRANSACTION"), repr(sql))
    send_message(peer, b"\x00\x00\x00\x03\x00\x00\x00", sequence, "transaction started")
    sql, sequence = query(peer)
    peer.check("mysql.insert_before_commit", sql.upper().startswith(b"INSERT "), repr(sql))
    send_message(peer, b"\x00\x01\x00\x03\x00\x00\x00", sequence, "row inserted")
    query(peer, b"COMMIT")
    # Return without sending a reply to leave COMMIT's outcome ambiguous.


def caching_sha2_auth(peer):
    login(peer, auth_plugin=CACHING_SHA2)
    select_one_and_sentinel(peer)


def multi_result_set(peer):
    login(peer, capabilities=CAPABILITIES | MULTI_STATEMENTS | MULTI_RESULTS)
    message, sequence = receive_message(peer, 0)
    if message == b"\x1b\0\0":
        send_message(peer, EOF_PACKET, sequence, "enable multi-statements")
        message, sequence = receive_message(peer, 0)
    sql = message[1:].strip().removesuffix(b";")
    peer.check("mysql.multi_result_query", message.startswith(b"\x03"), repr(message[:128]))
    if sql.upper().startswith(b"CALL "):
        sets = ((b"1", b"first"), (b"2", b"second"))
    else:
        first = SELECT_LITERAL.match(sql)
        peer.check("mysql.multi_result_first_select", first is not None and sql[first.end():].startswith(b";"))
        second = SELECT_LITERAL.fullmatch(sql[first.end() + 1:])
        peer.check("mysql.multi_result_second_select", second is not None)
        sets = (first.groups(), second.groups())
    for index, (literal, alias) in enumerate(sets):
        if literal.startswith(b"'"):
            value = literal[1:-1].replace(b"''", b"'")
            definition = column(alias or literal, 253, len(value))
        else:
            value = literal
            definition = column(alias or literal, 3, 11)
        sequence = resultset(peer, sequence, [definition], [value], more=index == 0)
    sentinel(peer)


def prepared_null_binary_rotation(peer):
    login(peer)
    statement_id = 1
    columns = [
        column(b"first", 253, 64), column(b"second", 253, 64),
        column(b"payload", 252, 65535, charset=63), column(b"unsigned_value", 8, 20, flags=0x20),
    ]
    prepare(peer, b"SELECT ? AS first, ? AS second, ? AS payload, ? AS unsigned_value",
            statement_id, columns, columns)
    types = b""
    for position in (0, 1):
        message, sequence = receive_message(peer, 0)
        prefix = struct.pack("<BIBIB", 0x17, statement_id, 0, 1, 1 << position)
        peer.check("mysql.rotation_execute", len(message) > len(prefix) and message.startswith(prefix),
                   message[:len(prefix)].hex())
        bound = message[len(prefix)]
        data = message[len(prefix) + 1:]
        peer.check("mysql.rotation_bound_parameters", bound == 1 or (bound == 0 and bool(types)))
        if bound:
            types, data = data[:8], data[8:]
        peer.check("mysql.rotation_parameter_types", len(types) == 8
                   and types[2 * position] in (*STRING_TYPES, 6)
                   and types[2 * (1 - position)] in STRING_TYPES
                   and types[4] in STRING_TYPES and types[6:] == b"\x08\x80", types.hex())
        length, data = length_field(data)
        peer.check("mysql.rotation_empty_string", length == 0)
        length, data = length_field(data)
        blob, unsigned = data[:length], data[length:]
        peer.check("mysql.rotation_binary_blob", b"\0" in blob and len(blob) == length <= 65535)
        peer.check("mysql.rotation_u64", unsigned == b"\xff" * 8)
        row = bytes([0, 1 << (position + 2), 0]) + lenenc(length) + blob + unsigned
        resultset(peer, sequence, columns, [row], binary=True)
    close_statement(peer, statement_id)
    sentinel(peer)


TWINS = (
    Twin("mysql.handshake_and_query", "MySQL v10 authentication, COM_QUERY, and same-socket sentinel", handshake_and_query),
    Twin("mysql.packet_16mb_boundary", "Exact 0xFFFFFF row and continued row, then same-socket sentinel", packet_16mb_boundary),
    Twin("mysql.duplicate_key_recovery", "Prepared write rejected with error 1062 before a sentinel", duplicate_key_recovery),
    Twin("mysql.prepared_null_binary", "Rotate prepared NULL and binary parameters", prepared_null_binary),
    Twin("mysql.commit_disconnect_ambiguity", "Disconnect after receiving COMMIT and before its reply", commit_disconnect_ambiguity),
    Twin("mysql.caching_sha2_auth", "Verify caching SHA-2 fast login, query, and sentinel", caching_sha2_auth),
    Twin("mysql.multi_result_set", "Two result sets with SERVER_MORE_RESULTS_EXISTS on the first", multi_result_set),
    Twin("mysql.prepared_null_binary_rotation", "Prepared binary rows with rotated NULL, empty string, blob, and uint64",
         prepared_null_binary_rotation),
)
