"""MySQL v10 login and text-protocol resultset scripts."""

import hashlib
import hmac
import struct

from . import Twin

MAX_PACKET = 0xFFFFFF
NATIVE = b"mysql_native_password"
CLEAR = b"mysql_clear_password"
CHALLENGE = b"tck-seedabcdefghijkl"
SENTINEL_SQL = b"SELECT 'keel_sync_ok' AS sentinel"

CONNECT_WITH_DB = 1 << 3
PROTOCOL_41 = 1 << 9
SECURE_CONNECTION = 1 << 15
PLUGIN_AUTH = 1 << 19
LENENC_AUTH = 1 << 21
CAPABILITIES = 1 | CONNECT_WITH_DB | PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH | LENENC_AUTH

OK = b"\x00\x00\x00\x02\x00\x00\x00"
EOF_PACKET = b"\xfe\x00\x00\x02\x00"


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


def login(peer):
    greeting = (
        b"\x0a8.0.36-keel-tck\0" + struct.pack("<I", 1) + CHALLENGE[:8] + b"\0"
        + struct.pack("<HBHHB", CAPABILITIES & 0xFFFF, 45, 2, CAPABILITIES >> 16, 21)
        + bytes(10) + CHALLENGE[8:] + b"\0" + NATIVE + b"\0"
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
    peer.check("mysql.auth_plugin", plugin in (NATIVE, CLEAR), repr(plugin))
    expected = native_password() if plugin == NATIVE else b"tck\0"
    peer.check("mysql.password", hmac.compare_digest(password, expected))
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


def column(name, field_type, length):
    strings = (b"def", b"", b"", b"", name, b"")
    return b"".join(lenenc(len(value)) + value for value in strings) + struct.pack(
        "<BHIBHBH", 12, 45, length, field_type, 0, 0, 0,
    )


def resultset(peer, sequence, name, field_type, length, rows):
    sequence = send_message(peer, b"\x01", sequence, "column count")
    sequence = send_message(peer, column(name, field_type, length), sequence, "column definition")
    sequence = send_message(peer, EOF_PACKET, sequence, "column EOF")
    for value in rows:
        row = lenenc(len(value)) + value
        sequence = send_message(peer, row, sequence, "text row")
    send_message(peer, EOF_PACKET, sequence, "rows EOF")


def sentinel(peer):
    _, sequence = query(peer, SENTINEL_SQL)
    resultset(peer, sequence, b"sentinel", 253, 12, [b"keel_sync_ok"])
    peer.check("mysql.same_connection_sentinel", True, SENTINEL_SQL.decode())


def handshake_and_query(peer):
    login(peer)
    sql, sequence = query(peer)
    peer.check("mysql.select_query", sql.upper().startswith(b"SELECT "), repr(sql[:128]))
    resultset(peer, sequence, b"n", 3, 11, [b"1"])
    sentinel(peer)


def packet_16mb_boundary(peer):
    login(peer)
    _, sequence = query(peer)
    # Both fields have four length-prefix bytes. The first logical row lands
    # exactly on the packet boundary. The second needs a one-byte continuation.
    rows = (byte * (MAX_PACKET - 4 + extra) for extra, byte in enumerate((b"a", b"b")))
    resultset(peer, sequence, b"payload", 251, MAX_PACKET, rows)
    sentinel(peer)


TWINS = (
    Twin("mysql.handshake_and_query", "MySQL v10 authentication, COM_QUERY, and same-socket sentinel", handshake_and_query),
    Twin("mysql.packet_16mb_boundary", "Exact 0xFFFFFF row and continued row, then same-socket sentinel", packet_16mb_boundary),
)
