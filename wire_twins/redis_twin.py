"""RESP2/RESP3 peers for pipelining and connection failure boundaries."""

from . import Twin

CRLF = b"\r\n"
PUSH = b">2\r\n+notice\r\n+push1\r\n"
WRONGTYPE = b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"


def bulk(value):
    return b"$%d\r\n%s\r\n" % (len(value), value)


def read_length(peer, prefix, minimum, maximum, label):
    line = peer.read_until(CRLF, label, limit=32)
    digits = line[1:-2]
    peer.check("redis.length_prefix", line.startswith(prefix) and digits.isdigit(), repr(line))
    value = int(digits)
    peer.check("redis.length_range", minimum <= value <= maximum, f"{label}: {value}")
    return value


def command(peer):
    count = read_length(peer, b"*", 1, 128, "RESP command arity")
    args = []
    for _ in range(count):
        size = read_length(peer, b"$", 0, 1024 * 1024, "RESP argument length")
        value = peer.read_exact(size + 2, "RESP argument and CRLF")
        peer.check("redis.argument_terminator", value.endswith(CRLF))
        args.append(value[:-2])
    args[0] = args[0].upper()
    peer.check("redis.command", bool(args[0]), repr(args[0]))
    return args


def hello_reply(peer, version):
    if version == b"3":
        response = b"%3\r\n+server\r\n+redis\r\n+version\r\n+7.2.0\r\n+proto\r\n:3\r\n"
    else:
        response = b"*6\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nversion\r\n$5\r\n7.2.0\r\n$5\r\nproto\r\n:2\r\n"
    peer.send(response, "RESP HELLO " + version.decode())


def next_command(peer):
    # A driver can negotiate RESP and identify itself on initial connection.
    while True:
        args = command(peer)
        if args in ([b"HELLO", b"2"], [b"HELLO", b"3"]):
            hello_reply(peer, args[1])
        elif args[0] == b"CLIENT" and len(args) == 4 and args[1].upper() == b"SETINFO":
            peer.send(b"+OK\r\n", "RESP CLIENT SETINFO")
        else:
            return args


def sentinel(peer):
    args = command(peer)
    peer.check("redis.same_connection_sentinel", args == [b"PING", b"keel_sync_ok"], repr(args))
    peer.send(bulk(args[1]), "RESP sentinel")


def reply(peer, args, values):
    verb = args[0]
    if verb == b"PING" and len(args) in (1, 2):
        return b"+PONG\r\n" if len(args) == 1 else bulk(args[1])
    if verb == b"ECHO" and len(args) == 2:
        return bulk(args[1])
    if verb == b"SET" and len(args) == 3:
        values[args[1]] = args[2]
        return b"+OK\r\n"
    if verb == b"GET" and len(args) == 2:
        return bulk(values[args[1]]) if args[1] in values else b"_\r\n"
    if verb == b"DEL" and len(args) >= 2:
        count = sum(values.pop(key, None) is not None for key in args[1:])
        return b":%d\r\n" % count
    if verb == b"INCR" and len(args) == 2:
        value = int(values.get(args[1], b"0")) + 1
        values[args[1]] = str(value).encode()
        return b":%d\r\n" % value
    peer.check("redis.pipeline_command", False, repr(args))


def resp3_pipeline_push_recovery(peer):
    args = command(peer)
    peer.check("redis.hello3", args == [b"HELLO", b"3"], repr(args))
    hello_reply(peer, b"3")
    args = next_command(peer)
    peer.check("redis.ping", args == [b"PING"], repr(args))
    peer.send(b"+PONG\r\n", "RESP PONG")

    args = command(peer)
    peer.check("redis.binary_set", len(args) == 3 and args[0] == b"SET")
    _, key, value = args
    peer.check("redis.embedded_binary_bytes", b"\x00" in value and CRLF in value)
    peer.send(b"+OK\r\n", "RESP binary SET")
    peer.check("redis.binary_get", command(peer) == [b"GET", key])
    peer.send(bulk(value), "RESP binary GET")

    pipeline = [command(peer) for _ in range(5)]
    values = {key: value}
    for index, args in enumerate(pipeline):
        frame = WRONGTYPE if index == 2 else reply(peer, args, values)
        peer.send(frame, f"RESP pipeline reply {index + 1}")
        if index == 0:
            peer.send(PUSH, "RESP3 out-of-band push")
    sentinel(peer)


def server_error_sync(peer):
    next_command(peer)
    peer.send(b"-ERR unknown command\r\n", "RESP server error")
    sentinel(peer)


def malformed_frame_disconnect(peer):
    next_command(peer)
    peer.send(b"$3\r\none\rX", "RESP malformed bulk terminator")
    peer.expect_disconnect("redis.closed_after_malformed_bulk")


def oversize_bulk_reject(peer):
    next_command(peer)
    peer.send(b"$16777217\r\n", "RESP oversized bulk declaration")
    peer.expect_disconnect("redis.closed_after_oversized_bulk")


def nesting_limit_reject(peer):
    args = next_command(peer)
    peer.check("redis.nesting_probe", args == [b"GET", b"tck"], repr(args))
    peer.send(b"*1\r\n" * 33 + b"+leaf\r\n", "RESP aggregate with leaf at depth 33")
    peer.expect_disconnect("redis.closed_after_excessive_nesting")


TWINS = (
    Twin("redis.resp3_pipeline_push_recovery", "Binary RESP3, pipeline with push and server error, and sentinel", resp3_pipeline_push_recovery, supports_go_oracle=False),
    Twin("redis.server_error_sync", "RESP server error followed by a same-socket PING sentinel", server_error_sync),
    Twin("redis.malformed_frame_disconnect", "Bulk string with a corrupted CRLF terminator", malformed_frame_disconnect, supports_go_oracle=False),
    Twin("redis.oversize_bulk_reject", "Bulk length one byte over 16 MiB", oversize_bulk_reject, supports_go_oracle=False),
    Twin("redis.nesting_limit_reject", "RESP aggregate nested one level beyond the driver limit", nesting_limit_reject, supports_go_oracle=False),
)
