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


def negotiated_command(peer, version=b"2"):
    # A driver can negotiate RESP and identify itself on initial connection.
    while True:
        args = command(peer)
        if args in ([b"HELLO", b"2"], [b"HELLO", b"3"]):
            version = args[1]
            hello_reply(peer, version)
        elif args[0] == b"CLIENT" and len(args) == 4 and args[1].upper() == b"SETINFO":
            peer.send(b"+OK\r\n", "RESP CLIENT SETINFO")
        else:
            return args, version


def next_command(peer):
    args, _ = negotiated_command(peer)
    return args


def sentinel(peer, args=None):
    if args is None:
        args = command(peer)
    peer.check("redis.same_connection_sentinel", args == [b"PING", b"keel_sync_ok"], repr(args))
    peer.send(bulk(args[1]), "RESP sentinel")


def reply(peer, args, values, *, version=b"3"):
    verb = args[0]
    if verb == b"PING" and len(args) in (1, 2):
        return b"+PONG\r\n" if len(args) == 1 else bulk(args[1])
    if verb == b"ECHO" and len(args) == 2:
        return bulk(args[1])
    if verb == b"SET" and len(args) == 3:
        values[args[1]] = args[2]
        return b"+OK\r\n"
    if verb == b"GET" and len(args) == 2:
        return bulk(values[args[1]]) if args[1] in values else (b"_\r\n" if version == b"3" else b"$-1\r\n")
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
    peer.response_step = 1
    next_command(peer)
    peer.send(b"-ERR unknown command\r\n", "RESP server error")
    peer.response_step = 2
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


def tls_auth_acl_error(peer):
    authenticated = wrongpass_seen = noperm_seen = False
    while True:
        args = next_command(peer)
        if args == [b"PING", b"keel_sync_ok"]:
            peer.check("redis.tls_auth_and_acl_sequence", authenticated and wrongpass_seen and noperm_seen)
            sentinel(peer, args)
            return
        if args[0] == b"AUTH":
            peer.check("redis.auth_arity", len(args) in (2, 3))
            authenticated = args[1:] in (
                [b"tck"], [b"default", b"tck"], [b"tck", b"tck"], [b"tck_ro", b"tck_ro_pass"],
            )
            if authenticated:
                peer.send(b"+OK\r\n", "RESP AUTH OK")
            else:
                wrongpass_seen = True
                peer.send(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n", "RESP WRONGPASS")
        else:
            noperm_seen = True
            peer.send(b"-NOPERM this user has no permissions to run the command\r\n", "RESP NOPERM")


def multi_exec_watch_abort(peer):
    args, version = negotiated_command(peer)
    peer.check("redis.watch_command", args[0] == b"WATCH" and len(args) == 2, repr(args))
    key = args[1]
    peer.send(b"+OK\r\n", "RESP WATCH")
    peer.check("redis.transaction_multi", command(peer) == [b"MULTI"])
    peer.send(b"+OK\r\n", "RESP MULTI")
    args = command(peer)
    peer.check("redis.transaction_set_watched_key", len(args) == 3 and args[:2] == [b"SET", key], repr(args))
    peer.send(b"+QUEUED\r\n", "RESP SET")
    peer.check("redis.transaction_exec", command(peer) == [b"EXEC"])
    peer.send(b"_\r\n" if version == b"3" else b"*-1\r\n", "RESP EXEC")
    args = command(peer)
    if args == [b"MULTI"]:
        peer.send(b"+OK\r\n", "RESP MULTI")
        peer.check("redis.transaction_discard", command(peer) == [b"DISCARD"])
        peer.send(b"+OK\r\n", "RESP DISCARD")
        args = command(peer)
    sentinel(peer, args)


def blocking_timeout_and_push(peer):
    args, version = negotiated_command(peer)
    peer.check("redis.blpop_resp3", version == b"3")
    peer.check("redis.blpop_command", args[0] == b"BLPOP" and len(args) >= 3, repr(args))
    peer.send(PUSH, "RESP3 push during BLPOP")
    peer.send(b"_\r\n", "RESP3 BLPOP timeout")
    sentinel(peer)


def pipeline_limit_1024_boundary(peer):
    args, version = negotiated_command(peer)
    values = {}
    replies = []
    request_bytes = response_bytes = 0
    for index in range(1024):
        if index:
            args = command(peer)
        request_bytes += sum(map(len, args))
        peer.check("redis.pipeline_request_limit", request_bytes <= 16 * 1024 * 1024)
        peer.check("redis.pipeline_before_sentinel", args != [b"PING", b"keel_sync_ok"], f"command {index + 1}")
        response = reply(peer, args, values, version=version)
        response_bytes += len(response)
        peer.check("redis.pipeline_response_limit", response_bytes <= 16 * 1024 * 1024)
        replies.append(response)
    for index, response in enumerate(replies, 1):
        peer.send(response, f"RESP pipeline reply {index}")
    sentinel(peer)


TWINS = (
    Twin("redis.resp3_pipeline_push_recovery", "Binary RESP3, pipeline with push and server error, and sentinel", resp3_pipeline_push_recovery, supports_go_oracle=False),
    Twin("redis.server_error_sync", "RESP server error followed by a same-socket PING sentinel", server_error_sync),
    Twin("redis.malformed_frame_disconnect", "Bulk string with a corrupted CRLF terminator", malformed_frame_disconnect, supports_go_oracle=False),
    Twin("redis.oversize_bulk_reject", "Bulk length one byte over 16 MiB", oversize_bulk_reject, supports_go_oracle=False),
    Twin("redis.nesting_limit_reject", "RESP aggregate nested one level beyond the driver limit", nesting_limit_reject, supports_go_oracle=False),
    Twin("redis.tls_auth_acl_error", "TLS Redis authentication and ACL errors before successful AUTH and PING",
         tls_auth_acl_error, tls=True),
    Twin("redis.multi_exec_watch_abort", "WATCH abort returns null from EXEC before a sentinel", multi_exec_watch_abort),
    Twin("redis.blocking_timeout_and_push", "RESP3 push precedes a null BLPOP timeout reply", blocking_timeout_and_push),
    Twin("redis.pipeline_limit_1024_boundary", "1024 pipelined replies before a same-socket sentinel",
         pipeline_limit_1024_boundary),
)
