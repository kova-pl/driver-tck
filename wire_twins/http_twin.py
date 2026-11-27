"""HTTP/1.1 boundary and connection-reuse scripts."""

import base64
import codecs
import hashlib
import re
import select
import struct

from . import Twin

CRLF = b"\r\n"
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CONTINUE = b"HTTP/1.1 100 Continue\r\n\r\n"
HEALTH_RESPONSE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
    b"Content-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
)


def header_fields(peer, lines):
    fields = {}
    for line in lines:
        name, sep, value = line.partition(b":")
        peer.check("http.header", bool(sep and HEADER_NAME.fullmatch(name)), repr(line))
        fields.setdefault(name.lower(), []).append(value.strip())
    return fields


def request_headers(peer, expected_method=None, expected_path=None):
    head = peer.read_until(b"\r\n\r\n", "HTTP request headers")
    request_line, *lines = head[:-4].split(CRLF)
    parts = request_line.split(b" ")
    peer.check("http.request_line", len(parts) == 3, repr(request_line))
    method, path, version = parts
    peer.check(
        "http.request",
        version == b"HTTP/1.1" and path.startswith(b"/")
        and (expected_method is None or method == expected_method)
        and (expected_path is None or path == expected_path),
        repr(request_line),
    )
    headers = header_fields(peer, lines)
    peer.check("http.host", len(headers.get(b"host", [])) == 1)
    return headers


def request(peer, expected_method=None, expected_path=None, *, chunked_body=None):
    headers = request_headers(peer, expected_method, expected_path)
    encodings = [value.lower() for value in headers.get(b"transfer-encoding", [])]
    lengths = headers.get(b"content-length", [])
    if chunked_body is not None:
        peer.check("http.chunked_request", encodings == [b"chunked"] and not lengths)
        if b"100-continue" in [value.lower() for value in headers.get(b"expect", [])]:
            peer.send(CONTINUE, "HTTP continue for POST")
        body = read_chunks(peer)
        peer.check("http.chunked_body_received", body == chunked_body,
                   f"expected {chunked_body!r}, received {len(body)} bytes: {bytes(body[:64])!r}")
    else:
        peer.check("http.unframed_request_body", not encodings and lengths in ([], [b"0"]))
    return headers


def read_chunks(peer):
    body = bytearray()
    count = 0
    while True:
        line = peer.read_until(CRLF, "HTTP chunk size", limit=4096)
        size_text = line[:-2].split(b";", 1)[0].strip()
        peer.check("http.chunk_size", bool(re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_text)))
        size = int(size_text, 16)
        if size == 0:
            break
        count += 1
        peer.check("http.chunk_request_limit", len(body) + size <= 1024 * 1024 and count <= 1024)
        data = peer.read_exact(size + 2, "HTTP chunk data and CRLF")
        peer.check("http.chunk_terminator", data[-2:] == CRLF)
        body.extend(data[:-2])

    trailer_size = 0
    while True:
        line = peer.read_until(CRLF, "HTTP request trailer", limit=4096)
        if line == CRLF:
            break
        trailer_size += len(line)
        peer.check("http.trailer_limit", trailer_size <= 65536)
        header_fields(peer, [line[:-2]])
    return body


def sentinel(peer):
    request(peer, b"GET", b"/healthz")
    peer.send(HEALTH_RESPONSE, "HTTP sentinel response")
    peer.check("http.same_connection_sentinel", True, "GET /healthz")
    peer.expect_disconnect("http.closed_by_client_after_sentinel")


def chunked_keepalive_fragmented(peer):
    peer.response_step = 1
    request(peer, b"POST", b"/echo-body", chunked_body=b"onetwo")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
        b"Trailer: X-TCK-Checksum\r\nConnection: keep-alive\r\n\r\n",
        "HTTP chunked response headers",
    )
    peer.send(b'5;tag="a b"\r\nalpha\r\n', "HTTP chunk with quoted extension")
    peer.send(b"4;part=2\r\nbeta\r\n5\r\ngamma\r\n", "HTTP response chunks")
    peer.send(b"0\r\nX-TCK-Checksum: demo\r\n\r\n", "HTTP final chunk and trailer")
    peer.response_step = 2
    sentinel(peer)


def head_and_1xx_boundary(peer):
    request(peer, b"HEAD")
    peer.send(CONTINUE, "HTTP interim response")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 17\r\nConnection: keep-alive\r\n\r\n",
        "HTTP final HEAD response",
    )
    sentinel(peer)


def malformed_smuggling_reject(peer):
    request(peer, b"GET")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP conflicting framing headers",
    )
    peer.expect_disconnect("http.closed_after_conflicting_framing")


def tls_premature_eof(peer):
    request(peer, b"GET")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Type: text/plain\r\n\r\n",
        "HTTP TLS response headers",
    )
    peer.send(b"0123456789", "HTTP TLS partial body")
    peer.close_tls()


def websocket_send(peer, flags, payload, name):
    size = len(payload)
    if size < 126:
        length = bytes([size])
    elif size <= 65535:
        length = b"\x7e" + struct.pack("!H", size)
    else:
        length = b"\x7f" + struct.pack("!Q", size)
    peer.send(bytes([flags]) + length + payload, f"WS {name}")


def websocket_receive(peer):
    flags, length = peer.read_exact(2, "WS client frame header")
    opcode = flags & 0x0F
    peer.check("http.ws_masked_frame", length & 0x80 and not flags & 0x70)
    size = length & 0x7F
    if opcode >= 8:
        peer.check("http.ws_control_frame", flags & 0x80 and size <= 125)
    if size >= 126:
        width = 2 if size == 126 else 8
        minimum = 126 if width == 2 else 65536
        size = int.from_bytes(peer.read_exact(width, "WS extended frame length"))
        peer.check("http.ws_frame_size", minimum <= size <= 1024 * 1024)
    mask = peer.read_exact(4, "WS client mask")
    data = peer.read_exact(size, "WS masked payload")
    return flags, opcode, bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))


def ws_fragmented_ping_interleave(peer):
    headers = request(peer, b"GET", b"/ws")
    for name, expected in ((b"connection", b"upgrade"), (b"upgrade", b"websocket")):
        tokens = b",".join(headers.get(name, [])).lower().split(b",")
        peer.check("http.ws_upgrade_header", expected in [token.strip() for token in tokens], name.decode())
    keys = headers.get(b"sec-websocket-key", [])
    peer.check("http.ws_version", headers.get(b"sec-websocket-version") == [b"13"])
    peer.check("http.ws_key", len(keys) == 1 and len(base64.b64decode(keys[0], validate=True)) == 16)
    accept = base64.b64encode(hashlib.sha1(keys[0] + WS_GUID).digest())
    peer.send(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n",
        "HTTP WebSocket upgrade",
    )
    ping = b"tck-ping"
    websocket_send(peer, 0x01, b"fragmented ", "text fragment")
    websocket_send(peer, 0x89, ping, "interleaved Ping")
    websocket_send(peer, 0x80, "猫🚀".encode(), "final continuation")

    pong_seen = fragmented = False
    text_decoder = None
    while True:
        flags, opcode, payload = websocket_receive(peer)
        if opcode == 8:
            peer.check("http.ws_pong_received", pong_seen)
            peer.check("http.ws_normal_close", payload.startswith(b"\x03\xe8"), payload.hex())
            payload[2:].decode("utf-8")
            websocket_send(peer, 0x88, payload, "Close 1000")
            return
        if opcode == 9:
            websocket_send(peer, 0x8A, payload, "Pong")
        elif opcode == 10:
            peer.check("http.ws_pong_payload", not pong_seen and payload == ping, repr(payload))
            pong_seen = True
        else:
            peer.check("http.ws_data_opcode", opcode == 0 if fragmented else opcode in (1, 2))
            if opcode == 1:
                text_decoder = codecs.getincrementaldecoder("utf-8")()
            fragmented = not flags & 0x80
            if text_decoder is not None:
                text_decoder.decode(payload, final=not fragmented)
                if not fragmented:
                    text_decoder = None


def sse_utf8_crlf_split(peer):
    request(peer, b"GET", b"/sse")
    cat, rocket = "猫".encode(), "🚀".encode()
    parts = (
        b"id: 1\r", b"\nevent: greeting\r\ndata: Keel " + cat[:1],
        cat[1:] + b"\r\ndata: launch " + rocket[:2], rocket[2:] + b"\r\nretry: 1500\r\n\r",
        b"\nid: 2\r\ndata: second\r\n\r\nid: 3\r\nevent: done\r\ndata: third\r\n\r\n",
    )
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
        b"Cache-Control: no-cache\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
        % sum(map(len, parts)),
        "HTTP SSE headers",
    )
    for index, part in enumerate(parts, 1):
        peer.send(part, f"HTTP SSE segment {index}")


def multi_header_and_304(peer):
    request(peer, b"GET", b"/multi-cookie")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
        b"Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\n\r\nok",
        "HTTP repeated Set-Cookie",
    )
    request(peer, b"GET", b"/status/304")
    peer.send(b'HTTP/1.1 304 Not Modified\r\nETag: "tck"\r\n\r\n', "HTTP bodyless 304")
    sentinel(peer)


def tls_bad_cert_and_sni(peer):
    peer.start_tls(expected_sni="localhost")


def expect_100_continue(peer):
    headers = request_headers(peer, b"POST")
    peer.check("http.expect_continue", [value.lower() for value in headers.get(b"expect", [])] == [b"100-continue"])
    lengths = headers.get(b"content-length", [])
    encodings = [value.lower() for value in headers.get(b"transfer-encoding", [])]
    chunked = encodings == [b"chunked"] and not lengths
    peer.check("http.expect_body_framing", chunked or (
        not encodings and len(lengths) == 1 and 0 < len(lengths[0]) <= 7 and lengths[0].isdigit()
        and 0 < int(lengths[0]) <= 1024 * 1024
    ))
    readable, _, _ = select.select([peer.sock], [], [], 0.025)
    peer.check("http.expect_no_early_body", not peer.buffer and not readable)
    peer.send(CONTINUE, "HTTP interim response")
    body = read_chunks(peer) if chunked else peer.read_exact(int(lengths[0]), "HTTP POST body")
    peer.check("http.expect_body_received", bool(body), f"{len(body)} bytes")
    peer.send(HEALTH_RESPONSE, "HTTP final POST response")
    sentinel(peer)


TWINS = (
    Twin("http.chunked_keepalive_fragmented", "Chunk extensions and trailers before same-socket GET", chunked_keepalive_fragmented),
    Twin("http.head_and_1xx_boundary", "100 Continue, a bodyless HEAD response, and same-socket GET", head_and_1xx_boundary),
    Twin("http.malformed_smuggling_reject", "Conflicting Content-Length and Transfer-Encoding", malformed_smuggling_reject, supports_go_oracle=False),
    Twin("http.tls_premature_eof", "TLS close_notify after 10 of 100 body bytes", tls_premature_eof, tls=True),
    Twin("http.ws_fragmented_ping_interleave", "Masked WebSocket client with interleaved Ping and normal Close", ws_fragmented_ping_interleave),
    Twin("http.sse_utf8_crlf_split", "SSE events split across CRLF and UTF-8 boundaries", sse_utf8_crlf_split),
    Twin("http.multi_header_and_304", "Repeated Set-Cookie, bodyless 304, and same-socket GET", multi_header_and_304),
    Twin("http.tls_bad_cert_and_sni", "Wrong TLS SAN after localhost SNI, with no HTTP request", tls_bad_cert_and_sni,
         tls=True, starttls=True, bad_cert=True),
    Twin("http.expect_100_continue", "100 Continue before reading POST body and serving a sentinel", expect_100_continue),
)
