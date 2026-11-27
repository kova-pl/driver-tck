"""HTTP/1.1 boundary and connection-reuse scripts."""

import re

from . import Twin

CRLF = b"\r\n"
HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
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


def request(peer, expected_method=None, expected_path=None, *, chunked_body=None):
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
    encodings = [value.lower() for value in headers.get(b"transfer-encoding", [])]
    lengths = headers.get(b"content-length", [])
    if chunked_body is not None:
        peer.check("http.chunked_request", encodings == [b"chunked"] and not lengths)
        if b"100-continue" in [value.lower() for value in headers.get(b"expect", [])]:
            peer.send(b"HTTP/1.1 100 Continue\r\n\r\n", "HTTP continue for POST")
        body = read_chunks(peer)
        peer.check("http.chunked_body_received", body == chunked_body,
                   f"expected {chunked_body!r}, received {len(body)} bytes: {bytes(body[:64])!r}")
    else:
        peer.check("http.unframed_request_body", not encodings and lengths in ([], [b"0"]))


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
    request(peer, b"POST", b"/echo-body", chunked_body=b"onetwo")
    peer.send(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
        b"Trailer: X-TCK-Checksum\r\nConnection: keep-alive\r\n\r\n",
        "HTTP chunked response headers",
    )
    peer.send(b'5;tag="a b"\r\nalpha\r\n', "HTTP chunk with quoted extension")
    peer.send(b"4;part=2\r\nbeta\r\n5\r\ngamma\r\n", "HTTP response chunks")
    peer.send(b"0\r\nX-TCK-Checksum: demo\r\n\r\n", "HTTP final chunk and trailer")
    sentinel(peer)


def head_and_1xx_boundary(peer):
    request(peer, b"HEAD")
    peer.send(b"HTTP/1.1 100 Continue\r\n\r\n", "HTTP interim response")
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


TWINS = (
    Twin("http.chunked_keepalive_fragmented", "Chunk extensions and trailers before same-socket GET", chunked_keepalive_fragmented),
    Twin("http.head_and_1xx_boundary", "100 Continue, a bodyless HEAD response, and same-socket GET", head_and_1xx_boundary),
    Twin("http.malformed_smuggling_reject", "Conflicting Content-Length and Transfer-Encoding", malformed_smuggling_reject, supports_go_oracle=False),
    Twin("http.tls_premature_eof", "TLS close_notify after 10 of 100 body bytes", tls_premature_eof, tls=True),
)
