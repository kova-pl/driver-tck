"""Command-line entry point for the L1 protocol peers."""

import argparse
import json
import math
import signal

from .tcp_fault import serve


def fragment_pattern(value):
    if value == "single-byte":
        return (1,)
    try:
        sizes = tuple(int(size) for size in value.split(","))
        if all(size > 0 for size in sizes):
            return sizes
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected positive comma-separated sizes or single-byte")


def timeout_seconds(value):
    try:
        seconds = float(value)
        if math.isfinite(seconds) and 0 < seconds <= 2**31 - 1:
            return seconds
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a finite, positive timeout in seconds")


def port_number(value):
    try:
        port = int(value)
        if 0 <= port <= 65535:
            return port
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a TCP port from 0 to 65535")


def truncate_at(value):
    try:
        count = int(value)
        if count >= 0:
            return count
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a non-negative byte count")


def registry():
    from . import http_twin, kafka_twin, mysql_twin, pg_twin, redis_twin

    modules = (http_twin, pg_twin, redis_twin, mysql_twin, kafka_twin)
    return {twin.twin_id: twin for module in modules for twin in module.TWINS}


def _terminate(_signal, _frame):
    raise InterruptedError("received SIGTERM")


def main(argv=None):
    twins = registry()
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    list_parser = commands.add_parser("list", help="list scripted peers")
    list_parser.add_argument("--json", action="store_true")
    serve_parser = commands.add_parser("serve", help="serve a scripted wire exchange")
    serve_parser.add_argument("--twin", choices=twins, required=True)
    serve_parser.add_argument("--port", type=port_number, default=0)
    serve_parser.add_argument("--ready-file", required=True)
    serve_parser.add_argument("--trace-file", required=True)
    serve_parser.add_argument("--tls-dir", help="existing parent directory for temporary TLS files")
    serve_parser.add_argument("--fragment-pattern", type=fragment_pattern, default=(1, 2, 3))
    serve_parser.add_argument("--timeout-sec", type=timeout_seconds, default=15)
    serve_parser.add_argument("--truncate-at", type=truncate_at, help="close after this many response bytes")
    serve_parser.add_argument("--truncate-step", type=truncate_at, help="index of the step affected by the cut")
    serve_parser.add_argument("--bad-cert", action="store_true", help="present a certificate for the wrong hostname")
    serve_parser.add_argument("--go-oracle", action="store_true", help="serve the Go oracle's broker topology")
    args = parser.parse_args(argv)
    if args.command == "list":
        if args.json:
            print(json.dumps([twin.metadata() for twin in twins.values()], indent=2))
        else:
            for twin in twins.values():
                print(f"{twin.twin_id}\t{twin.description}")
        return 0
    twin = twins[args.twin]
    previous_handler = signal.signal(signal.SIGTERM, _terminate)
    try:
        return 0 if serve(
            twin, args.port, args.ready_file, args.trace_file,
            args.fragment_pattern, args.timeout_sec, tls_dir=args.tls_dir,
            truncate_at=args.truncate_at, truncate_step=args.truncate_step,
            bad_cert=args.bad_cert, go_oracle=args.go_oracle,
        ) else 1
    except InterruptedError:
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_handler)


if __name__ == "__main__":
    raise SystemExit(main())
