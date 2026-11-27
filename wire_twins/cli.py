"""Command-line entry point for the L1 protocol peers."""

import argparse
import json
import math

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


def registry():
    from . import http_twin, kafka_twin, mysql_twin, pg_twin, redis_twin

    modules = (http_twin, pg_twin, redis_twin, mysql_twin, kafka_twin)
    return {twin.twin_id: twin for module in modules for twin in module.TWINS}


def main(argv=None):
    twins = registry()
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    list_parser = commands.add_parser("list", help="list scripted peers")
    list_parser.add_argument("--json", action="store_true")
    serve_parser = commands.add_parser("serve", help="serve one scripted connection")
    serve_parser.add_argument("--twin", choices=twins, required=True)
    serve_parser.add_argument("--port", type=port_number, default=0)
    serve_parser.add_argument("--ready-file", required=True)
    serve_parser.add_argument("--trace-file", required=True)
    serve_parser.add_argument("--fragment-pattern", type=fragment_pattern, default=(1, 2, 3))
    serve_parser.add_argument("--timeout-sec", type=timeout_seconds, default=15)
    args = parser.parse_args(argv)
    if args.command == "list":
        if args.json:
            print(json.dumps([twin.metadata() for twin in twins.values()], indent=2))
        else:
            for twin in twins.values():
                print(f"{twin.twin_id}\t{twin.description}")
        return 0
    twin = twins[args.twin]
    if twin.script is None:
        serve_parser.error(f"{twin.twin_id} is registered as spec_ready and has no peer script")
    return 0 if serve(
        twin, args.port, args.ready_file, args.trace_file,
        args.fragment_pattern, args.timeout_sec,
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
