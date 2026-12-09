"""Command-line entry points for the Driver TCK."""

import argparse
from fnmatch import fnmatchcase
import json
import sys

from .diff import compact_json
from .models import PROFILES, PROTOCOLS, TIERS, load_scenarios
from .runner_bridge import InfraError, Suite, check_twin_metadata, compose_action, discover_twins, environment
from .targets import resolve_target
from .validator import SchemaError


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        raise SchemaError(message)


def _protocols(value):
    protocols = value.split(",")
    if any(protocol not in PROTOCOLS for protocol in protocols):
        raise argparse.ArgumentTypeError(f"expected a comma-separated list from {', '.join(PROTOCOLS)}")
    return protocols


def _tiers(value):
    if value == "all":
        return TIERS
    tiers = value.split(",")
    if any(tier not in TIERS for tier in tiers):
        raise argparse.ArgumentTypeError(f"expected all or a comma-separated list from {', '.join(TIERS)}")
    return tiers


def _format(parser):
    parser.add_argument("--format", choices=("json", "text"), default="text")


def _target(parser):
    parser.add_argument("--driver-target")
    parser.add_argument("--kova", "--keelc", dest="kova")


def _parser():
    parser = Parser(prog="tck", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    discover = commands.add_parser("discover", help="list scenarios")
    discover.add_argument("--protocol", type=_protocols)
    discover.add_argument("--tier", choices=TIERS)
    _format(discover)
    env = commands.add_parser("env", help="check the local toolchain")
    _target(env)
    _format(env)
    validate = commands.add_parser("validate", help="validate the scenario catalog")
    _format(validate)
    up = commands.add_parser("up", help="start Docker fixtures")
    up.add_argument("--profiles", choices=PROFILES, default="core")
    commands.add_parser("down", help="stop Docker fixtures")
    run = commands.add_parser("run", help="run driver scenarios")
    run.add_argument("--protocol", type=_protocols)
    run.add_argument("--tier", type=_tiers, default=TIERS, metavar="TIER[,TIER...]")
    run.add_argument("--scenario", help="shell glob matched against scenario IDs")
    run.add_argument("--runner", choices=("keel", "go", "both"), default="both")
    run.add_argument("--artifacts-dir")
    run.add_argument("--junit")
    run.add_argument("--allow-not-implemented", action="store_true")
    run.add_argument("--strict-runtime-audit", action="store_true",
                     help="require runtime instrumentation for Keel OOM sweeps")
    _target(run)
    _format(run)
    return parser


def _selected(scenarios, args, tiers):
    return [
        scenario for scenario in scenarios
        if (not args.protocol or scenario.protocol in args.protocol)
        and scenario.tier in tiers
        and (not getattr(args, "scenario", None) or fnmatchcase(scenario.id, args.scenario))
    ]


def _emit(data, format_, lines=()):
    if format_ == "json":
        print(compact_json(data))
    else:
        for line in lines:
            print(line)


def _dispatch(args):
    if args.command in ("up", "down"):
        compose_action(args.command, getattr(args, "profiles", "core"))
        return 0
    if args.command == "env":
        result = environment(resolve_target(args.driver_target, args.kova))
        lines = [f"{name}: {item.get('version', 'available') if item['available'] else 'unavailable'}"
                 for name, item in result.items() if isinstance(item, dict) and "available" in item]
        _emit(result, args.format, [f"Driver target {result['driver_target']}", *lines])
        return 0 if result["ready"] else 2

    scenarios = load_scenarios()
    if args.command == "validate":
        twins = discover_twins()
        for scenario in scenarios:
            if scenario.fixture["kind"] == "twin":
                check_twin_metadata(scenario, twins)
        _emit({"valid": True, "scenario_count": len(scenarios)}, args.format,
              [f"Validated {len(scenarios)} scenarios"])
        return 0

    if args.command == "discover":
        selected = _selected(scenarios, args, (args.tier,) if args.tier else TIERS)
        _emit([scenario.summary() for scenario in selected], args.format,
              [f"{scenario.id}\t{scenario.tier}\t{scenario.data['description']}" for scenario in selected])
        return 0

    selections = []
    for scenario in _selected(scenarios, args, args.tier):
        runners = [runner for runner in scenario.runners if args.runner in ("both", runner)]
        if runners:
            if (len(runners) == 1 and not scenario.data.get("expected")
                    and scenario.data.get("concurrency", {}).get("mode") != "roles"):
                probes = scenario.steps[1:-1]
                if not probes or not all(step["op"] == f"{scenario.protocol}.sentinel" for step in probes):
                    raise SchemaError(
                        f"{scenario.id}: single-runner mode has no oracle. "
                        "Use --runner both or add expected step assertions."
                    )
            selections.append((scenario, runners))
    if not selections:
        raise SchemaError("no scenarios match the requested filters and runner")
    target = resolve_target(args.driver_target, args.kova)
    report = Suite(target, args).run(selections)
    summary = " ".join(f"{count} {key}" for key, count in report["summary"].items())
    lines = [f"{item['status']} {item['scenario_id']}" +
             (f" ({item['failure_kind']}) {json.dumps(item['minimal_diff'])}" if item["status"] == "failed" else "")
             for item in report["scenarios"]]
    if "junit_error" in report:
        lines.append(f"JUnit output failed: {report['junit_error']}")
    _emit(report, args.format, [*lines, summary, f"Artifacts {report['artifacts_dir']}"])
    return report["exit_code"]


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    json_output = any(
        arg == "--format=json" or (arg == "--format" and arguments[index + 1:index + 2] == ["json"])
        for index, arg in enumerate(arguments)
    )
    try:
        return _dispatch(_parser().parse_args(arguments))
    except SchemaError as exc:
        code = 3
        kind = "schema_or_cli"
        message = str(exc)
    except (InfraError, ImportError, OSError) as exc:
        code = 2
        kind = "infrastructure"
        message = str(exc)
    if json_output:
        print(compact_json({"exit_code": code, "error_kind": kind, "error": message}))
    else:
        print(f"tck: {message}", file=sys.stderr)
    return code
