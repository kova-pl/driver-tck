"""Resolve and stage build inputs for the bundled Keel driver bindings."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil

from .models import PROTOCOLS, ROOT
from .validator import SchemaError

BUILTIN_RUNNER = ROOT / "runners/keel/src/main.keel"
ACTIVE_KEEL_DRIVERS = PROTOCOLS
OPTIONAL_DRIVERS = ("mysql", "kafka", "sqlite")
DRIVER_DECLARATION = re.compile(r"^((?:import|package) )((?:std|x)\.(pg|redis|mysql|kafka|sqlite))\b", re.MULTILINE)


@dataclass(frozen=True)
class Target:
    name: str
    keel_root: Path
    keelc: Path
    keel_runner: Path
    go_runner: Path
    driver_packages: dict[str, str]

    def missing_packages(self):
        return [package for protocol, package in self.driver_packages.items()
                if protocol in ACTIVE_KEEL_DRIVERS
                and not (self.keel_root / package.replace(".", "/") / f"{protocol}.keel").is_file()]

    def stage_keel_runner(self, directory):
        for name in ("std", "x"):
            bundled = self.keel_root / name
            if bundled.is_dir():
                (directory / name).symlink_to(bundled, target_is_directory=True)
        if self.keel_runner != BUILTIN_RUNNER:
            return self.keel_runner

        project = self.keel_runner.parents[1]
        shutil.copy2(project / "keel.mod", directory)
        source_dir = directory / "src"
        shutil.copytree(self.keel_runner.parent, source_dir)
        for protocol in OPTIONAL_DRIVERS:
            if protocol not in self.driver_packages:
                adapter = f"{protocol}_runner.keel"
                shutil.copy2(project / "unbound" / adapter, source_dir / adapter)
                (source_dir / f"{protocol}_state.keel").unlink()
        for path in source_dir.glob("*.keel"):
            source = path.read_text(encoding="utf-8")
            bound = DRIVER_DECLARATION.sub(
                lambda match: match[1] + self.driver_packages.get(match[3], match[2]), source,
            )
            if bound != source:
                if path.stem in ("pg_state", "redis_state") and "\npackage x." in bound:
                    # The x drivers store session state in std.mem.UnsafeCell.
                    bound = bound.replace("client.state.value.wire", "client.state.get().wire")
                path.write_text(bound, encoding="utf-8")
        return source_dir / self.keel_runner.name


def _path(value, base=ROOT, *, executable=False):
    path = Path(os.path.expandvars(value)).expanduser()
    if executable and not path.is_absolute() and len(path.parts) == 1:
        found = shutil.which(value)
        if found:
            return Path(found).absolute()
    return (base / path).resolve()


def resolve_target(name=None, keelc=None):
    config = Path(os.environ.get("TCK_TARGETS_FILE", ROOT / "tck.targets.json")).expanduser().resolve()
    try:
        document = json.loads(config.read_text(encoding="utf-8"))
        if document["schema_version"] != "1.0":
            raise ValueError("expected schema_version 1.0")
        name = name or os.environ.get("TCK_DRIVER_TARGET") or document["default"]
        bindings = document["targets"]
        if name not in bindings:
            raise SchemaError(f"unknown driver target {name!r}")
        binding = bindings[name]
        root = _path(os.environ.get("TCK_KEEL_ROOT") or binding["keel_root"], config.parent)
        compiler_override = keelc or os.environ.get("TCK_KEELC") or os.environ.get("KEELC")
        compiler = compiler_override or binding["keelc"].replace("${keel_root}", str(root))
        packages = binding.get("driver_packages", {})
        if not isinstance(packages, dict) or any(
            protocol not in PROTOCOLS
            or package not in ({"std.http"} if protocol == "http" else {f"std.{protocol}", f"x.{protocol}"})
            for protocol, package in packages.items()
        ):
            raise ValueError("invalid driver_packages binding")
        return Target(
            name, root, _path(compiler, Path.cwd() if compiler_override else config.parent, executable=True),
            _path(os.environ.get("TCK_KEEL_RUNNER") or binding["keel_runner"], config.parent),
            _path(os.environ.get("TCK_GO_RUNNER") or binding["go_runner"], config.parent),
            packages,
        )
    except SchemaError:
        raise
    except (KeyError, ValueError, TypeError, OSError) as exc:
        raise SchemaError(f"{config}: invalid target binding: {exc}") from exc
