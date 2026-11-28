"""Resolve and stage build inputs for the bundled Keel driver bindings."""

from dataclasses import dataclass, field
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
PACKAGE_NAMESPACES = ("std", "x")
SQL_DRIVERS = {"x.pg", "x.redis", "x.mysql", "x.sqlite"}
DRIVER_DECLARATION = re.compile(r"^((?:import|package) )((?:std|x)\.(pg|redis|mysql|kafka|sqlite))\b", re.MULTILINE)


@dataclass(frozen=True)
class Target:
    name: str
    keel_root: Path
    keelc: Path
    keel_runner: Path
    go_runner: Path
    driver_packages: dict[str, str]
    keel_data_root: Path | None = None
    package_roots: dict[str, Path] = field(default_factory=dict)

    @property
    def resolved_package_roots(self) -> dict[str, Path]:
        x_checkout = self.keel_data_root or self.keel_root
        return {"std": self.keel_root / "std", "x": x_checkout / "x"} | self.package_roots

    def missing_packages(self):
        roots = self.resolved_package_roots
        packages = [package for protocol, package in self.driver_packages.items()
                    if protocol in ACTIVE_KEEL_DRIVERS]
        if (self.keel_data_root is not None and SQL_DRIVERS.intersection(packages)
                and roots["x"].resolve() == (self.keel_data_root / "x").resolve()):
            packages.append("x.sql")

        missing = []
        for package in packages:
            namespace, _, name = package.partition(".")
            if not (roots[namespace] / name / f"{name}.keel").is_file():
                missing.append(package)
        return missing

    def stage_keel_runner(self, directory):
        project = self.keel_runner.parents[1]
        mysql_namespace, _, _ = self.driver_packages.get("mysql", "").partition(".")
        for name, bundled in self.resolved_package_roots.items():
            if not bundled.is_dir():
                continue
            staged = directory / name
            if self.keel_runner == BUILTIN_RUNNER and name == mysql_namespace and (bundled / "mysql").is_dir():
                # Add the TCK metadata accessor to a private build copy of MySQL.
                mysql = staged / "mysql"
                shutil.copytree(bundled / "mysql", mysql)
                for package in bundled.iterdir():
                    if package.name != "mysql":
                        (staged / package.name).symlink_to(package, target_is_directory=package.is_dir())
                extension = project / "driver_extensions" / "tck_stream_metadata.keel"
                source = extension.read_text(encoding="utf-8").replace("package x.mysql", f"package {name}.mysql", 1)
                (mysql / extension.name).write_text(source, encoding="utf-8")
                with (mysql / "mysql.keel").open("a", encoding="utf-8") as source:
                    source.write("\nimport tck_stream_metadata\n")
            else:
                staged.symlink_to(bundled, target_is_directory=True)
        if self.keel_runner != BUILTIN_RUNNER:
            return self.keel_runner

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
                path.write_text(bound, encoding="utf-8")
        return source_dir / self.keel_runner.name


def _path(value, base=ROOT, *, executable=False):
    path = Path(os.path.expandvars(value)).expanduser()
    if executable and not path.is_absolute() and len(path.parts) == 1:
        found = shutil.which(value)
        if found:
            return Path(found).absolute()
    return (base / path).resolve()


def _package_root_path(value, field_name, base, keel_root, keel_data_root=None):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"{field_name} must be a non-empty path string")
    if "${keel_data_root}" in value:
        if keel_data_root is None:
            raise ValueError(f"{field_name} requires keel_data_root or TCK_KEEL_DATA_ROOT")
        value = value.replace("${keel_data_root}", str(keel_data_root))
    return _path(value.replace("${keel_root}", str(keel_root)), base)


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
        data_root = None
        if "keel_data_root" in binding:
            data_root = _package_root_path(binding["keel_data_root"], "keel_data_root", config.parent, root)
        if data_override := os.environ.get("TCK_KEEL_DATA_ROOT"):
            data_root = _package_root_path(data_override, "TCK_KEEL_DATA_ROOT", config.parent, root)
        namespaces = binding.get("package_roots", {})
        if not isinstance(namespaces, dict) or namespaces.keys() - PACKAGE_NAMESPACES:
            raise ValueError("package_roots must be an object with only 'std' and/or 'x' keys")
        package_roots = {
            namespace: _package_root_path(value, f"package_roots.{namespace}", config.parent, root, data_root)
            for namespace, value in namespaces.items()
        }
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
            packages, keel_data_root=data_root, package_roots=package_roots,
        )
    except SchemaError:
        raise
    except (KeyError, ValueError, TypeError, OSError) as exc:
        raise SchemaError(f"{config}: invalid target binding: {exc}") from exc
