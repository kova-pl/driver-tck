"""Resolve and stage build inputs for the bundled Kova driver bindings."""

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil

from .models import PROTOCOLS, ROOT
from .validator import SchemaError

BUILTIN_RUNNER = ROOT / "runners/kova/src/main.kova"
ACTIVE_KOVA_DRIVERS = PROTOCOLS
OPTIONAL_DRIVERS = ("mysql", "kafka", "sqlite")
PACKAGE_NAMESPACES = ("std", "x")
SQL_DRIVERS = {"x.pg", "x.redis", "x.mysql", "x.sqlite"}
DRIVER_DECLARATION = re.compile(r"^((?:import|package) )((?:std|x)\.(pg|redis|mysql|kafka|sqlite))\b", re.MULTILINE)
LEGACY_TARGET_ALIASES = {
    "keel-stdlib-compat": "kova-stdlib-compat",
    "keel-x": "kova-x",
    "keel-data": "kova-data",
}


def _copy_with_keel_compat_mirrors(src_dir: Path, dst_dir: Path) -> None:
    shutil.copytree(src_dir, dst_dir)
    for kova_file in list(dst_dir.rglob("*.kova")):
        if kova_file.name == "mod.kova":
            continue
        compat = kova_file.with_suffix(".keel")
        if not compat.exists():
            shutil.copy2(kova_file, compat)


@dataclass(frozen=True)
class Target:
    name: str
    kova_root: Path
    kova: Path
    kova_runner: Path
    go_runner: Path
    driver_packages: dict[str, str]
    kova_data_root: Path | None = None
    package_roots: dict[str, Path] = field(default_factory=dict)

    @property
    def keel_root(self) -> Path:
        return self.kova_root

    @property
    def keelc(self) -> Path:
        return self.kova

    @property
    def keel_runner(self) -> Path:
        return self.kova_runner

    @property
    def keel_data_root(self) -> Path | None:
        return self.kova_data_root

    @property
    def resolved_package_roots(self) -> dict[str, Path]:
        x_checkout = self.kova_data_root or self.kova_root
        return {"std": self.kova_root / "std", "x": x_checkout / "x"} | self.package_roots

    def missing_packages(self):
        roots = self.resolved_package_roots
        packages = [package for protocol, package in self.driver_packages.items()
                    if protocol in ACTIVE_KOVA_DRIVERS]
        if SQL_DRIVERS.intersection(packages):
            packages.append("x.sql")

        missing = []
        for package in packages:
            namespace, _, name = package.partition(".")
            pkg_dir = roots[namespace] / name
            if not ((pkg_dir / f"{name}.kova").is_file() or (pkg_dir / f"{name}.keel").is_file()):
                missing.append(package)
        return missing

    def stage_kova_runner(self, directory: Path) -> Path:
        project = self.kova_runner.parents[1]
        mysql_namespace, _, _ = self.driver_packages.get("mysql", "").partition(".")
        for name, bundled in self.resolved_package_roots.items():
            if not bundled.is_dir():
                continue
            staged = directory / name
            has_kova_sources = any(p.name != "mod.kova" for p in bundled.rglob("*.kova"))
            needs_private_mysql = (
                self.kova_runner == BUILTIN_RUNNER and name == mysql_namespace and (bundled / "mysql").is_dir()
            )
            if needs_private_mysql:
                if name == "x" and has_kova_sources:
                    _copy_with_keel_compat_mirrors(bundled, staged)
                else:
                    mysql = staged / "mysql"
                    shutil.copytree(bundled / "mysql", mysql)
                    for package in bundled.iterdir():
                        if package.name != "mysql":
                            (staged / package.name).symlink_to(package, target_is_directory=package.is_dir())
                mysql = staged / "mysql"
                extension = project / "driver_extensions" / "tck_stream_metadata.kova"
                source = extension.read_text(encoding="utf-8").replace("package x.mysql", f"package {name}.mysql", 1)
                (mysql / extension.name).write_text(source, encoding="utf-8")
                (mysql / "tck_stream_metadata.keel").write_text(source, encoding="utf-8")
                for entry_name in ("mysql.kova", "mysql.keel"):
                    entry_file = mysql / entry_name
                    if entry_file.is_file():
                        with entry_file.open("a", encoding="utf-8") as handle:
                            handle.write("\nimport tck_stream_metadata\n")
            elif name == "x" and has_kova_sources:
                _copy_with_keel_compat_mirrors(bundled, staged)
            else:
                staged.symlink_to(bundled, target_is_directory=True)
        if self.kova_runner != BUILTIN_RUNNER:
            return self.kova_runner

        manifest = project / "mod.kova"
        if manifest.is_file():
            shutil.copy2(manifest, directory / "mod.kova")
        source_dir = directory / "src"
        shutil.copytree(self.kova_runner.parent, source_dir)
        for protocol in OPTIONAL_DRIVERS:
            if protocol not in self.driver_packages:
                adapter = f"{protocol}_runner.kova"
                shutil.copy2(project / "unbound" / adapter, source_dir / adapter)
                state_file = source_dir / f"{protocol}_state.kova"
                if state_file.exists():
                    state_file.unlink()
        for path in sorted(source_dir.glob("*.kova")):
            source = path.read_text(encoding="utf-8")
            bound = DRIVER_DECLARATION.sub(
                lambda match: match[1] + self.driver_packages.get(match[3], match[2]), source,
            )
            if bound != source:
                path.write_text(bound, encoding="utf-8")
            shutil.copy2(path, path.with_suffix(".keel"))
        return source_dir / self.kova_runner.name

    def stage_keel_runner(self, directory: Path) -> Path:
        return self.stage_kova_runner(directory)


def _path(value, base=ROOT, *, executable=False):
    path = Path(os.path.expandvars(value)).expanduser()
    if executable and not path.is_absolute() and len(path.parts) == 1:
        found = shutil.which(value)
        if found:
            return Path(found).absolute()
    return (base / path).resolve()


def _expand_placeholders(value: str, root: Path, data_root: Path | None = None, *, field_name: str = "path") -> str:
    if "${kova_data_root}" in value or "${keel_data_root}" in value:
        if data_root is None:
            raise ValueError(f"{field_name} requires kova_data_root or TCK_KOVA_DATA_ROOT")
        value = value.replace("${kova_data_root}", str(data_root)).replace("${keel_data_root}", str(data_root))
    return value.replace("${kova_root}", str(root)).replace("${keel_root}", str(root))


def _package_root_path(value, field_name, base, kova_root, kova_data_root=None):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"{field_name} must be a non-empty path string")
    return _path(_expand_placeholders(value, kova_root, kova_data_root, field_name=field_name), base)


def resolve_target(name=None, compiler=None):
    config = Path(os.environ.get("TCK_TARGETS_FILE", ROOT / "tck.targets.json")).expanduser().resolve()
    try:
        document = json.loads(config.read_text(encoding="utf-8"))
        if document["schema_version"] != "1.0":
            raise ValueError("expected schema_version 1.0")
        requested = name or os.environ.get("TCK_DRIVER_TARGET") or document["default"]
        bindings = document["targets"]
        resolved_name = requested if requested in bindings else LEGACY_TARGET_ALIASES.get(requested, requested)
        if resolved_name not in bindings:
            raise SchemaError(f"unknown driver target {requested!r}")
        binding = bindings[resolved_name]
        raw_root = (
            os.environ.get("TCK_KOVA_ROOT")
            or os.environ.get("TCK_KEEL_ROOT")
            or binding.get("kova_root")
            or binding["keel_root"]
        )
        root = _path(raw_root, config.parent)
        data_root = None
        if "kova_data_root" in binding:
            data_root = _package_root_path(binding["kova_data_root"], "kova_data_root", config.parent, root)
        elif "keel_data_root" in binding:
            data_root = _package_root_path(binding["keel_data_root"], "keel_data_root", config.parent, root)
        if data_override := (os.environ.get("TCK_KOVA_DATA_ROOT") or os.environ.get("TCK_KEEL_DATA_ROOT")):
            data_root = _package_root_path(data_override, "TCK_KOVA_DATA_ROOT", config.parent, root)
        namespaces = binding.get("package_roots", {})
        if not isinstance(namespaces, dict) or namespaces.keys() - PACKAGE_NAMESPACES:
            raise ValueError("package_roots must be an object with only 'std' and/or 'x' keys")
        package_roots = {
            namespace: _package_root_path(value, f"package_roots.{namespace}", config.parent, root, data_root)
            for namespace, value in namespaces.items()
        }
        compiler_override = (
            compiler
            or os.environ.get("TCK_KOVA_BIN")
            or os.environ.get("KOVA_BIN")
            or os.environ.get("TCK_KEELC")
            or os.environ.get("KEELC")
        )
        raw_compiler = binding.get("kova") or binding["keelc"]
        selected_compiler = compiler_override or _expand_placeholders(raw_compiler, root, data_root, field_name="kova")
        raw_runner = (
            os.environ.get("TCK_KOVA_RUNNER")
            or os.environ.get("TCK_KEEL_RUNNER")
            or binding.get("kova_runner")
            or binding["keel_runner"]
        )
        packages = binding.get("driver_packages", {})
        if not isinstance(packages, dict) or any(
            protocol not in PROTOCOLS
            or package not in ({"std.http"} if protocol == "http" else {f"std.{protocol}", f"x.{protocol}"})
            for protocol, package in packages.items()
        ):
            raise ValueError("invalid driver_packages binding")
        return Target(
            resolved_name,
            root,
            _path(selected_compiler, Path.cwd() if compiler_override else config.parent, executable=True),
            _path(raw_runner, config.parent),
            _path(os.environ.get("TCK_GO_RUNNER") or binding["go_runner"], config.parent),
            packages,
            kova_data_root=data_root,
            package_roots=package_roots,
        )
    except SchemaError:
        raise
    except (KeyError, ValueError, TypeError, OSError) as exc:
        raise SchemaError(f"{config}: invalid target binding: {exc}") from exc
