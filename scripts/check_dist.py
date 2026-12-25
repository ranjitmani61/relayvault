"""Check the exact contents of a fresh RelayVault wheel and sdist before distribution."""

import argparse
import hashlib
import re
import stat
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
PREFIX = f"relayvault-{VERSION}"
MARKER = b"<!-- mcp-name: io.github.ranjitmani61/relayvault -->"

# Deliberately independent of Hatch's glob rules. A new module or evidence file
# must be reviewed before it can enter the release.
MODULES = {
    f"relayvault/{module}.py"
    for module in (
        "__init__ access cli configuration contracts crypto engine files maintenance mcp_server providers redaction rest_api strict_json"
    ).split()
}
SOURCE = set(
    """
    .dockerignore .gitignore Dockerfile LICENSE README.md demo_multi_model.py pyproject.toml
    requirements.lock requirements-dev.lock requirements.txt server.json
    scripts/benchmark.py scripts/check_dist.py scripts/continuity_demo.py scripts/detection_eval.py
    scripts/docker_smoke.py scripts/mcp2_smoke.py scripts/redaction_report.py scripts/upgrade_smoke.py
    scripts/rest_smoke.py scripts/isolation_smoke.py scripts/heldout.py tests/test_boundaries.py tests/test_integrity_rc2.py tests/test_files_rc2.py tests/test_formats.py
    scripts/release_holdout.py scripts/provider_smoke.py scripts/rc2_upgrade_smoke.py
    tests/test_configuration.py tests/test_disclosure_rc3.py
    scripts/wheel_smoke.py tests/conftest.py tests/detection_cases.py tests/redaction_corpus.py
    tests/test_continuity.py tests/test_detection.py tests/test_hardening.py tests/test_providers.py
    tests/test_recovery.py tests/test_relayvault.py docs/evidence/base-benchmark.json
    docs/evidence/base-detection.json docs/evidence/candidate-benchmark.json docs/evidence/candidate-detection.json
    """.split()
)


def require(ok: bool, message: str) -> None:
    if not ok:
        raise SystemExit(f"Distribution check failed. {message}")


def check_metadata(raw: bytes) -> None:
    fields = BytesParser().parsebytes(raw, headersonly=True)
    require(
        fields["Name"] == "relayvault" and fields["Version"] == VERSION, "Package name or version mismatch"
    )
    require(MARKER in raw.splitlines(), "Missing PyPI MCP ownership marker")


def check_paths(paths: list[str], expected: set[str]) -> None:
    require(len(paths) == len(set(paths)), "Duplicate archive member")
    require(set(paths) == expected, "Missing or unapproved archive paths. Review the build and allowlist.")


def check_wheel(path: Path) -> None:
    info = f"{PREFIX}.dist-info"
    files = {"METADATA", "RECORD", "WHEEL", "entry_points.txt", "licenses/LICENSE"}
    with zipfile.ZipFile(path) as wheel:
        check_paths(wheel.namelist(), MODULES | {f"{info}/{name}" for name in files})
        for item in wheel.infolist():
            require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG), "Non-file wheel entry")
        check_metadata(wheel.read(f"{info}/METADATA"))
        for name in MODULES:
            require(wheel.read(name) == (ROOT / name).read_bytes(), "Wheel and checkout modules differ")


def check_sdist(path: Path) -> None:
    docs = {
        f"docs/{p.name}" for p in (ROOT / "docs").glob("*.md") if re.fullmatch(r"[A-Z][A-Z0-9_-]*", p.stem)
    }
    docs.update(name for name in ("CONTRIBUTING.md", "SECURITY.md") if (ROOT / name).exists())
    with tarfile.open(path, "r:gz") as archive:
        expected = SOURCE | MODULES | docs | {"PKG-INFO"}
        check_paths(archive.getnames(), {f"{PREFIX}/{name}" for name in expected})
        for item in archive.getmembers():
            require(item.isfile(), "Non-file sdist entry")
            name = item.name.removeprefix(f"{PREFIX}/")
            with archive.extractfile(item) as source:
                if name == "PKG-INFO":
                    check_metadata(source.read())
                else:
                    require(
                        source.read() == (ROOT / name).read_bytes(), "Source archive differs from checkout"
                    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directory", type=Path, help="Fresh build directory containing only the wheel and sdist"
    )
    directory = parser.parse_args().directory
    require(directory.is_dir(), "Expected an existing build directory")
    require(
        f'__version__ = "{VERSION}"' in (ROOT / "relayvault/__init__.py").read_text().splitlines(),
        "Package version differs from pyproject.toml",
    )
    wheel = directory / f"{PREFIX}-py3-none-any.whl"
    source = directory / f"{PREFIX}.tar.gz"
    require(set(directory.iterdir()) == {wheel, source}, "Expected exactly one candidate wheel and sdist")
    for path, check in ((wheel, check_wheel), (source, check_sdist)):
        require(path.is_file() and not path.is_symlink(), "Expected a regular distribution file")
        check(path)
        with path.open("rb") as file:
            print(hashlib.file_digest(file, "sha256").hexdigest(), path.name, sep="  ")


if __name__ == "__main__":
    main()
