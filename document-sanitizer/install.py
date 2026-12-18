"""Copy a verified, already unpacked distribution into one employee's discovery root."""

import argparse
import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = "document-sanitizer"


def locked():
    for row in (HERE / "requirements.lock").read_text().splitlines():
        name, version = row.split("==")
        try:
            if importlib.metadata.version(name) != version:
                return False
        except importlib.metadata.PackageNotFoundError:
            return False
    return True


def check(path, interpreter):
    subprocess.run([interpreter, "-B", path / "tests/smoke.py"], cwd=path, check=True, timeout=120)


def python_for(path):
    private = path / ".runtime/bin/python"
    return private if private.is_file() else Path(sys.executable)


def signature(path):
    value = hashlib.sha256()
    for file in sorted(path.rglob("*")):
        if set(file.relative_to(path).parts) & {".runtime", "__pycache__", ".DS_Store"}:
            continue
        if file.is_symlink():
            raise SystemExit("UNSAFE_SOURCE")
        if file.is_file():
            value.update(file.relative_to(path).as_posix().encode() + b"\x00")
            value.update(hashlib.sha256(file.read_bytes()).digest())
    return value.digest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skills-dir", required=True, type=Path)
    parser.add_argument("--install-deps", action="store_true")
    parser.add_argument("--upgrade", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if os.name != "posix" or not (3, 10) <= sys.version_info[:2] <= (3, 13):
        raise SystemExit("UNSUPPORTED_RUNTIME")
    root = args.skills_dir.resolve()
    if root.is_relative_to(HERE):
        raise SystemExit("INVALID_DESTINATION")
    root.mkdir(parents=True, exist_ok=True)
    target = root / NAME
    if target.is_symlink():
        raise SystemExit("UNSAFE_DESTINATION")
    source_hash = signature(HERE)
    if target.exists() and signature(target) == source_hash:
        check(target, python_for(target))
        print("ALREADY_INSTALLED")
        return
    if target.exists() and not args.upgrade:
        raise SystemExit("UPGRADE_REQUIRES_EXPLICIT_FLAG")
    if target.exists() and (
        not (target / "SKILL.md").is_file()
        or "name: document-sanitizer" not in (target / "SKILL.md").read_text()
    ):
        raise SystemExit("UNRELATED_DESTINATION")
    if not locked() and not args.install_deps:
        raise SystemExit("LOCKED_DEPENDENCIES_REQUIRED")
    with tempfile.TemporaryDirectory(prefix=".ds-install-", dir=root) as tmp:
        stage = Path(tmp) / "new"
        old = Path(tmp) / "previous"
        shutil.copytree(
            HERE, stage, ignore=shutil.ignore_patterns(".runtime", "__pycache__", ".DS_Store")
        )
        if not locked():
            venv.create(stage / ".runtime", with_pip=True)
            subprocess.run(
                [
                    python_for(stage),
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--only-binary=:all:",
                    "-r",
                    stage / "requirements.lock",
                ],
                check=True,
            )
        check(stage, python_for(stage))
        if target.exists():
            target.rename(old)
        try:
            stage.rename(target)
            check(target, python_for(target))
        except BaseException:
            if target.exists() and not stage.exists():
                target.rename(stage)
            if old.exists():
                old.rename(target)
            raise
    print(
        json.dumps(
            {
                "installed": NAME,
                "version": "1.0.0",
                "runtime": "private" if (target / ".runtime").is_dir() else "preinstalled",
                "discovery": "verify_with_host",
            }
        )
    )


if __name__ == "__main__":
    main()
