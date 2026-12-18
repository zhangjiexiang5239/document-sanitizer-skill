"""Exercise the released ZIP, not the original source directory."""

import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

archive = Path(__file__).resolve().parents[1] / "dist/document-sanitizer-v1.0.0.zip"
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    with zipfile.ZipFile(archive) as z:
        z.extractall(folder / "unpack")
    script = folder / "unpack/document-sanitizer/install.py"
    installed = folder / "skills/document-sanitizer"

    def run(*flags, expect=True):
        proc = subprocess.run(
            [sys.executable, script, "--skills-dir", folder / "skills", *sys.argv[1:], *flags],
            check=False,
            capture_output=True,
            text=True,
            cwd=folder,
        )
        if expect != (proc.returncode == 0):
            raise RuntimeError(proc.stdout[-300:], proc.stderr[-500:])
        return proc.stdout + proc.stderr

    print(run().splitlines()[-1])
    assert "ALREADY_INSTALLED" in run()
    (installed / "SKILL.md").write_text((installed / "SKILL.md").read_text() + "\n")
    assert "UPGRADE_REQUIRES_EXPLICIT_FLAG" in run(expect=False)
    run("--upgrade")
    original = (installed / "scripts/engine.py").read_bytes()
    (script.parent / "scripts/engine.py").write_bytes(b"raise RuntimeError()")
    run("--upgrade", expect=False)
    assert (installed / "scripts/engine.py").read_bytes() == original
    print("Install, repeat, explicit upgrade and preservation after failed self-test passed.")
