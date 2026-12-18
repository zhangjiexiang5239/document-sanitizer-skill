"""Build a deterministic archive with just the portable runtime and its smoke test."""

import hashlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
source = ROOT / "document-sanitizer"
dest = ROOT / "dist/document-sanitizer-v1.0.0.zip"
dest.parent.mkdir(exist_ok=True)
paths = [
    "INSTALL.md",
    "SKILL.md",
    "agents/openai.yaml",
    "assets/dictionary.json",
    "assets/policy.yaml",
    "install.py",
    "references/host.md",
    "references/recognition.md",
    "requirements.lock",
    "scripts/engine.py",
    "scripts/formats.py",
    "scripts/sanitizer.py",
    "scripts/storage.py",
    "tests/smoke.py",
]
with zipfile.ZipFile(dest, "w") as archive:
    for relative in paths:
        item = source / relative
        if not item.is_file() or item.resolve() != item:
            raise ValueError(relative)
        info = zipfile.ZipInfo("document-sanitizer/" + relative)
        info.external_attr = 0o100644 << 16
        archive.writestr(
            info, item.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9
        )
with zipfile.ZipFile(dest) as archive:
    assert archive.testzip() is None
checksum = hashlib.sha256(dest.read_bytes()).hexdigest()
dest.with_suffix(".zip.sha256").write_text(f"{checksum}  {dest.name}\n")
print(dest, dest.stat().st_size, checksum)
