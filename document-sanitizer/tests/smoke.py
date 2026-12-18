"""Run entirely with synthetic inputs in a disposable employee workspace."""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "sanitizer.py"


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Demo:
    def __init__(self, root):
        self.root = root / "employee"
        self.root.mkdir()
        self.key = os.urandom(32)
        path = root / "test-key"
        path.write_bytes(self.key)
        path.chmod(0o600)
        self.env = {
            "DS_WORKSPACE": str(self.root),
            "DS_ACCOUNT": "test",
            "DS_PRIVATE_MODEL": "1",
            "DS_KEY_FILE": str(path),
        }

    def call(self, *args, reply=None, grant="", success=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith("DS_")}
        proc = subprocess.run(
            [sys.executable, "-B", CLI, *args],
            input=encode(reply),
            env={**env, **self.env, "DS_GRANT": grant},
            check=False,
            capture_output=True,
            timeout=60,
        )
        if (proc.returncode == 0) != success:
            raise AssertionError((args[0], proc.returncode, proc.stdout[:200], proc.stderr[:100]))
        return json.loads(proc.stdout)

    def grant(self, task, doc, action="restore", recipient=""):
        expiry = int(time.time()) + 90
        who = sha(encode(["test", str(self.root.resolve())]))
        payload = ["approval-v1", who, [task, action, sha(doc), recipient, expiry]]
        return f"{expiry}." + hmac.digest(self.key, encode(payload), "sha256").hex()

    def folder(self, task):
        return self.root / "document-sanitizer-data" / "tasks" / task

    def respond(self, task, terms):
        packet = self.call("next", task)
        for block in packet["blocks"]:
            source = block.pop("text")
            block.update(
                review_required=False,
                entities=[
                    {"text": word, "type": kind, "occurrence": i + 1}
                    for word, kind in terms.items()
                    for i in range(source.count(word))
                ],
            )
        return packet

    def convert(self, filename, terms, *options):
        info = self.call("start", "--input", filename, *options)
        task = info["task_id"]
        for _ in range(info["batches"]):
            self.call("submit", task, reply=self.respond(task, terms))
        self.call("finish", task)
        return self.call("validate", task)


def smoke():
    from importlib import import_module

    for name in ("pdfplumber", "openpyxl", "cryptography", "defusedxml", "yaml"):
        import_module(name)
    with tempfile.TemporaryDirectory() as tmp:
        demo = Demo(Path(tmp).resolve())
        (demo.root / "sample.txt").write_text(
            "甲方：星湖示例公司\n项目负责人：林青\n金额：人民币397万元\n电话：13800000000",
            encoding="utf8",
        )
        report = demo.convert("sample.txt", {"星湖示例公司": "ORG", "林青": "PERSON"})
        task = report["task_id"]
        folder = demo.folder(task)
        if (
            report["statistics"]["total_matches"] != 4
            or report["validation"] != "passed"
            or report["export_allowed"]
        ):
            raise RuntimeError("VALIDATION_CHECK_FAILED")
        if "林青".encode() in (folder / "mapping.enc").read_bytes() or (folder / "work").exists():
            raise RuntimeError("STORAGE_CHECK_FAILED")
        result = "请 [PERSON_001] 联系 [ORG_001]。".encode()
        (demo.root / "result.md").write_bytes(result)
        restored = demo.call(
            "restore", task, "--result", "result.md", grant=demo.grant(task, result)
        )
        if (demo.root / restored["file"]).read_bytes() != "请 林青 联系 星湖示例公司。".encode():
            raise RuntimeError("RESTORE_CHECK_FAILED")
    print(
        '{"self_test":"passed","model":"simulated","authorization":"simulated","formats":["txt","md","docx","xlsx","pdf"]}'
    )


if __name__ == "__main__":
    smoke()
