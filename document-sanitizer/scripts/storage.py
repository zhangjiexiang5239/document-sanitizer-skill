"""All paths are scoped to one host-supplied employee workspace (POSIX)."""

import fcntl
import hmac
import os
import re
import shutil
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from engine import decode, digest, encode
from formats import Stop, require

TASK = re.compile(r"task_[a-f0-9]{32}")


def read(path, limit=16_000_000):
    require(path.is_file() and not path.is_symlink(), "UNSAFE_FILE")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "UNSAFE_FILE")
        data = file.read(limit + 1)
        require(len(data) <= limit, "FILE_LIMIT")
        return data


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, prefix=".tmp-") as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def directory(path):
    path.mkdir(exist_ok=True, mode=0o700)
    require(
        not path.is_symlink()
        and path.is_dir()
        and path.stat().st_uid == os.geteuid()
        and path.stat().st_mode & 0o077 == 0,
        "UNSAFE_DIRECTORY",
    )
    return path


@contextmanager
def exclusive(path):
    require(not path.is_symlink() and path.is_dir(), "INVALID_TASK")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("TASK_BUSY") from None
        yield
    finally:
        os.close(fd)


class Space:
    def __init__(self):
        workspace = os.getenv("DS_WORKSPACE")
        account = os.getenv("DS_ACCOUNT")
        require(workspace and account and Path(workspace).is_absolute(), "HOST_CONTEXT_REQUIRED")
        self.root = Path(workspace).resolve(strict=True)
        require(self.root != Path("/") and self.root.is_dir(), "INVALID_ROOT")
        self.owner = digest(encode([account, str(self.root)]))
        self.data = directory(self.root / "document-sanitizer-data")
        self.tasks = directory(self.data / "tasks")
        self.key = None
        if os.getenv("DS_KEY_FILE"):
            path = Path(os.environ["DS_KEY_FILE"])
            require(
                path.is_absolute()
                and not path.resolve().is_relative_to(self.root)
                and path.stat().st_mode & 0o077 == 0,
                "UNSAFE_KEY",
            )
            self.key = read(path, 32)
            require(len(self.key) == 32, "INVALID_KEY")

    def source(self, value):
        path = self.root / value
        require(
            ".." not in path.parts
            and path.is_relative_to(self.root)
            and not path.is_relative_to(self.data)
            and path.resolve() == path,
            "OUTSIDE_INPUT",
        )
        return path

    def task(self, name):
        require(TASK.fullmatch(name), "INVALID_TASK")
        return self.tasks / name

    def signature(self, label, data):
        msg = encode([label, self.owner, data])
        return hmac.digest(self.key, msg, "sha256").hex() if self.key else digest(msg)

    def save(self, task, name, record):
        body = {**record, "task_id": task.name, "owner": self.owner, "sealed": self.key is not None}
        body["signature"] = self.signature(name, body)
        atomic(task / name, encode(body))
        return body

    def load(self, task, name):
        obj = decode(read(task / name))
        sig = obj.pop("signature")
        require(
            obj.get("owner") == self.owner
            and obj.get("task_id") == task.name
            and obj.get("sealed") == (self.key is not None)
            and hmac.compare_digest(sig, self.signature(name, obj)),
            "INVALID_TASK_RECORD",
        )
        require(obj["expires"] > time.time(), "EXPIRED")
        return obj

    def approve(self, task, action, content, recipient):
        # Host signs a short-lived decision after confirming task and document provenance.
        if not self.key or not os.getenv("DS_GRANT"):
            return False
        try:
            stamp, tag = os.environ["DS_GRANT"].split(".")
            expiry = int(stamp)
            scope = [task.name, action, digest(content), recipient, expiry]
            return time.time() < expiry <= time.time() + 300 and hmac.compare_digest(
                tag, self.signature("approval-v1", scope)
            )
        except (ValueError, TypeError):
            return False

    def encrypt(self, task, mapping):
        nonce = os.urandom(12)
        aad = encode(["mapping-v1", self.owner, task.name])
        key = hmac.digest(self.key, b"mapping-v1", "sha256")
        return nonce + AESGCM(key).encrypt(nonce, encode(mapping), aad)

    def decrypt(self, task):
        blob = read(task / "mapping.enc")
        key = hmac.digest(self.key, b"mapping-v1", "sha256")
        try:
            plain = AESGCM(key).decrypt(
                blob[:12], blob[12:], encode(["mapping-v1", self.owner, task.name])
            )
            return decode(plain)
        except Exception:  # noqa: BLE001 - do not expose document fragments in errors
            raise Stop("INVALID_MAPPING") from None

    def cleanup(self):
        # Only delete internal intermediates and expired maps. Retain employee outputs.
        for task in self.tasks.iterdir():
            if not TASK.fullmatch(task.name) or task.is_symlink():
                continue
            try:
                with exclusive(task):
                    work = task / "work"
                    if work.is_dir() and (
                        time.time() - work.stat().st_mtime > 86400
                        or (task / "report.json").exists()
                    ):
                        shutil.rmtree(work)
                    if (task / "mapping.enc").exists():
                        if (task / "report.json").is_file():
                            try:
                                self.load(task, "report.json")
                            except Stop as error:
                                if str(error) == "EXPIRED":
                                    (task / "mapping.enc").unlink()
                        elif time.time() - (task / "mapping.enc").lstat().st_mtime > 86400:
                            (task / "mapping.enc").unlink()
                    for path in task.glob(".tmp-*"):
                        path.unlink(missing_ok=True)
            except (OSError, Stop, ValueError, KeyError, TypeError):
                continue
