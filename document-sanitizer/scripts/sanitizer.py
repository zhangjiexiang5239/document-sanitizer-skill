"""Document Sanitizer CLI. Only 'next' returns any original text."""

import argparse
import logging
import os
import re
import secrets
import shutil
import sys
import time
import warnings

from engine import (
    PLACEHOLDER,
    TOKEN,
    Policy,
    batches,
    decode,
    digest,
    encode,
    evidence,
    packet,
    transform,
)
from formats import Stop, check_text, parse, require
from storage import Space, atomic, directory, exclusive, read

VERSION = "1.0.0"
MAX_RETRIES = 3


def error_status(code):
    return {
        "status": "review_required"
        if code in {"REVIEW_REQUIRED", "AMBIGUOUS_SPAN", "RESIDUAL_VALUE", "RESIDUAL_PATTERN"}
        else "blocked",
        "validation": "failed",
        "export_allowed": False,
        "warnings": [code],
    }


def fail_job(space, task, code):
    report = {
        **error_status(code),
        "expires": int(time.time() + 86400),
        "output": {"sanitized_file": None, "restorable": False},
    }
    for name in ["mapping.enc", "sanitized.md"]:
        (task / name).unlink(missing_ok=True)
    space.save(task, "report.json", report)
    if (task / "work").is_dir():
        shutil.rmtree(task / "work")
    return {**report, "task_id": task.name}


def material(space, options):
    source = space.source(options["input"])
    raw = read(source)
    extra = decode(read(space.source(options["terms"]), 64000)) if options.get("terms") else None
    policy = Policy(extra)
    text = parse(raw, source.suffix.lower())
    require(not PLACEHOLDER.search(text), "TOKEN_COLLISION")
    chunks = list(batches(text))
    spans = list(policy.matches(text))
    require(0 < len(chunks) <= 500 and len(spans) < 20000, "WORK_LIMIT")
    identity = digest(encode([digest(raw), digest(text.encode()), policy.fingerprint]))
    return policy, text, chunks, spans, identity, digest(raw)


def progress(task, state):
    return {
        "task_id": task.name,
        "status": "ready" if state["index"] == state["count"] else "recognizing",
        "completed": state["index"],
        "batches": state["count"],
        "export_allowed": False,
    }


def start(space, args):
    space.cleanup()
    task = space.task("task_" + secrets.token_hex(16))
    task.mkdir(mode=0o700)
    with exclusive(task):
        try:
            require(os.getenv("DS_PRIVATE_MODEL") == "1", "PRIVATE_ROUTE_REQUIRED")
            options = {"input": args.input, "terms": args.terms}
            _, _, chunks, _, identity, source_digest = material(space, options)
            directory(task / "work")
            state = {
                "options": options,
                "identity": identity,
                "source_digest": source_digest,
                "spans": [],
                "index": 0,
                "count": len(chunks),
                "expires": int(time.time() + 86400),
                "retries": 0,
                "reversible": bool(space.key and not args.no_restore),
            }
            space.save(task, "work/state.json", state)
            return {
                **progress(task, state),
                "reversible": state["reversible"],
                "warnings": ["NO_PROTECTED_KEY"] if not space.key else [],
            }
        except Stop as e:
            return fail_job(space, task, str(e))


def pipeline(space, task, args):
    require(os.getenv("DS_PRIVATE_MODEL") == "1", "PRIVATE_ROUTE_REQUIRED")
    require(not (task / "report.json").exists(), "TASK_FINISHED")
    require(not (task / "work").is_symlink(), "UNSAFE_DIRECTORY")
    state = space.load(task, "work/state.json")
    try:
        policy, text, chunks, rules, identity, _ = material(space, state["options"])
        require(identity == state["identity"] and len(chunks) == state["count"], "INPUT_CHANGED")
        index = state["index"]
        if args.command == "finish":
            if index != len(chunks):
                return {**progress(task, state), "warnings": ["INCOMPLETE_BATCHES"]}
            return finish(space, task, state, policy, text, rules)
        if index == len(chunks):
            return progress(task, state)
        request = packet(chunks[index], index + 1, task.name)
        if args.command == "next":
            return request
        try:
            raw = sys.stdin.buffer.read(512001)
            require(len(raw) < 512001, "REPLY_LIMIT")
            spans = evidence(policy, request, decode(raw))
        except Stop as e:
            state["retries"] += 1
            if state["retries"] >= MAX_RETRIES or str(e) in {
                "REVIEW_REQUIRED",
                "RESTRICTED_CONTENT",
            }:
                raise
            space.save(task, "work/state.json", state)
            return {**progress(task, state), "status": "retry", "warnings": [str(e)]}
        state["spans"].extend(spans)
        state.update(index=index + 1, retries=0)
        space.save(task, "work/state.json", state)
        return progress(task, state)
    except Stop as e:
        return fail_job(space, task, str(e))


def finish(space, task, state, policy, text, rules):
    result, mapping, stats = transform(text, policy, rules + state["spans"])
    reversible = bool(mapping and state["reversible"])
    content = result.encode()
    report = {
        "status": "success",
        "validation": "pending",
        "export_allowed": False,
        "policy_version": policy.version,
        "source_digest": state["source_digest"],
        "policy_hash": Policy().fingerprint,
        "expires": int(time.time() + 86400 * policy.days),
        "statistics": stats,
        "sha256": digest(content),
        "output": {"sanitized_file": "sanitized.md", "restorable": reversible},
        "warnings": [] if space.key else ["NO_PROTECTED_KEY"],
    }
    if reversible:
        atomic(task / "mapping.enc", space.encrypt(task, mapping))
    atomic(task / "sanitized.md", content)
    space.save(task, "report.json", report)
    shutil.rmtree(task / "work")
    return {**report, "task_id": task.name}


def verify(task, report):
    policy = Policy()
    require(report["policy_hash"] == policy.fingerprint, "POLICY_CHANGED")
    content = read(task / "sanitized.md")
    require(report["sha256"] == digest(content), "ARTIFACT_CHANGED")
    text = content.decode()
    check_text(text)
    require(not any(policy.matches(PLACEHOLDER.sub("\x00", text))), "RESIDUAL_PATTERN")
    require(len(PLACEHOLDER.findall(text)) == report["statistics"]["total_matches"], "TOKEN_COUNT")
    return content


def validate(space, task, recipient, source):
    report = space.load(task, "report.json")
    require(
        report["output"]["sanitized_file"] == "sanitized.md" and report["validation"] != "failed",
        "NOT_VALIDATABLE",
    )
    report.update(export_allowed=False, validation="pending", status="success")
    report.pop("recipient_hash", None)
    report.pop("grant_expires", None)
    space.save(task, "report.json", report)
    try:
        content = verify(task, report)
        if source:
            require(digest(read(space.source(source))) == report["source_digest"], "INPUT_CHANGED")
        allowed = bool(recipient and source and space.approve(task, "export", content, recipient))
        report.update(
            validation="passed",
            status="success" if allowed else "review_required",
            export_allowed=allowed,
            warnings=[] if allowed else ["EXPORT_NOT_AUTHORIZED"],
        )
        if allowed:
            report.update(
                recipient_hash=digest(recipient.encode()),
                grant_expires=int(os.environ["DS_GRANT"].split(".")[0]),
            )
        if not space.key:
            report["warnings"].append("NO_PROTECTED_KEY")
    except Stop as e:
        report.update(error_status(str(e)))
    space.save(task, "report.json", report)
    return report


def restore(space, task, result):
    report = space.load(task, "report.json")
    require(space.key and report["output"]["restorable"], "NOT_RESTORABLE")
    require(report["validation"] == "passed", "VALIDATE_FIRST")
    verify(task, report)
    path = space.source(result)
    require(path.suffix.lower() == ".md", "EXPECTED_MARKDOWN")
    raw = read(path, 1600000)
    require(space.approve(task, "restore", raw, ""), "RESTORE_AUTH_REQUIRED")
    text = raw.decode("utf-8-sig")
    check_text(text)
    mapping = space.decrypt(task)
    unknown = []

    def replace(match):
        if match.group() not in mapping:
            unknown.append(True)
            return match.group()
        return mapping[match.group()]

    output = TOKEN.sub(replace, text)
    check_text(output)
    damaged = re.search(r"\[[A-Z][A-Z0-9]*[_ -][^\n\]]*", TOKEN.sub("", text))
    dest = directory(space.data / "deliveries") / (task.name + "_" + secrets.token_hex(6))
    dest.mkdir(mode=0o700)
    atomic(dest / "restored.md", output.encode())
    return {
        "task_id": task.name,
        "status": "success",
        "export_allowed": False,
        "file": str((dest / "restored.md").relative_to(space.root)),
        "warnings": ["UNRESOLVED_TOKEN"] if unknown or damaged else [],
    }


def run(args):
    space = Space()
    if args.command == "start":
        return start(space, args)
    if args.command == "list":
        space.cleanup()
        items = []
        for task in sorted(space.tasks.iterdir(), key=lambda p: p.lstat().st_mtime, reverse=True):
            if not task.is_symlink() and (task / "report.json").is_file():
                try:
                    r = space.load(space.task(task.name), "report.json")
                    items.append(
                        {
                            "task_id": task.name,
                            "validation": r["validation"],
                            "restorable": r["output"]["restorable"],
                            "expires": r["expires"],
                        }
                    )
                except (Stop, ValueError, OSError, KeyError, TypeError):
                    continue
        return {"tasks": items[:100]}
    task = space.task(args.task)
    with exclusive(task):
        if args.command == "validate":
            return validate(space, task, args.recipient, args.input)
        if args.command == "restore":
            return restore(space, task, args.result)
        return pipeline(space, task, args)


def main():
    os.umask(0o077)
    logging.disable(logging.CRITICAL)
    warnings.filterwarnings("ignore")
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("start")
    p.add_argument("--input", required=True)
    p.add_argument("--terms")
    p.add_argument("--no-restore", action="store_true")
    sub.add_parser("list")
    for cmd in ["next", "submit", "finish", "validate", "restore"]:
        p = sub.add_parser(cmd)
        p.add_argument("task")
        if cmd == "restore":
            p.add_argument("--result", required=True)
        if cmd == "validate":
            p.add_argument("--recipient")
            p.add_argument("--input")
    try:
        result = run(parser.parse_args())
    except Stop as e:
        result = error_status(str(e))
    except Exception:  # noqa: BLE001 - do not expose document fragments in errors
        result = error_status("OPERATION_FAILED")
    sys.stdout.buffer.write(encode(result) + b"\n")
    return (
        2
        if result.get("status") in {"blocked", "failed", "retry"}
        or result.get("validation") == "failed"
        else 0
    )


if __name__ == "__main__":
    sys.exit(main())
