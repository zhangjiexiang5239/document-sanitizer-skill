"""Rules and model evidence are compiled into spans, never rewritten prose."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import yaml
from formats import Stop, check_text, require

ASSETS = Path(__file__).resolve().parents[1] / "assets"
TOKEN = re.compile(r"\[([A-Z][A-Z0-9]*)_(\d{3,})\]")
PLACEHOLDER = re.compile(r"\[(?:[A-Z][A-Z0-9]*_\d+|REDACTED)\]")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def unique_pairs(pairs):
    require(len(dict(pairs)) == len(pairs), "DUPLICATE_KEY")
    return dict(pairs)


def decode(data):
    try:
        return json.loads(data, object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError, UnicodeError):
        raise Stop("INVALID_JSON") from None


class Policy:
    def __init__(self, extra=None):
        policy = yaml.safe_load((ASSETS / "policy.yaml").read_text(encoding="utf-8"))
        self.version = policy["version"]
        self.days = policy["retention_days"]
        self.action = {t: action for action, types in policy["actions"].items() for t in types}
        require(
            set(self.action.values()) == {"REDACT", "BLOCK", "TOKENIZE"}
            and self.action["CREDENTIAL"] == self.action["RESTRICTED"] == "BLOCK"
            and self.action["BANK"] == self.action["ID"] == "REDACT",
            "INVALID_POLICY",
        )
        self.rules = [(t, re.compile(p)) for t, p in policy["rules"].items()]
        self.terms = decode((ASSETS / "dictionary.json").read_bytes())
        if extra is not None:
            require(type(extra) is list and len(extra) <= 200, "INVALID_TERMS")
            for term in extra:
                require(type(term) is str and term.strip() and len(term) <= 128, "INVALID_TERMS")
                self.terms.setdefault(term, "CUSTOM")
        for term, t in self.terms.items():
            require(term.strip() and t in self.action, "INVALID_DICTIONARY")
        self.fingerprint = digest(encode([policy, self.terms]))

    def matches(self, text):
        for typ, pattern in self.rules:
            for match in pattern.finditer(text):
                if self.action[typ] == "BLOCK":
                    raise Stop("RESTRICTED_CONTENT")
                a, b = match.span("value" if "value" in pattern.groupindex else 0)
                yield a, b, typ
        for word, typ in self.terms.items():
            for match in re.finditer(re.escape(word), text, re.IGNORECASE):
                if self.action[typ] == "BLOCK":
                    raise Stop("RESTRICTED_CONTENT")
                yield match.start(), match.end(), typ


def batches(text):
    # Keep natural lines together. Never silently truncate a single oversized unit.
    start, current = 0, []
    for line in text.splitlines(keepends=True):
        value = line.rstrip("\r\n")
        if value.strip():
            require(len(value) <= 6000, "OVERSIZED_BLOCK")
            if len(current) >= 32 or (current and start + len(value) - current[0][0] > 6000):
                yield current
                current = []
            current.append((start, value))
        start += len(line)
    if current:
        yield current


def packet(batch, number, task):
    return {
        "batch_id": f"{task}_{number:04d}",
        "blocks": [{"block_id": f"p{offset}", "text": value} for offset, value in batch],
    }


def evidence(policy, request, reply):
    require(
        isinstance(reply, dict)
        and set(reply) == {"batch_id", "blocks"}
        and reply["batch_id"] == request["batch_id"],
        "BATCH_MISMATCH",
    )
    expected = {b["block_id"]: b["text"] for b in request["blocks"]}
    spans = []
    require(type(reply["blocks"]) is list, "INVALID_REPLY")
    for block in reply["blocks"]:
        require(
            type(block) is dict
            and set(block) == {"block_id", "entities", "review_required"}
            and type(block["block_id"]) is str
            and block["block_id"] in expected,
            "BLOCK_MISMATCH",
        )
        require(
            type(block["review_required"]) is bool and type(block["entities"]) is list,
            "INVALID_REPLY",
        )
        if block["review_required"]:
            raise Stop("REVIEW_REQUIRED")
        source = expected.pop(block["block_id"])
        offset = int(block["block_id"][1:])
        for item in block["entities"]:
            require(
                type(item) is dict and set(item) == {"text", "type", "occurrence"}, "INVALID_ENTITY"
            )
            value, typ, index = item["text"], item["type"], item["occurrence"]
            require(
                type(typ) is str
                and typ in policy.action
                and type(index) is int
                and index >= 1
                and type(value) is str
                and value.strip() == value
                and value,
                "INVALID_ENTITY",
            )
            require(policy.action[typ] != "BLOCK", "RESTRICTED_CONTENT")
            matches = list(re.finditer(re.escape(value), source))
            require(index <= len(matches), "ENTITY_NOT_FOUND")
            a, b = matches[index - 1].span()
            spans.append((offset + a, offset + b, typ))
    require(not expected, "MISSING_BLOCK")
    return spans


def selected(spans, policy):
    # Combine overlaps. An irreversible span must never leak through a containing token.
    active = None
    for a, b, kind in sorted(set(map(tuple, spans)), key=lambda s: (s[0], -s[1], s[2])):
        if active and a < active[1]:
            left, right, prior = active
            if "REDACT" in (policy.action[prior], policy.action[kind]):
                active = (left, max(b, right), prior if policy.action[prior] == "REDACT" else kind)
            elif (left, right) == (a, b) and "CUSTOM" in (prior, kind):
                active = (a, b, kind if prior == "CUSTOM" else prior)
            elif b > right or (left == a and right == b and prior != kind):
                raise Stop("AMBIGUOUS_SPAN")
        else:
            if active:
                yield active
            active = (a, b, kind)
    if active:
        yield active


def transform(text, policy, spans):
    cursor = 0
    counts, numbers = Counter(), Counter()
    output, tokens, originals = [], {}, set()
    ranges = list(selected(spans, policy))
    irreversible = {text[a:b] for a, b, kind in spans if policy.action[kind] == "REDACT"}
    for a, b, kind in ranges:
        require(cursor <= a < b <= len(text), "INVALID_SPAN")
        value = text[a:b]
        key = (kind, value)
        originals.add(key)
        require("|" not in value and "\n" not in value, "CROSSES_STRUCTURE")
        if policy.action[kind] == "REDACT":
            replacement = "[REDACTED]"
        else:
            if key not in tokens:
                numbers[kind] += 1
                tokens[key] = f"[{kind}_{numbers[kind]:03d}]"
            replacement = tokens[key]
        output.extend((text[cursor:a], replacement))
        cursor = b
        counts[kind] += 1
    output.append(text[cursor:])
    result = "".join(output)
    check_text(result)
    plain = PLACEHOLDER.sub("\x00", result)
    known = {text[a:b] for a, b, _ in spans}
    require(not any(value in plain for value in known), "RESIDUAL_VALUE")
    reversible = "\x00".join(v for _, v in tokens)
    require(not any(value in reversible for value in irreversible), "IRREVERSIBLE_CONFLICT")
    require(not any(policy.matches(plain)), "RESIDUAL_PATTERN")
    mapping = {token: value for (_, value), token in tokens.items()}
    require({m.group() for m in TOKEN.finditer(result)} == set(mapping), "TOKEN_COLLISION")
    return (
        result,
        mapping,
        {
            "total_matches": sum(counts.values()),
            "unique_entities": len(originals),
            "entities": dict(counts),
        },
    )
