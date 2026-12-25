"""Pattern detection, without storage or logging of matched values.

Coverage is intentionally finite. A clean scan is not a confidentiality proof.
Custom regular expressions are trusted administrator configuration.
"""

import ipaddress
import json
import math
import os
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from relayvault.configuration import KEY_LABEL, KEY_RE, PLACEHOLDER_RE, json_spans, line_spans
from relayvault.files import read_input

TOKEN_RE = re.compile(r"<RV_VAULT:[A-Z0-9_]+:(?:v2_[0-9a-f]{32}|[0-9a-f]{10})>")
TOKEN_LIKE_RE = re.compile(r"<RV_VAULT:[^\r\n<>]*(?:>|(?=\r|\n|$))")
IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


def shannon_entropy(data: str) -> float:
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0.0


def luhn_checksum_valid(value: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", value)]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    return (
        sum(d if i % 2 == 0 else (2 * d - 9 if d > 4 else 2 * d) for i, d in enumerate(reversed(digits))) % 10
        == 0
    )


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int


# Disjoint alternatives handle escaped quotes without exponential backtracking.
# Preserve outer quotes, including across lines. Keep query
# delimiters only when they clearly introduce another key=value pair.
# JSON and YAML allow a line break after ':'. In dotenv, '=' followed by
# a newline is an empty value and the next line is a separate setting.
ASSIGNMENT = (
    rf"""(?ix)(?<![a-z0-9]){KEY_LABEL}\b["']?\s*+(?::\s*+|=(?!=)[^\S\r\n]*+)"""
    r"""(?:"(?P<double>(?:\\[\s\S]|[^"\\])*+\\?)"?"""
    r"""|'(?P<single>(?:\\[\s\S]|[^'\\])*+\\?)'?"""
    r"""|(?P<bare>(?:\$\{[^}\r\n]{0,256}\})?(?:(?!&[a-z0-9._%-]{1,64}=)[^\s,;\]}"'])*+))"""
)

PATTERNS = [
    (
        "PRIVATE_KEY_BLOCK",
        r"-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----|\Z)",
    ),
    ("ANTHROPIC_KEY", r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}+"),
    ("OPENAI_KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}+"),
    ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    ("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GITHUB_TOKEN", r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255})\b"),
    ("SLACK_TOKEN", r"\bxox[baprs]-[0-9A-Za-z-]{10,}+"),
    ("STRIPE_KEY", r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z_]{24,}(?![0-9a-zA-Z_])"),
    ("JWT_TOKEN", r"\beyJ[A-Za-z0-9_-]{4,}+\.eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{10,}+"),
    (
        "AUTH_CREDENTIAL",
        r"(?i)\b(?:Bearer|Basic|Authorization:\s*+(?:Token|ApiKey|Bot))\s++"
        r"(?P<value>(?:[A-Za-z0-9._~+/=-]++|<_++>)++)",
    ),
    (
        "URI_PASSWORD",
        r"""(?i)\b[a-z][a-z0-9+.-]{0,31}://[^:/@\s?#'"]*+:(?P<value>[^/?#@\s'"]++)@""",
    ),
    (
        "FRAGMENTED_KEY",
        r"""["'](?:sk-|ghp_|github_pat_|xoxb-)[\w-]{0,255}["'][ \t]*+\+[ \t]*+["'][^\r\n]*+""",
    ),
    ("GENERIC_BEARER_ASSIGNMENT", ASSIGNMENT),
    ("EMAIL", r"(?<![\w.%+-])[\w.%+-]{1,64}@[\w.-]{1,253}\.[^\W\d_]{2,63}\b"),
    ("IPV4_PRIVATE_OR_PROD", r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){1,3}\b"),
    ("CREDIT_CARD", r"(?<![\w.])(?:\d[ -]?){12,18}\d(?![\w.])"),
    ("PHONE", r"(?<!\w)(?:\+[1-9](?:[ -]?\d){7,14}|\(\d{3}\) ?\d{3}[ -]\d{4})(?!\w|[ -]?\d)"),
    ("US_SSN", r"(?i)\bSSN[ \t]*[:=][ \t]*(?P<value>\d{3}-\d{2}-\d{4})\b"),
]
OPAQUE_RE = re.compile(r"(?<!\w)[A-Za-z0-9_+/=-]{24,}+")
MAX_CANDIDATES = 16_384


def _merged(candidates: list[tuple[int, int, int, str]]) -> list[Finding]:
    """Cover the union of overlaps. Longest match, then priority, sets the label."""
    if not candidates:
        return []
    chosen = []
    ordered = iter(sorted(candidates))
    left, right, priority, label = next(ordered)
    best = (left - right, priority)
    for start, end, priority, kind in ordered:
        rank = (start - end, priority)
        if start >= right:
            chosen.append(Finding(label, left, right))
            left, right, best, label = start, end, rank, kind
        else:
            right = max(right, end)
            if rank < best:
                best, label = rank, kind
    chosen.append(Finding(label, left, right))
    return chosen


class Detector:
    def __init__(self):
        self.patterns = [(name, re.compile(pattern)) for name, pattern in PATTERNS]
        path = os.environ.get("RELAYVAULT_DETECTORS_FILE")
        if path:
            content = read_input(Path(path))
            if len(content.encode()) > 65_536:
                raise ValueError("Detector configuration exceeds 64 KiB")
            definitions = json.loads(content)
            if not isinstance(definitions, list) or len(definitions) > 64:
                raise ValueError("Expected a list of up to 64 custom detectors")
            for entry in definitions:
                if not isinstance(entry, dict):
                    raise ValueError("Invalid custom detector")
                name, source = entry.get("name"), entry.get("pattern")
                if not isinstance(name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", name):
                    raise ValueError("Invalid custom detector name")
                if any(name == existing for existing, _ in self.patterns):
                    raise ValueError("Duplicate or reserved detector name")
                if not isinstance(source, str) or len(source) > 2048:
                    raise ValueError("Expected a custom pattern up to 2048 characters")
                try:
                    pattern = re.compile(source)
                except (re.error, OverflowError, RecursionError):
                    raise ValueError("Invalid custom detector pattern") from None
                if pattern.match(""):
                    raise ValueError("Custom detectors must not match empty text")
                self.patterns.insert(0, (name, pattern))

    @staticmethod
    def sensitive_key(key: str) -> bool:
        return bool(KEY_RE.fullmatch(key))

    def scan(self, text: str) -> list[Finding]:
        if len(text) > 2_000_000 or len(text.encode()) > 2_000_000:
            raise ValueError("Text exceeds 2 MB scan limit")
        protected = [m.span() for m in TOKEN_RE.finditer(text)]
        # Token labels like URI_PASSWORD: would themselves look like
        # assignments. Preserve angles and offsets for neighboring matches.
        normalized = (
            TOKEN_RE.sub(lambda m: "<" + "_" * (len(m.group()) - 2) + ">", text) if protected else text
        )
        ends = [b for _, b in protected]
        candidates = []
        uri_separators = set()
        indicators = set()

        def add(start, end, priority, kind):
            # Split around protected tokens, including matches that
            # span more than one. Custom lookarounds may be unordered.
            cursor = start
            scan = bisect_right(ends, start)
            while scan < len(protected) and protected[scan][0] < end:
                a, b = protected[scan]
                if cursor < a and text[cursor:a].strip():
                    candidates.append((cursor, a, priority, kind))
                cursor = max(cursor, b)
                scan += 1
            if cursor < end and (cursor == start or text[cursor:end].strip()):
                candidates.append((cursor, end, priority, kind))
            if len(candidates) > MAX_CANDIDATES:
                raise ValueError("Too many detected spans in one scan")

        settings = set()
        if ":" in normalized or "=" in normalized or normalized.lstrip().startswith(("{", "[")):
            offsets = dict(protected)
            spans = json_spans(normalized, offsets)
            if spans is None:
                spans = line_spans(normalized, indicators, offsets)
            for start, end in spans:
                add(start, end, len(self.patterns), "GENERIC_BEARER_ASSIGNMENT")
                if end > start:
                    settings.add((start, end))
        for priority, (kind, pattern) in enumerate(self.patterns):
            for match in pattern.finditer(normalized):
                group = next(
                    (
                        name
                        for name in ("value", "double", "single", "bare")
                        if name in match.re.groupindex and match.group(name) is not None
                    ),
                    0,
                )
                start, end = match.span(group)
                if start == end:
                    if kind == "GENERIC_BEARER_ASSIGNMENT":
                        continue
                    raise ValueError("Custom detectors must not return empty spans")
                value = text[start:end]
                if kind == "URI_PASSWORD":
                    uri_separators.add(end)
                if kind == "EMAIL" and start + value.index("@") in uri_separators:
                    # In a DSN the @ separates credentials from a host.
                    continue
                if kind == "IPV4_PRIVATE_OR_PROD":
                    try:
                        addr = ipaddress.IPv4Address(value)
                    except ipaddress.AddressValueError:
                        continue
                    if not any(addr in network for network in PRIVATE_NETWORKS):
                        continue
                if kind == "CREDIT_CARD" and not luhn_checksum_valid(value):
                    continue
                if kind == "GENERIC_BEARER_ASSIGNMENT" and (
                    PLACEHOLDER_RE.fullmatch(value)
                    or (group == "bare" and value in ("None", "null", "true", "false"))
                    or start in indicators
                    or (start, end) in settings
                ):
                    continue
                add(start, end, priority, kind)
        return _merged(candidates)

    def uncertain(self, text: str) -> list[Finding]:
        masked = TOKEN_RE.sub(lambda m: " " * len(m.group()), text)
        findings = []
        for match in OPAQUE_RE.finditer(masked):
            value = match.group()
            # Match the original right-boundary lookahead without rescanning
            # every suffix of a punctuation run preceding a Unicode word.
            if (
                match.end() < len(masked)
                and masked[match.end()].isalnum()
                and not re.search(r"[+/=-]", value[24:])
            ):
                continue
            # Hex digests are common benign identifiers; they are not automatically secrets.
            if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
                continue
            if (
                any(c.islower() for c in value)
                and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value)
                and shannon_entropy(value) >= 3.8
            ):
                findings.append(Finding("UNCLASSIFIED_CREDENTIAL", *match.span()))
        return findings

    def validate_identifier(self, value: str, field: str) -> None:
        if (
            not isinstance(value, str)
            or not IDENTIFIER_RE.fullmatch(value)
            or self.scan(value)
            or self.uncertain(value)
        ):
            raise ValueError(f"Invalid or sensitive {field}; use a short non-sensitive identifier")


PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
