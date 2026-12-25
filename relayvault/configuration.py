"""Bounded source spans for configuration snippets. Never load or execute a document."""

import json
import re
from dataclasses import dataclass

MAX_ITEMS = 65_536


class UnsafeConfiguration(ValueError):
    """The source cannot be shared safely under the supported grammar."""


def reject():
    raise UnsafeConfiguration("Ambiguous or unsupported configuration. Withhold and review locally.")


KEY_LABEL = (
    r"(?:api[_-]?key|secret|password|passphrase|passwd|pwd|token|credentials?|(?:config|env)[_-]?(?:b64|base64)|"
    r"(?:access|refresh|auth|id|session|csrf|xsrf)[_-]?token|"
    r"(?:account|access|private|secret)[_-]?key|client[_-]?secret|"
    r"(?:db|database|admin|user)[_-]?password|"
    r"session(?:[_-]?id)?|jsessionid|phpsessid|sid|"
    r"كلمة[ ](?:المرور|السر)|contraseña|mot[ ]de[ ]passe|passwort|senha|пароль|पासवर्ड|密码|密碼|パスワード)"
    r"(?:[_-]?(?:b64|base64|encoded|part[_-]?[0-9]+))?"
)
KEY_RE = re.compile(rf"(?i)(?:[a-z0-9]+[_.-])*(?:{KEY_LABEL}|authorization|cookie)\Z")
PLACEHOLDER_RE = re.compile(r"(?:\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]*)\Z")

_SPACE = re.compile(r"[ \t\r\n]*+")
_LITERAL = re.compile(r"true|false|null|-?(?:0|[1-9][0-9]*+)(?:\.[0-9]++)?(?:[eE][+-]?[0-9]++)?")


def json_spans(text: str, protected: dict[int, int]):
    """Read JSON documents from left to right, retaining offsets before unescaping.

    Decode keys once, never coerce numbers or build the object tree. Consume
    authenticated placeholder positions on a second scan of non-string values.
    """
    spans = []
    remaining = MAX_ITEMS

    def skip(i):
        return _SPACE.match(text, i).end()

    def string(i):
        if text[i] != '"':
            reject()
        raw, end = json.decoder.scanstring(text, i + 1)
        raw.encode("utf-8")  # Refuse isolated surrogate escapes.
        return raw, end

    def value(i, depth=0, sensitive=False, covered=False):
        nonlocal remaining
        remaining -= 1
        if (depth >= 64 and text[i] in "[{") or remaining < 0:
            reject()
        ch = text[i]
        mark = sensitive and not covered
        if ch == '"':
            _, end = string(i)
            if mark:
                spans.append((i + 1, end - 1))
            return end
        if i in protected:
            return protected[i]
        if ch in "[{":
            close = "}" if ch == "{" else "]"
            names = set()
            secret_map = False
            data_fields = []
            j = skip(i + 1)
            if text[j] != close:
                while True:
                    child = False
                    if ch == "{":
                        key, j = string(j)
                        if key in names:
                            reject()
                        names.add(key)
                        child = bool(KEY_RE.fullmatch(key))
                        j = skip(j)
                        if text[j] != ":":
                            reject()
                        j = skip(j + 1)
                    start = j
                    if ch == "{" and key == "kind" and text[j] == '"':
                        secret_map = string(j)[0] == "Secret"
                    end = value(j, depth + 1, child, covered or sensitive)
                    if ch == "{" and key in ("data", "stringData"):
                        data_fields.append((start, end))
                    j = skip(end)
                    if text[j] == close:
                        break
                    if text[j] != ",":
                        reject()
                    j = skip(j + 1)
            if secret_map and not (covered or sensitive):
                spans.extend(data_fields)
            end = j + 1
        else:
            literal = _LITERAL.match(text, i)
            if not literal:
                reject()
            end = literal.end()
            if ch in "ntf":
                return end
        if mark:
            spans.append((i, end))
        return end

    pos = skip(int(text.startswith("\ufeff")))
    if text[pos : pos + 1] not in ("{", "["):
        return None
    if text[pos] == "[" and not re.match(r'\[\s*+(?:[{"\[0-9-]|true|false|null)', text[pos:]):
        return None  # e.g. Markdown links or section headings
    try:
        while pos < len(text):
            if text[pos] not in "[{":
                reject()
            pos = skip(value(pos))
    except (ValueError, IndexError, RecursionError):
        pass
    else:
        return spans
    # Keep JSONDecodeError (which retains the source) out of diagnostics.
    reject()


SETTING = re.compile(
    r"""(?i)(?:(?P<dash>-[ \t]++)|(?:export|const|let|var)[ \t]++)?["']?"""
    r"""(?P<key>mot de passe|كلمة (?:المرور|السر)|[\w.\-\u0900-\u097f]++)["']?"""
    r"[ \t]*+(?P<op>:|=(?!=))[ \t]*+"
)
BLOCK = re.compile(r"(?:!!(?:str|binary)[ \t]++)?[|>](?:[1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#.*)?")
COOKIE = re.compile(r"(?i)(set-)?cookie[ \t]*+:[ \t]*+")
PAIR = re.compile(r"[^=; \t]++[ \t]*+=[ \t]*+(?P<value>[^;]*+)")
AUTH = re.compile(r"(?i)(?:proxy-)?authorization[ \t]*+:[ \t]*+")
SCHEME = re.compile(r"(?i)(?:bearer|basic|token|apikey|bot)\s++")
MANIFEST = re.compile(r"""["']?kind["']?[ \t]*+:[ \t]*+["']?Secret["']?[ \t]*+(?:#.*)?""")
QUOTED = re.compile(r"""(?:"(?:\\.|[^"\\])*+"|'(?:\\.|[^'\\])*+')""")
REFERENCE = re.compile(r"(?:^|:[ \t]++|-[ \t]++)(?:![^ \t]++[ \t]++)?[*&](?!/)[^ \t]+")
ESCAPED_KEY = re.compile(r'"(?:\\.|[^"\\])*+"[ \t]*+:[ \t]*+')


def unquote(value, offset):
    if len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0]:
        return offset + 1, offset + len(value) - 1
    return offset, offset + len(value)


def cookies(line, cookie, offset):
    pos = cookie.end()
    while pos < len(line):
        pair = PAIR.match(line, pos)
        if not pair:
            reject()
        raw = pair["value"].rstrip()
        if raw.startswith('"') and (len(raw) < 2 or not raw.endswith('"')):
            reject()
        yield unquote(raw, offset + pair.start("value"))
        if cookie[1]:
            break
        pos = pair.end() + 1
        if pos < len(line):
            pos = _SPACE.match(line, pos).end()


@dataclass(slots=True)
class Row:
    indent: int
    start: int
    body: str

    @property
    def end(self):
        return self.start + len(self.body)


def line_spans(text: str, indicators: set[int], protected: dict[int, int]):
    rows = []
    for row in re.finditer(r"[^\r\n]++", text):
        line = row.group().lstrip(" \t\ufeff")
        if not line:
            continue
        offset = row.end() - len(line)
        indent = offset - row.start() - int(row.group().startswith("\ufeff"))
        if len(rows) >= MAX_ITEMS or REFERENCE.search(line):
            reject()
        rows.append(Row(indent, offset, line))

    root = min((r.indent for r in rows if not r.body.startswith("#")), default=0)
    manifest = any(r.indent == root and MANIFEST.fullmatch(r.body) for r in rows)
    in_data = False
    i = 0
    while i < len(rows):
        row = rows[i]
        i += 1
        line, offset = row.body, row.start
        setting = SETTING.match(line)
        if manifest and row.indent == root and not line.startswith("#"):
            in_data = bool(setting and setting["key"] in ("data", "stringData"))
            if in_data:
                if line[setting.end() :].split("#", 1)[0].strip():
                    reject()
                continue
        if line.startswith(("{", "[")) and ":" in line:
            embedded = json_spans(
                line,
                {m.start(): m.end() for m in re.finditer(r"<_++>", line) if offset + m.start() in protected},
            )
            if embedded is not None:
                for a, b in embedded:
                    yield offset + a, offset + b
                continue
        if not in_data and (cookie := COOKIE.match(line)):
            if i < len(rows) and rows[i].indent > row.indent:
                reject()
            yield from cookies(line, cookie, offset)
            continue
        if not in_data and (auth := AUTH.match(line)):
            start = offset + auth.end()
            while i < len(rows) and rows[i].indent > row.indent:
                i += 1
            end = rows[i - 1].end
            while start < end and text[start].isspace():
                start += 1
            scheme = SCHEME.match(text, start, end)
            yield (scheme.end() if scheme else start), end
            continue
        if not setting:
            # Escaped keys outside a complete JSON document are ambiguous.
            if (in_data and not line.startswith("#")) or ("\\" in line and ESCAPED_KEY.match(line)):
                reject()
            continue
        data = in_data and row.indent > root
        if not (data or KEY_RE.fullmatch(setting["key"])):
            continue
        yaml = setting["op"] == ":"
        raw = line[setting.end() :].rstrip()
        start = offset + setting.end()
        indent = row.indent + len(setting["dash"] or "")
        block = yaml and BLOCK.fullmatch(raw)
        if block or (yaml and raw.startswith("#")):
            indicators.add(start)
        if not yaml and raw.startswith(("(", "[", "{")):
            reject()
        if yaml and not raw and i < len(rows) and rows[i].indent == indent and rows[i].body.startswith("- "):
            reject()
        if yaml and raw.startswith(("&", "*", "!", "|", ">", "[", "{")) and not block:
            reject()
        first = i
        while i < len(rows):
            if yaml:
                if rows[i].indent <= indent:
                    break
            elif not (
                rows[i - 1].body.rstrip().endswith(("\\", "+"))
                or rows[i].body.startswith("+")
                or (not raw and rows[i].indent > indent)
            ):
                break
            i += 1
        if block or (yaml and (not raw or raw.startswith("#"))):
            if i > first:
                start = rows[first].start
                raw = text[start : rows[i - 1].end]
                yield (start, rows[i - 1].end) if block else unquote(raw, start)
            continue
        if i > first:
            yield start if raw else rows[first].start, rows[i - 1].end
        elif raw.startswith(("'", '"')):
            quoted = QUOTED.match(raw)
            if not quoted:
                # The generic quoted assignment also spans physical lines.
                if data:
                    reject()
                continue
            tail = raw[quoted.end() :].strip()
            if tail and tail != ";" and not tail.startswith("#"):
                yield unquote(raw.removesuffix(";"), start)
            else:
                value = quoted.group()[1:-1]
                if yaml or not PLACEHOLDER_RE.fullmatch(value):
                    yield start + 1, start + quoted.end() - 1
        elif data or (
            raw
            and raw not in ("null", "true", "false")
            and (yaml or raw != "None")
            and (yaml or not PLACEHOLDER_RE.fullmatch(raw))
        ):
            yield start, start + len(raw)
