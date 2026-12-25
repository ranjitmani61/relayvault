"""One interpretation of incoming UTF-8 JSON, before SDK coercion."""

import json
import re

from starlette.responses import JSONResponse

from .contracts import HTTP_BYTES

_TOKEN = re.compile(r'[][{}",]')


def _check_structure(raw: str) -> None:
    """Bound nesting and allocation before building a request tree.

    Count strings, braces, brackets and commas. Skip each complete quoted
    string using the decoder's own escape rules so embedded files cost one.
    """
    depth = count = pos = 0
    while token := _TOKEN.search(raw, pos):
        count += 1
        pos = token.end()
        char = token.group()
        if char == '"':
            _, pos = json.decoder.scanstring(raw, pos)
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        if not 0 <= depth <= 64 or count > 65_536:
            raise ValueError("JSON structure exceeds limits")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return obj


def _invalid_constant(_):
    raise ValueError("Invalid JSON number")


def loads(raw: bytes | str):
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8")
        _check_structure(raw)
        value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
        # Reject unmatched escaped surrogates and numbers that overflow the host float.
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
        return value
    except (ValueError, RecursionError, TypeError):
        pass
    raise ValueError("Invalid or duplicate JSON fields. Check nesting, unique names and UTF-8")


class BodyLimit:
    """Bound and validate POST bodies before FastAPI or MCP can collapse duplicate fields."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def private_send(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", []).append((b"cache-control", b"no-store"))
            await send(message)

        if scope["method"] != "POST":
            return await self.app(scope, receive, private_send)
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > HTTP_BYTES:
                return await JSONResponse({"detail": "Request too large"}, status_code=413)(
                    scope, receive, private_send
                )
            body.extend(chunk)
            if not message.get("more_body"):
                break
        try:
            loads(body)
        except ValueError:
            return await JSONResponse({"detail": "Invalid or duplicate JSON fields"}, status_code=422)(
                scope, receive, private_send
            )

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            data, body = bytes(body), None
            return {"type": "http.request", "body": data, "more_body": False}

        await self.app(scope, replay, private_send)
