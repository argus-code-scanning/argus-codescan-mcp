"""Drop-in web middleware for the guards, written against plain ASGI and WSGI.

ASGI (FastAPI, Starlette, Quart)::

    app.add_middleware(PromptGuardMiddleware)        # 400 for injected prompts
    app.add_middleware(LeakRedactionMiddleware)      # masks secrets and PII in responses

WSGI (Flask, Django)::

    app.wsgi_app = PromptGuardWSGIMiddleware(app.wsgi_app)
    app.wsgi_app = LeakRedactionWSGIMiddleware(app.wsgi_app)

The prompt guard reads JSON request bodies and checks the fields that usually carry user
text (``prompt``, ``message``, ``input``, ``query``, ``question`` and the user turns of a
``messages`` list). Streaming responses (``text/event-stream``) are passed through untouched
by the redaction middleware, because masking them would mean holding the whole stream.
"""

from __future__ import annotations

import io
import json
from collections.abc import Awaitable, Callable, Iterable, MutableMapping, Sequence
from typing import Any

from argus.guard.common import Strictness, check_strictness
from argus.guard.leakage import redact_leaks
from argus.guard.prompt import PromptScanResult, scan_prompt

DEFAULT_FIELDS: tuple[str, ...] = (
    "prompt",
    "message",
    "input",
    "query",
    "question",
    "text",
    "content",
)
MAX_BODY = 1024 * 1024

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


def extract_prompts(
    payload: Any, fields: Sequence[str] = DEFAULT_FIELDS, _depth: int = 0
) -> list[str]:
    """Collect the user-supplied text in a JSON body."""
    found: list[str] = []
    if _depth > 8:
        return found
    if isinstance(payload, dict):
        messages = payload.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                if isinstance(msg, dict) and msg.get("role", "user") in ("user", "human"):
                    found.extend(_content_text(msg.get("content")))
        for key, value in payload.items():
            if key == "messages":
                continue
            if key in fields and isinstance(value, str):
                found.append(value)
            elif isinstance(value, (dict, list)):
                found.extend(extract_prompts(value, fields, _depth + 1))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(extract_prompts(item, fields, _depth + 1))
    return found


def _content_text(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return [
            p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
        ]
    return []


def check_body(
    body: bytes, strictness: Strictness, fields: Sequence[str]
) -> PromptScanResult | None:
    """The first unsafe prompt in a JSON body, or None."""
    try:
        payload = json.loads(body or b"null")
    except (ValueError, UnicodeDecodeError):
        return None
    for text in extract_prompts(payload, fields):
        result = scan_prompt(text, strictness)
        if not result.safe:
            return result
    return None


def _blocked_body(result: PromptScanResult) -> bytes:
    return json.dumps({"error": "prompt_rejected", **result.to_dict()}).encode()


def redact_value(value: Any, strictness: Strictness = "medium") -> Any:
    """Redact every string inside a JSON-like value (dicts, lists, strings)."""
    if isinstance(value, str):
        return redact_leaks(value, strictness).redacted_text
    if isinstance(value, dict):
        return {k: redact_value(v, strictness) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, strictness) for v in value]
    return value


def _redact_body(body: bytes, strictness: Strictness, content_type: str = "") -> bytes:
    charset = _charset(content_type)
    try:
        text = body.decode(charset)
    except (UnicodeDecodeError, LookupError):
        return body
    if "json" in content_type.lower():
        # Redact the decoded strings, not the JSON text: masking raw text could cut an escape sequence in half.
        try:
            payload = json.loads(text)
        except ValueError:
            payload = None
        if payload is not None:
            cleaned = redact_value(payload, strictness)
            return (
                body
                if cleaned == payload
                else json.dumps(cleaned, ensure_ascii=False).encode(charset)
            )
    redacted = redact_leaks(text, strictness).redacted_text
    return body if redacted is None or redacted == text else redacted.encode(charset)


def _is_text(content_type: str) -> bool:
    ct = content_type.lower()
    return ("json" in ct or ct.startswith("text/")) and "event-stream" not in ct


def _charset(content_type: str) -> str:
    for part in content_type.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            return value.strip('"')
    return "utf-8"


# ── ASGI ─────────────────────────────────────────────────────────────────────
class PromptGuardMiddleware:
    """Reject JSON requests whose prompts look like injection or jailbreak attempts."""

    def __init__(
        self,
        app: ASGIApp,
        strictness: Strictness = "medium",
        fields: Sequence[str] = DEFAULT_FIELDS,
        path_prefixes: Sequence[str] | None = None,
        methods: Sequence[str] = ("POST", "PUT", "PATCH"),
        max_body: int = MAX_BODY,
    ) -> None:
        check_strictness(strictness)
        self.app, self.strictness, self.fields = app, strictness, tuple(fields)
        self.path_prefixes, self.methods, self.max_body = path_prefixes, set(methods), max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") not in self.methods:
            await self.app(scope, receive, send)
            return
        if self.path_prefixes and not any(
            scope.get("path", "").startswith(p) for p in self.path_prefixes
        ):
            await self.app(scope, receive, send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }
        if "json" not in headers.get("content-type", ""):
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                await _send_json(send, 413, b'{"error":"request_too_large"}')
                return
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        body = b"".join(chunks)

        blocked = check_body(body, self.strictness, self.fields)
        if blocked is not None:
            await _send_json(send, 400, _blocked_body(blocked))
            return

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


class LeakRedactionMiddleware:
    """Mask secrets and personal data in JSON and text responses."""

    def __init__(self, app: ASGIApp, strictness: Strictness = "medium") -> None:
        check_strictness(strictness)
        self.app, self.strictness = app, strictness

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        start: Message | None = None
        chunks: list[bytes] = []
        passthrough = False

        async def capture(message: Message) -> None:
            nonlocal start, passthrough
            if message["type"] == "http.response.start":
                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in message.get("headers", [])
                }
                if not _is_text(headers.get("content-type", "")) or headers.get("content-encoding"):
                    passthrough = True
                    await send(message)
                else:
                    start = message
                return
            if passthrough or message["type"] != "http.response.body":
                await send(message)
                return
            chunks.append(message.get("body", b""))
            if message.get("more_body"):
                return
            assert start is not None
            headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in start.get("headers", [])
            }
            body = _redact_body(b"".join(chunks), self.strictness, headers.get("content-type", ""))
            start["headers"] = [
                (k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"
            ] + [(b"content-length", str(len(body)).encode())]
            await send(start)
            await send({"type": "http.response.body", "body": body, "more_body": False})

        await self.app(scope, receive, capture)


async def _send_json(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


# ── WSGI ─────────────────────────────────────────────────────────────────────
WSGIApp = Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]


class PromptGuardWSGIMiddleware:
    """WSGI version of ``PromptGuardMiddleware`` (Flask: ``app.wsgi_app = PromptGuardWSGIMiddleware(app.wsgi_app)``)."""

    def __init__(
        self,
        app: WSGIApp,
        strictness: Strictness = "medium",
        fields: Sequence[str] = DEFAULT_FIELDS,
        path_prefixes: Sequence[str] | None = None,
        methods: Sequence[str] = ("POST", "PUT", "PATCH"),
        max_body: int = MAX_BODY,
    ) -> None:
        check_strictness(strictness)
        self.app, self.strictness, self.fields = app, strictness, tuple(fields)
        self.path_prefixes, self.methods, self.max_body = path_prefixes, set(methods), max_body

    def __call__(
        self, environ: dict[str, Any], start_response: Callable[..., Any]
    ) -> Iterable[bytes]:
        if environ.get("REQUEST_METHOD") not in self.methods or "json" not in environ.get(
            "CONTENT_TYPE", ""
        ):
            return self.app(environ, start_response)
        if self.path_prefixes and not any(
            environ.get("PATH_INFO", "").startswith(p) for p in self.path_prefixes
        ):
            return self.app(environ, start_response)
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        if length > self.max_body:
            start_response("413 Payload Too Large", [("Content-Type", "application/json")])
            return [b'{"error":"request_too_large"}']
        body = environ["wsgi.input"].read(length) if length else b""
        environ["wsgi.input"] = io.BytesIO(body)
        blocked = check_body(body, self.strictness, self.fields)
        if blocked is not None:
            out = _blocked_body(blocked)
            start_response(
                "400 Bad Request",
                [("Content-Type", "application/json"), ("Content-Length", str(len(out)))],
            )
            return [out]
        return self.app(environ, start_response)


class LeakRedactionWSGIMiddleware:
    """WSGI version of ``LeakRedactionMiddleware``."""

    def __init__(self, app: WSGIApp, strictness: Strictness = "medium") -> None:
        check_strictness(strictness)
        self.app, self.strictness = app, strictness

    def __call__(
        self, environ: dict[str, Any], start_response: Callable[..., Any]
    ) -> Iterable[bytes]:
        captured: dict[str, Any] = {}

        def capture(
            status: str, headers: list[tuple[str, str]], exc_info: Any = None
        ) -> Callable[[bytes], Any]:
            captured.update(status=status, headers=headers, exc_info=exc_info)
            return lambda _data: None

        result = self.app(environ, capture)
        try:
            body = b"".join(result)
        finally:
            close = getattr(result, "close", None)
            if close:
                close()
        headers = captured.get("headers", [])
        lowered = {k.lower(): v for k, v in headers}
        ctype = lowered.get("content-type", "")
        if _is_text(ctype) and not lowered.get("content-encoding"):
            body = _redact_body(body, self.strictness, ctype)
            headers = [(k, v) for k, v in headers if k.lower() != "content-length"] + [
                ("Content-Length", str(len(body)))
            ]
        start_response(captured.get("status", "200 OK"), headers, captured.get("exc_info"))
        return [body]
