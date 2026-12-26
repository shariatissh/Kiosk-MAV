"""2.17: what has to happen to a request before FastAPI reads its body.

* **Uploads need a signed-in person first.** FastAPI reads a whole form (up to 3 GB) before it runs the endpoint's
  own access check, so anybody on the network could fill the temporary disk without an account. Here a request with a
  large or open-ended body is refused before its first byte is read, unless its session is valid. The endpoint still
  makes its full check (role, CSRF, network) afterwards.
* **The caller's address** is kept for the event log (``audit.request_ip``), so every event written while a request
  is served carries it, whether or not the code that writes it knows about the request.
"""

from __future__ import annotations

import json
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

from backend.app.audit import request_ip

# without a session: sign-in, setup, a device talking to its console (their bodies are small JSON)
MAX_ANONYMOUS_BODY = 256 * 1024
AGENT_PREFIX = "/api/agent/"  # client certificate, checked by nginx and the agent router; nginx caps the size
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def _signed_in(request: Request) -> bool:
    from backend.app.auth.security import extract_token, resolve_session
    from backend.app.db import get_session_factory

    token, _cookie = extract_token(request)
    if not token:
        return False
    with get_session_factory()() as db:
        return resolve_session(db, token) is not None


def _needs_session(request: Request) -> bool:
    if request.method not in UNSAFE or not request.url.path.startswith("/api/") or request.url.path.startswith(AGENT_PREFIX):
        return False
    length = request.headers.get("content-length")
    if length is None:
        return "chunked" in request.headers.get("transfer-encoding", "").lower()
    return not length.isdigit() or int(length) > MAX_ANONYMOUS_BODY


class RequestGuard:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        token = request_ip.set((scope.get("client") or ("",))[0] or "")
        try:
            if scope["type"] == "http":
                request = Request(scope)
                if _needs_session(request) and not await run_in_threadpool(_signed_in, request):
                    body = json.dumps({"detail": "Authentication required"}).encode()
                    await send({"type": "http.response.start", "status": 401, "headers": [
                        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                        (b"connection", b"close"), (b"cache-control", b"no-store")]})
                    await send({"type": "http.response.body", "body": body})
                    return
            await self.app(scope, receive, send)
        finally:
            request_ip.reset(token)
