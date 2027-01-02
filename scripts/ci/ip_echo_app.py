"""Tiny ASGI app that reports the client address uvicorn derived (used by scripts/test-forwarded-ip.sh)."""
import json


async def app(scope, receive, send):  # noqa: ANN001
    if scope["type"] != "http":
        return
    client = scope.get("client") or ("unknown", 0)
    body = json.dumps({"client": client[0]}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})
