"""HTTP Security Hardening Middleware: Security Headers, Sliding-Window Rate Limiter, Body Size Cap."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Injects defense-in-depth HTTP security headers on every response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self' ws://localhost:* ws://127.0.0.1:* wss://*; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        return response


class RateLimitAndSizeMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-IP rate limiter and request body size cap."""

    def __init__(self, app, max_requests_per_min: int = 120, max_bytes: int = 1_048_576) -> None:
        super().__init__(app)
        self.max_requests_per_min = max_requests_per_min
        self.max_bytes = max_bytes
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_prune = time.monotonic()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) < 0:
                    return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
                if int(content_length) > self.max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload exceeds maximum allowed size"},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
        elif request.method in ("POST", "PUT", "PATCH"):
            # Enforce body size cap on chunked/streaming requests lacking Content-Length
            total = 0
            chunks: list[bytes] = []
            async for chunk in request.stream():
                total += len(chunk)
                if total > self.max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload exceeds maximum allowed size"},
                    )
                chunks.append(chunk)
            body = b"".join(chunks)
            request._body = body

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        cutoff = now - 60.0

        with self._lock:
            if now - self._last_prune >= 60.0:
                stale_ips = [ip for ip, dq in self._hits.items() if not dq or dq[-1] < cutoff]
                for ip in stale_ips:
                    del self._hits[ip]
                self._last_prune = now

            q = self._hits[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests_per_min:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Slow down."},
                    headers={"Retry-After": "60"},
                )
            q.append(now)

        return await call_next(request)
