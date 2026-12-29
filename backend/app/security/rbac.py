"""Role-Based Access Control (RBAC) dependencies for FastAPI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status

from ..config import get_settings
from .crypto import decode_access_token

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "read:market",
        "read:audit",
        "write:order",
        "write:strategy",
        "write:connector",
        "write:killswitch",
        "write:policy",
        "write:users",
    },
    "trader": {
        "read:market",
        "read:audit",
        "write:order",
        "write:strategy",
        "write:connector",
        "write:killswitch",
    },
    "auditor": {
        "read:market",
        "read:audit",
    },
    "readonly": {
        "read:market",
    },
}


@dataclass(frozen=True)
class AuthenticatedUser:
    username: str
    role: str


def get_current_user(request: Request) -> AuthenticatedUser:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )
    token = auth_header[7:].strip()
    core = getattr(request.app.state, "core", None)
    settings = core.settings if core is not None else get_settings()
    try:
        payload = decode_access_token(token, settings.jwt_secret, settings.jwt_algorithm)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc

    username = str(payload.get("sub", ""))
    role = str(payload.get("role", ""))
    if not username or role not in ROLE_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token claims",
        )
    return AuthenticatedUser(username=username, role=role)


def require_permission(permission: str) -> Callable[[AuthenticatedUser], AuthenticatedUser]:
    def _checker(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        allowed = ROLE_PERMISSIONS.get(user.role, set())
        if permission not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' denied for role '{user.role}'",
            )
        return user

    return _checker
