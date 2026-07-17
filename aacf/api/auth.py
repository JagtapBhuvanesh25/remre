"""
Local API authentication — static bearer token + JWT role system.
Zero-budget: no external IdP required (Section 8.1).

Two roles:
  - operator: can approve Tier-4 escalations, view everything.
  - viewer: read-only dashboard access.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel

logger = logging.getLogger(__name__)

# JWT configuration (read from environment — no hardcoded secrets)
_JWT_SECRET = os.getenv("AACF_JWT_SECRET", "change-me-in-production-min-32-chars-long!")
_JWT_ALGORITHM = os.getenv("AACF_JWT_ALGORITHM", "HS256")
_JWT_EXPIRE_MINUTES = int(os.getenv("AACF_JWT_EXPIRE_MINUTES", "1440"))

# Static API key (for non-JWT callers like scripts/dashboard)
_API_KEY = os.getenv("AACF_API_KEY", "change-me-dev-key")

_bearer = HTTPBearer(auto_error=False)


class TokenData(BaseModel):
    """Decoded JWT claims."""
    sub: str
    role: str  # "operator" | "viewer"


def create_access_token(subject: str, role: str) -> str:
    """
    Create a signed JWT with role claim.

    Args:
        subject: Token subject (username/identifier).
        role: "operator" or "viewer".

    Returns:
        Signed JWT string.
    """
    expire = datetime.now(timezone.utc) + timedelta(minutes=_JWT_EXPIRE_MINUTES)
    payload = {"sub": subject, "role": role, "exp": expire}
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


def _decode_token(token: str) -> TokenData:
    """Decode and validate a JWT, returning TokenData."""
    payload = jwt.decode(token, _JWT_SECRET, algorithms=[_JWT_ALGORITHM])
    sub = payload.get("sub")
    role = payload.get("role", "viewer")
    if sub is None:
        raise JWTError("Missing subject claim.")
    return TokenData(sub=sub, role=role)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> TokenData:
    """
    FastAPI dependency: validate bearer token and return TokenData.

    Accepts either:
      1. A JWT signed with our secret.
      2. The static API key (for scripts/dev use).

    Raises:
        HTTPException 401 if credentials are missing or invalid.
    """
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    # Accept static API key
    if token == _API_KEY:
        return TokenData(sub="api-key-user", role="operator")

    # Validate JWT
    try:
        return _decode_token(token)
    except JWTError as exc:
        logger.warning("Auth: JWT validation failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def require_operator(current_user: TokenData = Depends(get_current_user)) -> TokenData:
    """
    FastAPI dependency: require 'operator' role.

    Raises:
        HTTPException 403 if user is not an operator.
    """
    if current_user.role != "operator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operator role required for this action.",
        )
    return current_user


async def require_viewer(current_user: TokenData = Depends(get_current_user)) -> TokenData:
    """FastAPI dependency: require at least 'viewer' role (any authenticated user)."""
    return current_user
