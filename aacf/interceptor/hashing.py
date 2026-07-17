"""
Salted SHA-256 argument hashing for the Tool Call Interceptor.

Implements h(args) from Section VII.A. Uses a per-session salt to prevent
dictionary/rainbow-table attacks on small argument spaces (Section 1.6 security fix).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def hash_args(args: Any, session_salt: str) -> str:
    """
    Compute a salted SHA-256 hash of tool call arguments.

    The args are canonically serialized (key-sorted JSON) before hashing
    to ensure identical arguments always produce the same hash regardless
    of Python dict ordering.

    Args:
        args: The tool arguments (dict, list, or any JSON-serializable value).
        session_salt: A per-session random salt string to prevent rainbow-table
                      attacks on small argument spaces (security fix from blueprint
                      Section 1.6).

    Returns:
        Hex-encoded SHA-256 digest (64 characters).
    """
    canonical = json.dumps(args, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    salted = f"{session_salt}:{canonical}"
    return hashlib.sha256(salted.encode("utf-8")).hexdigest()


def hash_string(value: str, salt: str = "") -> str:
    """
    Hash a single string value (used for honeytoken credential matching).

    Args:
        value: The string to hash.
        salt: Optional salt.

    Returns:
        Hex-encoded SHA-256 digest.
    """
    salted = f"{salt}:{value}" if salt else value
    return hashlib.sha256(salted.encode("utf-8")).hexdigest()


def compute_file_hash(content: bytes) -> str:
    """
    Compute SHA-256 hash of raw bytes (used for config version stamping).

    Args:
        content: Raw bytes.

    Returns:
        Hex-encoded SHA-256 digest.
    """
    return hashlib.sha256(content).hexdigest()
