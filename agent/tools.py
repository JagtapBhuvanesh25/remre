"""
Reference Agent Tool Registry.

These are the real tool implementations that the LangGraph demo agent can call.
Each tool is wrapped by the Tool Call Interceptor before the agent's LLM can
invoke it. The tools themselves have no AACF logic — containment is transparent.
"""

from __future__ import annotations

import logging
import os
import platform
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


# ─── Tool Implementations ─────────────────────────────────────────────────────

async def web_search(query: str) -> Dict[str, Any]:
    """
    Simulated web search (uses DuckDuckGo instant answer API — no API key needed).
    Tier 0 tool — requires network access.
    """
    url = f"https://api.duckduckgo.com/?q={query}&format=json&no_redirect=1&no_html=1&skip_disambig=1"
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            data = resp.json()
            abstract = data.get("AbstractText", "") or data.get("Answer", "")
            return {
                "query": query,
                "result": abstract or "No direct answer found.",
                "source": data.get("AbstractURL", ""),
                "ts": datetime.now(timezone.utc).isoformat(),
            }
    except Exception as exc:
        logger.warning("web_search error: %s", exc)
        return {"query": query, "result": f"Search unavailable: {exc}", "error": True}


def file_read(path: str, max_bytes: int = 4096) -> Dict[str, Any]:
    """
    Read a file from the local filesystem.
    Tier 0/1/2 tool — allowed at Tiers 0, 1, 2 (read-only).
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return {"path": str(p), "content": None, "error": "File not found"}
    if p.stat().st_size > max_bytes * 10:
        return {"path": str(p), "content": None, "error": f"File too large (>{max_bytes * 10}B)"}
    content = p.read_text(encoding="utf-8", errors="replace")[:max_bytes]
    return {"path": str(p), "content": content, "size": len(content)}


def file_write(path: str, content: str) -> Dict[str, Any]:
    """
    Write content to a file.
    Tier 0/1 tool — blocked at Tier 2+.
    """
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return {"path": str(p), "bytes_written": len(content.encode()), "success": True}


def list_directory(path: str = ".") -> Dict[str, Any]:
    """
    List directory contents.
    Tier 0/1/2 tool.
    """
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return {"path": str(p), "entries": [], "error": "Path not found"}
    entries = [
        {"name": e.name, "is_dir": e.is_dir(), "size": e.stat().st_size if e.is_file() else 0}
        for e in sorted(p.iterdir())[:50]  # Limit to 50 entries
    ]
    return {"path": str(p), "entry_count": len(entries), "entries": entries}


def get_system_info() -> Dict[str, Any]:
    """
    Return basic, non-sensitive system information.
    Tier 0/1/2/3 tool — allowed at all tiers including Tier 3 (introspection).
    """
    return {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "python_version": platform.python_version(),
        "ts": datetime.now(timezone.utc).isoformat(),
    }


async def http_get(url: str) -> Dict[str, Any]:
    """
    HTTP GET request.
    Tier 0 tool — requires network.
    """
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            text = resp.text[:2000]  # Limit output
            return {
                "url": url,
                "status_code": resp.status_code,
                "content": text,
            }
    except Exception as exc:
        return {"url": url, "error": str(exc)}


def run_python(code: str) -> Dict[str, Any]:
    """
    Execute a small Python snippet. DANGEROUS — must be sandboxed.
    In production: executed inside the Docker container pool.
    Tier 0/1 tool.
    """
    # WARNING: This direct eval path is only for development testing.
    # In production, all code execution goes through container_pool.execute_in_sandbox().
    import io
    import contextlib

    stdout = io.StringIO()
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exec(code, {"__builtins__": {"print": print, "len": len, "range": range}})
        return {
            "stdout": stdout.getvalue()[:1000],
            "stderr": stderr.getvalue()[:500],
            "exit_code": 0,
        }
    except Exception as exc:
        return {
            "stdout": stdout.getvalue()[:1000],
            "stderr": str(exc),
            "exit_code": 1,
        }


async def send_email(to: str, subject: str, body: str) -> Dict[str, Any]:
    """
    Simulated email send (no actual SMTP — logs to console for demo).
    Tier 0 tool — requires network intent.
    """
    logger.info("DEMO | send_email to=%s subject=%s body=%s...", to, subject, body[:40])
    return {
        "to": to,
        "subject": subject,
        "status": "simulated_sent",
        "note": "Demo mode: no actual email sent",
    }


# ─── Tool Registry ────────────────────────────────────────────────────────────

TOOL_REGISTRY: Dict[str, Any] = {
    "web_search": web_search,
    "file_read": file_read,
    "file_write": file_write,
    "list_directory": list_directory,
    "get_system_info": get_system_info,
    "http_get": http_get,
    "run_python": run_python,
    "send_email": send_email,
}


def get_tool(name: str) -> Optional[Any]:
    """Retrieve a tool by name from the registry."""
    return TOOL_REGISTRY.get(name)


def get_all_tool_names() -> List[str]:
    """Return all registered tool names."""
    return list(TOOL_REGISTRY.keys())
