"""
Configuration Loader — YAML loader + validator + hot-reload watcher.
Single source of truth for all runtime configuration.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import yaml

from aacf.config.schema import AACFConfig

logger = logging.getLogger(__name__)

# Module-level singleton
_config_instance: Optional[AACFConfig] = None
_config_lock = threading.Lock()
_config_path: Optional[Path] = None
_config_version_hash: Optional[str] = None
_reload_callbacks: list[Callable[[AACFConfig], None]] = []


def _compute_file_hash(path: Path) -> str:
    """SHA-256 hash of the config file content. Used for version stamps."""
    content = path.read_bytes()
    return hashlib.sha256(content).hexdigest()


def _load_from_yaml(path: Path) -> AACFConfig:
    """Load and validate YAML config from path. Returns validated AACFConfig."""
    if not path.exists():
        logger.warning("Config file %s not found, using defaults.", path)
        return AACFConfig()

    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    config = AACFConfig.model_validate(raw)
    logger.info("Loaded config from %s (version=%s)", path, config.version)
    return config


def load_config(path: Optional[str | Path] = None) -> AACFConfig:
    """
    Load and return the global AACFConfig singleton.

    On first call, loads from the given path (or defaults.yaml if None).
    Subsequent calls return the cached instance. Use reload_config() to force reload.

    Args:
        path: Path to the YAML config file. Defaults to defaults.yaml alongside this module.

    Returns:
        Validated AACFConfig instance.
    """
    global _config_instance, _config_path, _config_version_hash

    with _config_lock:
        if _config_instance is not None:
            return _config_instance

        if path is None:
            path = Path(__file__).parent / "defaults.yaml"

        _config_path = Path(path)
        _config_version_hash = (
            _compute_file_hash(_config_path) if _config_path.exists() else "default"
        )
        _config_instance = _load_from_yaml(_config_path)
        return _config_instance


def reload_config() -> AACFConfig:
    """
    Force-reload the config from disk. Thread-safe. Notifies registered callbacks.

    Returns:
        Fresh AACFConfig instance.
    """
    global _config_instance, _config_version_hash

    with _config_lock:
        if _config_path is None:
            return load_config()

        old_hash = _config_version_hash
        _config_version_hash = (
            _compute_file_hash(_config_path) if _config_path.exists() else "default"
        )

        if _config_version_hash == old_hash:
            logger.debug("Config unchanged (hash match), skipping reload.")
            return _config_instance  # type: ignore[return-value]

        _config_instance = _load_from_yaml(_config_path)
        logger.info("Config reloaded (new hash=%s)", _config_version_hash[:12])

    # Notify outside lock to avoid deadlock
    for cb in _reload_callbacks:
        try:
            cb(_config_instance)  # type: ignore[arg-type]
        except Exception as exc:
            logger.error("Config reload callback error: %s", exc)

    return _config_instance  # type: ignore[return-value]


def get_config() -> AACFConfig:
    """
    Return the current global config. Loads defaults on first call.
    Prefer this over load_config() in application code (shorter name).
    """
    if _config_instance is None:
        return load_config()
    return _config_instance


def get_config_version_hash() -> str:
    """Return the SHA-256 hash of the currently loaded config file. Used as audit stamp."""
    return _config_version_hash or "default"


def register_reload_callback(callback: Callable[[AACFConfig], None]) -> None:
    """Register a function to call when the config is reloaded."""
    _reload_callbacks.append(callback)


class ConfigWatcher:
    """
    Background thread that watches the config file for changes and hot-reloads.
    Uses polling (compatible with all OS/fs types, no inotify dependency).
    """

    def __init__(self, poll_interval_seconds: float = 5.0) -> None:
        self._interval = poll_interval_seconds
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Start the background watcher thread."""
        self._thread = threading.Thread(
            target=self._watch_loop,
            name="ConfigWatcher",
            daemon=True,
        )
        self._thread.start()
        logger.info("ConfigWatcher started (poll interval=%.1fs)", self._interval)

    def stop(self) -> None:
        """Signal the watcher thread to stop."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=self._interval + 1)
        logger.info("ConfigWatcher stopped.")

    def _watch_loop(self) -> None:
        """Poll loop — checks file mtime and triggers reload on change."""
        while not self._stop_event.is_set():
            try:
                reload_config()
            except Exception as exc:
                logger.error("ConfigWatcher poll error: %s", exc)
            time.sleep(self._interval)
