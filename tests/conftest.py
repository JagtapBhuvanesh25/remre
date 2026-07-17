"""
Pytest configuration and shared fixtures.
Resets the config loader singleton between tests to prevent test contamination.
"""

import pytest
import aacf.config.loader as config_loader


@pytest.fixture(autouse=True)
def reset_config_singleton():
    """Reset the config loader singleton before each test."""
    config_loader._config_instance = None
    config_loader._config_path = None
    config_loader._config_version_hash = None
    yield
    config_loader._config_instance = None
    config_loader._config_path = None
    config_loader._config_version_hash = None
