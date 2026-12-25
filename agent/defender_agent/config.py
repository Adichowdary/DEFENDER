"""Configuration constants for the DEFENDER Native Messaging agent."""

import os
from pathlib import Path

HOST_NAME = "com.defender.native_host"
AGENT_VERSION = "1.0.0-stage3.2"
PROTOCOL_VERSION = "1.0"

# Strict bounds to prevent memory exhaustion.
MAX_MESSAGE_BYTES = 64 * 1024  # 64 KB incoming limit
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MB Chrome limit
MAX_STRING_LENGTH = 512

# Exact unpacked DEFENDER extension ID (no wildcards).
ALLOWED_EXTENSION_ID = "eigojejgianmfgapcgpjjjdihmpomjia"


def get_log_dir() -> Path:
    """Returns a safe per-user local log directory under LOCALAPPDATA."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "DEFENDER" / "logs"
    return Path.home() / ".defender" / "logs"


def get_quarantine_dir() -> Path:
    """Returns the per-user local quarantine directory under %LOCALAPPDATA%\\DEFENDER\\Quarantine."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "DEFENDER" / "Quarantine"
    return Path.home() / ".defender" / "Quarantine"
