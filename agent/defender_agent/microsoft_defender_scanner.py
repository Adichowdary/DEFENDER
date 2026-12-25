"""Microsoft Defender Antivirus primary adapter for Windows 11 (Phase 4.1)."""

import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .errors import ValidationError
from .file_security import FileIdentity, _is_reparse_or_symlink, verify_file_identity

MAX_DEFENDER_FILE_BYTES = 250 * 1024 * 1024  # 250 MB cap
DEFAULT_DEFENDER_TIMEOUT_SEC = 30.0
STATUS_TIMEOUT_SEC = 5.0
STATUS_CACHE_TTL_SEC = 60.0
SIGNATURE_MAX_AGE_DAYS = 7
MAX_CONCURRENT_DEFENDER = 2

_DEFENDER_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_DEFENDER)
_STATUS_LOCK = threading.Lock()
_STATUS_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}

_THREAT_LINE_RE = re.compile(
    r"(?:Threat\s*:\s*|LIST OF DETECTED THREATS.*?^\s*)([^\r\n]+)",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)
_THREAT_NAME_RE = re.compile(r"Threat\s+([^\r\n]+?)\s+found", re.IGNORECASE)
_VERSION_TUPLE_RE = re.compile(r"(\d+)")


@dataclass(frozen=True)
class DefenderInstallation:
    """Validated local Microsoft Defender MpCmdRun.exe path."""

    mpcmdrun_exe: Path
    source: str  # "platform" | "inbox"


def _sanitize_text(raw: str, max_len: int = 160) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", raw or "").strip()
    return cleaned[:max_len]


def _validate_mpcmdrun_path(candidate: Path) -> Optional[Path]:
    """Ensures MpCmdRun.exe is a safe local regular .exe (no UNC, symlinks, or reparse points)."""
    try:
        raw = str(candidate)
        if raw.startswith("\\\\") or raw.startswith("//"):
            return None
        if not candidate.is_file():
            return None
        if _is_reparse_or_symlink(candidate) or _is_reparse_or_symlink(candidate.parent):
            return None
        if candidate.name.lower() != "mpcmdrun.exe":
            return None
        return candidate.resolve(strict=True)
    except OSError:
        return None


def _version_sort_key(name: str) -> tuple[int, ...]:
    parts = _VERSION_TUPLE_RE.findall(name)
    return tuple(int(p) for p in parts) if parts else (0,)


def find_defender_installation(
    platform_root: Optional[Path] = None,
    inbox_root: Optional[Path] = None,
) -> Optional[DefenderInstallation]:
    """
    Discovers legitimate MpCmdRun.exe in Microsoft-owned directories only.
    Never searches %PATH% and never trusts arbitrary user-supplied paths.
    """
    if os.name != "nt" and platform_root is None and inbox_root is None:
        return None

    prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")

    plat_dir = platform_root if platform_root is not None else Path(prog_data) / "Microsoft" / "Windows Defender" / "Platform"
    if plat_dir.is_dir() and not _is_reparse_or_symlink(plat_dir):
        try:
            subdirs = [d for d in plat_dir.iterdir() if d.is_dir() and not _is_reparse_or_symlink(d)]
            subdirs.sort(key=lambda d: _version_sort_key(d.name), reverse=True)
            for sub in subdirs:
                exe = _validate_mpcmdrun_path(sub / "MpCmdRun.exe")
                if exe is not None:
                    return DefenderInstallation(mpcmdrun_exe=exe, source="platform")
        except OSError:
            pass

    inbox_dir = inbox_root if inbox_root is not None else Path(prog_files) / "Windows Defender"
    if inbox_dir.is_dir() and not _is_reparse_or_symlink(inbox_dir):
        exe = _validate_mpcmdrun_path(inbox_dir / "MpCmdRun.exe")
        if exe is not None:
            return DefenderInstallation(mpcmdrun_exe=exe, source="inbox")

    return None


def _parse_sig_age_days(raw_date: Any) -> Optional[float]:
    if not isinstance(raw_date, str) or not raw_date.strip():
        return None
    text = raw_date.strip()
    # Handle PowerShell /Date(ms)/ format or ISO-8601
    m = re.match(r"^/Date\((\d+)\)/$", text)
    try:
        if m:
            dt = datetime.fromtimestamp(int(m.group(1)) / 1000.0, tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0)
    except (ValueError, OSError):
        return None


def _query_defender_status_uncached(
    installation: Optional[DefenderInstallation] = None,
) -> dict[str, Any]:
    inst = installation if installation is not None else find_defender_installation()
    if inst is None:
        return {
            "available": False,
            "operational": False,
            "status": "UNAVAILABLE",
            "runningMode": None,
            "realtimeEnabled": None,
            "signatureVersion": None,
            "signatureOutdated": False,
            "source": None,
        }

    # Read-only status query via Get-MpComputerStatus (never modifies Defender settings).
    ps_cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        (
            "Get-MpComputerStatus | Select-Object "
            "AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
            "AMRunningMode,AntivirusSignatureVersion,AntivirusSignatureLastUpdated "
            "| ConvertTo-Json -Compress"
        ),
    ]
    try:
        proc = subprocess.run(
            ps_cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=STATUS_TIMEOUT_SEC,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "available": True,
            "operational": False,
            "status": "UNAVAILABLE",
            "runningMode": None,
            "realtimeEnabled": None,
            "signatureVersion": None,
            "signatureOutdated": False,
            "source": inst.source,
        }

    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return {
            "available": True,
            "operational": False,
            "status": "UNAVAILABLE",
            "runningMode": None,
            "realtimeEnabled": None,
            "signatureVersion": None,
            "signatureOutdated": False,
            "source": inst.source,
        }

    try:
        info = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        return {
            "available": True,
            "operational": False,
            "status": "UNAVAILABLE",
            "runningMode": None,
            "realtimeEnabled": None,
            "signatureVersion": None,
            "signatureOutdated": False,
            "source": inst.source,
        }

    service_enabled = bool(info.get("AMServiceEnabled", False))
    av_enabled = bool(info.get("AntivirusEnabled", False))
    realtime_enabled = bool(info.get("RealTimeProtectionEnabled", False))
    running_mode = str(info.get("AMRunningMode") or "").strip() or None
    sig_version = str(info.get("AntivirusSignatureVersion") or "").strip() or None
    age_days = _parse_sig_age_days(info.get("AntivirusSignatureLastUpdated"))
    sig_outdated = age_days is not None and age_days > SIGNATURE_MAX_AGE_DAYS

    if not service_enabled and not av_enabled and (running_mode or "").lower() in {"", "disabled", "not running"}:
        status = "UNAVAILABLE"
        operational = False
    elif running_mode and "passive" in running_mode.lower():
        status = "PASSIVE_MODE"
        operational = True
    elif not realtime_enabled:
        status = "REALTIME_DISABLED"
        operational = True
    elif sig_outdated:
        status = "SIGNATURE_OUTDATED"
        operational = True
    else:
        status = "OPERATIONAL"
        operational = True

    return {
        "available": True,
        "operational": operational,
        "status": status,
        "runningMode": running_mode,
        "realtimeEnabled": realtime_enabled,
        "signatureVersion": sig_version,
        "signatureOutdated": sig_outdated,
        "source": inst.source,
    }


def get_defender_status(
    *,
    force_refresh: bool = False,
    installation: Optional[DefenderInstallation] = None,
) -> dict[str, Any]:
    """Returns cached (60s TTL) read-only Microsoft Defender status."""
    if installation is not None or force_refresh:
        data = _query_defender_status_uncached(installation)
        if installation is None:
            with _STATUS_LOCK:
                _STATUS_CACHE["ts"] = time.monotonic()
                _STATUS_CACHE["data"] = data
        return data

    now = time.monotonic()
    with _STATUS_LOCK:
        cached = _STATUS_CACHE.get("data")
        if cached is not None and (now - _STATUS_CACHE.get("ts", 0.0)) < STATUS_CACHE_TTL_SEC:
            return dict(cached)

    data = _query_defender_status_uncached()
    with _STATUS_LOCK:
        _STATUS_CACHE["ts"] = time.monotonic()
        _STATUS_CACHE["data"] = data
    return dict(data)


def _extract_threat_name(stdout: str) -> Optional[str]:
    m1 = _THREAT_NAME_RE.search(stdout or "")
    if m1:
        return _sanitize_text(m1.group(1), 128)
    m2 = _THREAT_LINE_RE.search(stdout or "")
    if m2:
        first_line = m2.group(1).splitlines()[0]
        return _sanitize_text(first_line, 128)
    return None


def scan_file_with_defender(
    canonical_path: Path,
    identity: FileIdentity,
    *,
    installation: Optional[DefenderInstallation] = None,
    status_override: Optional[dict[str, Any]] = None,
    timeout_sec: float = DEFAULT_DEFENDER_TIMEOUT_SEC,
    max_file_bytes: int = MAX_DEFENDER_FILE_BYTES,
) -> dict[str, Any]:
    """
    Scans a validated local file using MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation.
    Never uses shell=True, never alters Defender settings, and never turns errors into AV_CLEAN.
    """
    if _is_reparse_or_symlink(canonical_path) or _is_reparse_or_symlink(canonical_path.parent):
        raise ValidationError("SYMLINK_REJECTED", "Target file or parent directory is an unsafe symlink/reparse point.")

    verify_file_identity(canonical_path, identity)

    if identity.size > max_file_bytes:
        return {
            "status": "AV_ERROR",
            "engine": "microsoft_defender",
            "signature": None,
            "error": f"File exceeds Microsoft Defender scan cap ({max_file_bytes} bytes).",
            "defenderStatus": None,
        }

    inst = installation if installation is not None else find_defender_installation()
    if inst is None:
        return {
            "status": "AV_UNAVAILABLE",
            "engine": "microsoft_defender",
            "signature": None,
            "error": "Microsoft Defender MpCmdRun.exe was not found.",
            "defenderStatus": "UNAVAILABLE",
        }

    status_info = status_override if status_override is not None else get_defender_status(installation=inst)
    def_state = status_info.get("status", "UNAVAILABLE")
    if def_state == "UNAVAILABLE":
        return {
            "status": "AV_UNAVAILABLE",
            "engine": "microsoft_defender",
            "signature": None,
            "error": "Microsoft Defender service is unavailable or disabled.",
            "defenderStatus": "UNAVAILABLE",
            "runningMode": status_info.get("runningMode"),
            "realtimeEnabled": status_info.get("realtimeEnabled"),
            "signatureOutdated": False,
        }

    cmd = [
        str(inst.mpcmdrun_exe),
        "-Scan",
        "-ScanType",
        "3",
        "-File",
        str(canonical_path),
        "-DisableRemediation",
    ]

    try:
        with _DEFENDER_SEMAPHORE:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
    except subprocess.TimeoutExpired:
        return {
            "status": "AV_ERROR",
            "engine": "microsoft_defender",
            "signature": None,
            "error": f"Microsoft Defender scan timed out after {timeout_sec:.0f}s.",
            "defenderStatus": "SCAN_FAILED",
            "runningMode": status_info.get("runningMode"),
            "realtimeEnabled": status_info.get("realtimeEnabled"),
            "signatureOutdated": bool(status_info.get("signatureOutdated", False)),
        }
    except OSError as exc:
        return {
            "status": "AV_ERROR",
            "engine": "microsoft_defender",
            "signature": None,
            "error": f"Failed to execute MpCmdRun.exe: {_sanitize_text(str(exc), 100)}",
            "defenderStatus": "SCAN_FAILED",
            "runningMode": status_info.get("runningMode"),
            "realtimeEnabled": status_info.get("realtimeEnabled"),
            "signatureOutdated": bool(status_info.get("signatureOutdated", False)),
        }

    verify_file_identity(canonical_path, identity)
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    sig_outdated = bool(status_info.get("signatureOutdated", False))

    if proc.returncode == 0:
        threat = _extract_threat_name(stdout)
        if threat:
            return {
                "status": "AV_INFECTED",
                "engine": "microsoft_defender",
                "signature": threat,
                "error": None,
                "defenderStatus": def_state,
                "runningMode": status_info.get("runningMode"),
                "realtimeEnabled": status_info.get("realtimeEnabled"),
                "signatureOutdated": sig_outdated,
            }
        return {
            "status": "AV_CLEAN",
            "engine": "microsoft_defender",
            "signature": None,
            "error": None,
            "defenderStatus": def_state,
            "runningMode": status_info.get("runningMode"),
            "realtimeEnabled": status_info.get("realtimeEnabled"),
            "signatureOutdated": sig_outdated,
        }

    if proc.returncode == 2:
        threat = _extract_threat_name(stdout)
        if threat:
            return {
                "status": "AV_INFECTED",
                "engine": "microsoft_defender",
                "signature": threat,
                "error": None,
                "defenderStatus": def_state,
                "runningMode": status_info.get("runningMode"),
                "realtimeEnabled": status_info.get("realtimeEnabled"),
                "signatureOutdated": sig_outdated,
            }

    detail = _sanitize_text(stderr or stdout or f"exit code {proc.returncode}", 128)
    return {
        "status": "AV_ERROR",
        "engine": "microsoft_defender",
        "signature": None,
        "error": f"Microsoft Defender scan error ({proc.returncode}): {detail}",
        "defenderStatus": "SCAN_FAILED",
        "runningMode": status_info.get("runningMode"),
        "realtimeEnabled": status_info.get("realtimeEnabled"),
        "signatureOutdated": sig_outdated,
    }
