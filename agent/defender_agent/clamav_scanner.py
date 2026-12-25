"""Optional local ClamAV scanner adapter for Windows 11 (Phase 3.6)."""

import json
import os
import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .config import get_log_dir
from .errors import ValidationError
from .file_security import FileIdentity, _is_reparse_or_symlink, verify_file_identity

MAX_CLAMAV_FILE_BYTES = 100 * 1024 * 1024  # 100 MB cap
DEFAULT_CLAMSCAN_TIMEOUT_SEC = 30.0
DEFAULT_CLAMDSCAN_TIMEOUT_SEC = 15.0
VERSION_TIMEOUT_SEC = 5.0
MAX_CONCURRENT_CLAMSCAN = 2

_CLAMSCAN_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_CLAMSCAN)
_FOUND_RE = re.compile(r":\s*([^\r\n:]+?)\s+FOUND\s*$")
_VERSION_RE = re.compile(r"ClamAV\s+([0-9]+\.[0-9]+\.[0-9]+)(?:/([0-9]+)/([^\r\n]+))?")


@dataclass(frozen=True)
class ClamAVInstallation:
    """Validated local ClamAV installation paths."""

    base_dir: Path
    clamscan_exe: Optional[Path]
    clamdscan_exe: Optional[Path]
    freshclam_exe: Optional[Path]
    db_dir: Optional[Path]
    freshclam_auto_update: bool = False


def _sanitize_text(raw: str, max_len: int = 160) -> str:
    """Strips control chars and bounds output length for safe logging/UI."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", raw or "").strip()
    return cleaned[:max_len]


def _validate_exe_path(candidate: Path) -> Optional[Path]:
    """Ensures an executable path is a safe, local, regular .exe file (no UNC, symlinks, or reparse points)."""
    try:
        raw = str(candidate)
        if raw.startswith("\\\\") or raw.startswith("//"):
            return None
        if not candidate.is_file():
            return None
        if _is_reparse_or_symlink(candidate) or _is_reparse_or_symlink(candidate.parent):
            return None
        if candidate.suffix.lower() != ".exe" and os.name == "nt":
            return None
        return candidate.resolve(strict=True)
    except OSError:
        return None


def _load_local_config() -> dict[str, Any]:
    config_file = get_log_dir().parent / "config.json"
    if not config_file.is_file():
        return {}
    try:
        data = json.loads(config_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def find_clamav_installation(config_override: Optional[dict[str, Any]] = None) -> Optional[ClamAVInstallation]:
    """
    Discovers a local ClamAV installation without assuming it is present.
    Never installs ClamAV automatically and never searches untrusted PATH entries.
    """
    cfg = config_override if config_override is not None else _load_local_config()
    auto_update = bool(cfg.get("freshclamAutoUpdate", False))

    candidates: list[Path] = []
    custom_dir = cfg.get("clamavDir")
    if (
        isinstance(custom_dir, str)
        and os.path.isabs(custom_dir)
        and not custom_dir.startswith("\\\\")
        and not custom_dir.startswith("//")
    ):
        candidates.append(Path(custom_dir))

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "DEFENDER" / "ClamAV")

    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    candidates.append(Path(program_files) / "ClamAV")

    for base in candidates:
        if not base.is_dir() or _is_reparse_or_symlink(base):
            continue
        clamscan = _validate_exe_path(base / "clamscan.exe")
        clamdscan = _validate_exe_path(base / "clamdscan.exe")
        freshclam = _validate_exe_path(base / "freshclam.exe")
        if clamscan is None and clamdscan is None:
            continue

        db_dir: Optional[Path] = None
        custom_db = cfg.get("clamavDbDir")
        db_candidates = []
        if (
            isinstance(custom_db, str)
            and os.path.isabs(custom_db)
            and not custom_db.startswith("\\\\")
            and not custom_db.startswith("//")
        ):
            db_candidates.append(Path(custom_db))
        db_candidates.extend([base / "database", base / "db"])
        for db_cand in db_candidates:
            if db_cand.is_dir() and not _is_reparse_or_symlink(db_cand):
                db_dir = db_cand.resolve(strict=False)
                break

        return ClamAVInstallation(
            base_dir=base.resolve(strict=False),
            clamscan_exe=clamscan,
            clamdscan_exe=clamdscan,
            freshclam_exe=freshclam,
            db_dir=db_dir,
            freshclam_auto_update=auto_update,
        )

    return None


def _has_signature_db(db_dir: Optional[Path]) -> bool:
    if db_dir is None or not db_dir.is_dir():
        return False
    for pattern in ("main.cvd", "main.cld", "daily.cvd", "daily.cld"):
        if (db_dir / pattern).is_file():
            return True
    return False


def _is_clamd_healthy(clamdscan_exe: Optional[Path]) -> bool:
    if clamdscan_exe is None:
        return False
    try:
        proc = subprocess.run(
            [str(clamdscan_exe), "--ping", "1"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_SEC,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def get_clamav_status(
    installation: Optional[ClamAVInstallation] = None,
    config_override: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Reports ClamAV installation, engine/DB versions, and daemon availability."""
    inst = installation if installation is not None else find_clamav_installation(config_override)
    if inst is None:
        return {
            "installed": False,
            "engineVersion": None,
            "databaseVersion": None,
            "databaseDate": None,
            "databasePresent": False,
            "daemonAvailable": False,
            "freshclamAutoUpdate": False,
        }

    probe_exe = inst.clamscan_exe or inst.clamdscan_exe
    engine_ver = None
    db_ver = None
    db_date = None
    if probe_exe is not None:
        try:
            proc = subprocess.run(
                [str(probe_exe), "--version"],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=VERSION_TIMEOUT_SEC,
            )
            if proc.returncode == 0:
                m = _VERSION_RE.search(proc.stdout or "")
                if m:
                    engine_ver = m.group(1)
                    db_ver = m.group(2)
                    db_date = _sanitize_text(m.group(3) or "", 64) or None
        except (OSError, subprocess.TimeoutExpired):
            pass

    return {
        "installed": True,
        "engineVersion": engine_ver,
        "databaseVersion": db_ver,
        "databaseDate": db_date,
        "databasePresent": _has_signature_db(inst.db_dir),
        "daemonAvailable": _is_clamd_healthy(inst.clamdscan_exe),
        "freshclamAutoUpdate": inst.freshclam_auto_update,
    }


def scan_file_with_clamav(
    canonical_path: Path,
    identity: FileIdentity,
    *,
    installation: Optional[ClamAVInstallation] = None,
    timeout_sec: Optional[float] = None,
    max_file_bytes: int = MAX_CLAMAV_FILE_BYTES,
) -> dict[str, Any]:
    """
    Scans a validated local file using local ClamAV (clamdscan if healthy, else clamscan).
    Never uses shell=True, never executes the file, and never converts errors to AV_CLEAN.
    """
    if _is_reparse_or_symlink(canonical_path) or _is_reparse_or_symlink(canonical_path.parent):
        raise ValidationError("SYMLINK_REJECTED", "Target file or parent directory is an unsafe symlink/reparse point.")

    verify_file_identity(canonical_path, identity)

    if identity.size > max_file_bytes:
        return {
            "status": "AV_ERROR",
            "engine": "clamav",
            "signature": None,
            "error": f"File exceeds ClamAV scan cap ({max_file_bytes} bytes).",
        }

    inst = installation if installation is not None else find_clamav_installation()
    if inst is None:
        return {
            "status": "AV_UNAVAILABLE",
            "engine": "clamav",
            "signature": None,
            "error": "ClamAV is not installed on this system.",
        }

    use_daemon = _is_clamd_healthy(inst.clamdscan_exe)
    if use_daemon and inst.clamdscan_exe is not None:
        exe = inst.clamdscan_exe
        mode = "clamdscan"
        timeout = timeout_sec if timeout_sec is not None else DEFAULT_CLAMDSCAN_TIMEOUT_SEC
        cmd = [str(exe), "--no-summary", "--stdout", "--", str(canonical_path)]
    elif inst.clamscan_exe is not None:
        if not _has_signature_db(inst.db_dir):
            return {
                "status": "AV_ERROR",
                "engine": "clamav",
                "mode": "clamscan",
                "signature": None,
                "error": "ClamAV signature database is missing; run freshclam.",
            }
        exe = inst.clamscan_exe
        mode = "clamscan"
        timeout = timeout_sec if timeout_sec is not None else DEFAULT_CLAMSCAN_TIMEOUT_SEC
        max_mb = max(1, max_file_bytes // (1024 * 1024))
        cmd = [
            str(exe),
            "--no-summary",
            "--stdout",
            f"--max-filesize={max_mb}M",
            f"--max-scansize={max_mb * 2}M",
            "--max-recursion=5",
            f"--database={inst.db_dir}",
            "--",
            str(canonical_path),
        ]
    else:
        return {
            "status": "AV_UNAVAILABLE",
            "engine": "clamav",
            "signature": None,
            "error": "No usable ClamAV scanner executable was found.",
        }

    def _run_scan() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )

    try:
        if mode == "clamscan":
            with _CLAMSCAN_SEMAPHORE:
                proc = _run_scan()
        else:
            proc = _run_scan()
    except subprocess.TimeoutExpired:
        return {
            "status": "AV_ERROR",
            "engine": "clamav",
            "mode": mode,
            "signature": None,
            "error": f"ClamAV scan timed out after {timeout:.0f}s.",
        }
    except OSError as exc:
        return {
            "status": "AV_ERROR",
            "engine": "clamav",
            "mode": mode,
            "signature": None,
            "error": f"Failed to run ClamAV: {_sanitize_text(str(exc), 100)}",
        }

    verify_file_identity(canonical_path, identity)

    if proc.returncode == 0:
        return {
            "status": "AV_CLEAN",
            "engine": "clamav",
            "mode": mode,
            "signature": None,
            "error": None,
        }

    if proc.returncode == 1:
        sig = None
        for line in (proc.stdout or "").splitlines():
            m = _FOUND_RE.search(line)
            if m:
                sig = _sanitize_text(m.group(1), 128)
                break
        if not sig:
            return {
                "status": "AV_ERROR",
                "engine": "clamav",
                "mode": mode,
                "signature": None,
                "error": "ClamAV exited with code 1 but produced malformed output.",
            }
        return {
            "status": "AV_INFECTED",
            "engine": "clamav",
            "mode": mode,
            "signature": sig,
            "error": None,
        }

    err_detail = _sanitize_text(proc.stderr or proc.stdout or f"exit code {proc.returncode}", 128)
    return {
        "status": "AV_ERROR",
        "engine": "clamav",
        "mode": mode,
        "signature": None,
        "error": f"ClamAV scanner error ({proc.returncode}): {err_detail}",
    }
