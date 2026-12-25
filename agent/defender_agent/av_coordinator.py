"""Coordinates Microsoft Defender (Primary), static intelligence + SHA-256, and optional ClamAV (Phase 4.1)."""

from pathlib import Path
from typing import Any, Optional

from .clamav_scanner import ClamAVInstallation, scan_file_with_clamav
from .file_security import FileIdentity
from .microsoft_defender_scanner import DefenderInstallation, scan_file_with_defender


def coordinate_scan_verdict(
    canonical_path: Path,
    identity: FileIdentity,
    static_result: dict[str, Any],
    *,
    defender_enabled: bool = True,
    defender_installation: Optional[DefenderInstallation] = None,
    defender_result: Optional[dict[str, Any]] = None,
    clamav_enabled: bool = True,
    clamav_installation: Optional[ClamAVInstallation] = None,
    clamav_result_override: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    Combines Microsoft Defender (primary), Phase 3.4 static intelligence, and
    optional ClamAV using deterministic, conservative priority rules.
    """
    indicators = list(static_result.get("indicators", []))
    static_verdict = static_result.get("verdict", "UNKNOWN")
    explanation = static_result.get("explanation", "")

    if defender_result is not None:
        def_res = defender_result
    elif defender_enabled:
        def_res = scan_file_with_defender(
            canonical_path,
            identity,
            installation=defender_installation,
        )
    else:
        def_res = {
            "status": "AV_DISABLED",
            "engine": "microsoft_defender",
            "signature": None,
            "error": "Microsoft Defender scanning is disabled in preferences.",
            "defenderStatus": "UNAVAILABLE",
            "signatureOutdated": False,
        }

    if clamav_result_override is not None:
        clam_res = clamav_result_override
    elif clamav_enabled:
        clam_res = scan_file_with_clamav(
            canonical_path,
            identity,
            installation=clamav_installation,
        )
    else:
        clam_res = {
            "status": "AV_DISABLED",
            "engine": "clamav",
            "signature": None,
            "error": "ClamAV scanning is disabled in preferences.",
        }

    av_engines = {
        "microsoftDefender": {
            "status": def_res.get("status", "AV_UNAVAILABLE"),
            "defenderStatus": def_res.get("defenderStatus"),
            "runningMode": def_res.get("runningMode"),
            "realtimeEnabled": def_res.get("realtimeEnabled"),
            "signatureOutdated": bool(def_res.get("signatureOutdated", False)),
            "signature": def_res.get("signature"),
            "error": def_res.get("error"),
        },
        "clamav": {
            "status": clam_res.get("status", "AV_UNAVAILABLE"),
            "mode": clam_res.get("mode"),
            "signature": clam_res.get("signature"),
            "error": clam_res.get("error"),
        },
    }

    # Priority 1: Confirmed infection from either engine -> MALICIOUS (never downgraded).
    def_infected = def_res.get("status") == "AV_INFECTED"
    clam_infected = clam_res.get("status") == "AV_INFECTED"

    if def_infected:
        sig = def_res.get("signature") or "Unknown.Threat"
        indicators.append({
            "id": "DEFENDER_DETECTION",
            "severity": "strong",
            "explanation": f"Microsoft Defender detected threat '{sig}'.",
        })
    if clam_infected:
        sig = clam_res.get("signature") or "Unknown.Signature"
        indicators.append({
            "id": "CLAMAV_DETECTION",
            "severity": "strong",
            "explanation": f"Local ClamAV engine detected signature '{sig}'.",
        })

    if def_infected or clam_infected:
        return {
            "verdict": "MALICIOUS",
            "indicators": indicators,
            "explanation": "Local antivirus signature detection identified a potential threat. Do not open or run this file.",
            "avEngines": av_engines,
        }

    # Priority 2: Static disguise / persistence / script heuristics -> SUSPICIOUS.
    if static_verdict == "SUSPICIOUS":
        return {
            "verdict": "SUSPICIOUS",
            "indicators": indicators,
            "explanation": explanation,
            "avEngines": av_engines,
        }

    # Priority 3: Any enabled scanner error/timeout -> SCAN_FAILED (never CLEAN).
    def_error = def_res.get("status") == "AV_ERROR"
    clam_error = clam_res.get("status") == "AV_ERROR"
    if def_error or clam_error:
        if def_error:
            indicators.append({
                "id": "DEFENDER_SCAN_ERROR",
                "severity": "weak",
                "explanation": def_res.get("error") or "Microsoft Defender scan failed or timed out.",
            })
        if clam_error:
            indicators.append({
                "id": "CLAMAV_SCAN_ERROR",
                "severity": "weak",
                "explanation": clam_res.get("error") or "Local ClamAV scan failed or timed out.",
            })
        return {
            "verdict": "SCAN_FAILED",
            "indicators": indicators,
            "explanation": "Antivirus verification did not complete cleanly; file cannot be marked CLEAN.",
            "avEngines": av_engines,
        }

    # Priority 4: Unknown / unsupported binary format -> UNKNOWN.
    if static_verdict == "UNKNOWN":
        return {
            "verdict": "UNKNOWN",
            "indicators": indicators,
            "explanation": explanation,
            "avEngines": av_engines,
        }

    # Priority 5 (Decision B): Outdated Defender signatures -> UNKNOWN + SIGNATURE_OUTDATED warning.
    if bool(def_res.get("signatureOutdated")) or def_res.get("defenderStatus") == "SIGNATURE_OUTDATED":
        indicators.append({
            "id": "SIGNATURE_OUTDATED",
            "severity": "weak",
            "explanation": "Microsoft Defender security intelligence definitions are outdated; update Windows Security.",
        })
        return {
            "verdict": "UNKNOWN",
            "indicators": indicators,
            "explanation": "Microsoft Defender scan ran with outdated signatures. Update Windows Security definitions before trusting this file.",
            "avEngines": av_engines,
        }

    # Priority 6 (Decision A): Both AV engines unavailable/disabled -> UNKNOWN (never CLEAN from static alone).
    def_clean = def_res.get("status") == "AV_CLEAN"
    clam_clean = clam_res.get("status") == "AV_CLEAN"
    if not def_clean and not clam_clean:
        indicators.append({
            "id": "NO_ACTIVE_AV_ENGINE",
            "severity": "weak",
            "explanation": "Neither Microsoft Defender nor ClamAV was available to scan this file.",
        })
        return {
            "verdict": "UNKNOWN",
            "indicators": indicators,
            "explanation": "Static checks found no suspicious patterns, but no local antivirus engine was available to verify the file.",
            "avEngines": av_engines,
        }

    # Priority 7: Static CLEAN + at least one active AV engine confirmed AV_CLEAN -> CLEAN.
    return {
        "verdict": "CLEAN",
        "indicators": indicators,
        "explanation": (
            "Local antivirus and static checks found no threats. "
            "No scanner can guarantee 100% safety."
        ),
        "avEngines": av_engines,
    }
