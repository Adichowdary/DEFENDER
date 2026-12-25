/**
 * DEFENDER - Automatic Download Classifier (Phase 3.3)
 *
 * Classifies browser downloads conservatively using Chrome DownloadItem
 * metadata and local URL heuristics.
 *
 * Limitations:
 * - Chrome's downloads API does not expose a guaranteed user-gesture boolean.
 * - Automatic does not necessarily mean malicious.
 * - User-initiated does not necessarily mean safe.
 */

import { validateUrl } from "./url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "./url-analyzer.js";
import { assessRisk } from "./risk-engine.js";

export const EXECUTABLE_EXTENSIONS = new Set([
  "exe", "msi", "dll", "scr", "com", "pif", "cpl", "msp"
]);

export const SCRIPT_EXTENSIONS = new Set([
  "ps1", "vbs", "vbe", "js", "jse", "bat", "cmd", "hta", "wsf"
]);

export const ARCHIVE_OR_DISK_EXTENSIONS = new Set([
  "zip", "rar", "7z", "iso", "img", "lnk", "cab"
]);

const BENIGN_INNER_EXTENSIONS = new Set([
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png"
]);

const RTLO_PATTERN = /[\u202A-\u202E\u2066-\u2069]/;

export function extractFilename(rawPathOrName = "") {
  const normalized = String(rawPathOrName).replace(/\\/g, "/");
  const base = normalized.split("/").pop() || "";
  return base.trim();
}

export function getExtension(filename) {
  const idx = filename.lastIndexOf(".");
  if (idx <= 0 || idx === filename.length - 1) return "";
  return filename.slice(idx + 1).toLowerCase();
}

export function hasDoubleExtension(filename) {
  const parts = filename.toLowerCase().split(".").filter(Boolean);
  if (parts.length < 3) return false;
  const outer = parts[parts.length - 1];
  const inner = parts[parts.length - 2];
  const isOuterRisky =
    EXECUTABLE_EXTENSIONS.has(outer) || SCRIPT_EXTENSIONS.has(outer);
  return isOuterRisky && BENIGN_INNER_EXTENSIONS.has(inner);
}

/**
 * Classifies a Chrome DownloadItem and explains why it may be unexpected.
 *
 * @param {object} item - Chrome DownloadItem-like object
 * @param {{ recentOriginCount?: number }} [contextInfo={}]
 * @returns {object}
 */
export function classifyDownload(item, contextInfo = {}) {
  const filename = extractFilename(item?.filename || item?.suggestedFilename || "");
  const ext = getExtension(filename);
  const rawUrl = item?.finalUrl || item?.url || "";
  const hasRtlo = RTLO_PATTERN.test(filename);
  const doubleExt = hasDoubleExtension(filename);

  const isExecutable = EXECUTABLE_EXTENSIONS.has(ext);
  const isScript = SCRIPT_EXTENSIONS.has(ext);
  const isArchive = ARCHIVE_OR_DISK_EXTENSIONS.has(ext);

  const reasons = [];
  let autoSignals = 0;

  if (rawUrl.startsWith("blob:") || rawUrl.startsWith("data:")) {
    autoSignals += 1;
    reasons.push("JS_BLOB_OR_DATA_DOWNLOAD");
  }

  if (item?.url && item?.finalUrl && item.url !== item.finalUrl) {
    autoSignals += 1;
    reasons.push("REDIRECTED_DOWNLOAD_SOURCE");
  }

  if ((contextInfo.recentOriginCount || 0) >= 2) {
    autoSignals += 2;
    reasons.push("MULTIPLE_BURST_DOWNLOADS");
  }

  if (isExecutable) {
    autoSignals += 1;
    reasons.push("EXECUTABLE_FILE");
  } else if (isScript) {
    autoSignals += 1;
    reasons.push("SCRIPT_OR_INSTALLER");
  } else if (isArchive) {
    reasons.push("ARCHIVE_OR_DISK_IMAGE");
  }

  if (doubleExt) {
    autoSignals += 2;
    reasons.push("DOUBLE_EXTENSION");
  }

  if (hasRtlo) {
    autoSignals += 2;
    reasons.push("RTLO_FILENAME_SPOOFING");
  }

  // Evaluate source URL via Phase 2.6 engine when HTTP/HTTPS.
  let sourceDomain = "";
  let urlRiskCode = "UNKNOWN";
  if (/^https?:\/\//i.test(rawUrl)) {
    const v = validateUrl(rawUrl);
    if (v.valid) {
      const ctx = buildAnalysisContext(v);
      const assessment = assessRisk(analyzeUrl(v), ctx);
      sourceDomain = ctx.domainParts?.registrableDomain || v.hostname;
      urlRiskCode = assessment.riskCode;
      if (assessment.riskCode !== "LOW_CONCERN") {
        autoSignals += 2;
        reasons.push("SUSPICIOUS_SOURCE_URL");
      }
    }
  }

  if (item?.danger && item.danger !== "safe" && item.danger !== "accepted") {
    autoSignals += 2;
    reasons.push(`BROWSER_DANGER_${String(item.danger).toUpperCase()}`);
  }

  let initiationClass = "UNKNOWN";
  if (autoSignals >= 2 || (isExecutable && !item?.referrer)) {
    initiationClass = "AUTOMATIC_OR_UNEXPECTED";
  } else if (item?.referrer && autoSignals === 0) {
    initiationClass = "USER_INITIATED";
  }

  const fileCategory = isExecutable
    ? "executable"
    : isScript
      ? "script"
      : isArchive
        ? "archive"
        : "document_or_other";

  return {
    filename: filename || "unknown",
    extension: ext,
    fileCategory,
    sourceDomain,
    urlRiskCode,
    initiationClass,
    isUnexpected: initiationClass === "AUTOMATIC_OR_UNEXPECTED",
    reasons
  };
}
