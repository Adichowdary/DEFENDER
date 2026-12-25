/**
 * DEFENDER - Manifest V3 Background Service Worker (Phase 2.6 + Phase 3.4 Upgrade)
 *
 * Implements:
 * - Right-click "Check this link with DEFENDER" context menu.
 * - Universal download monitoring (onCreated, onChanged, onErased).
 * - Strict SINGLE-NOTIFICATION lifecycle per download ID (create once, update in-place).
 * - Selective category scanning + Suspicious Download Prediction Engine.
 */

import { t, getSavedLanguage, LANGUAGE_STORAGE_KEY } from "./scripts/i18n/translations.js";
import { classifyDownload, extractFilename } from "./scripts/download-classifier.js";
import { assessDownloadRisk } from "./scripts/download-intelligence.js";
import {
  DOWNLOAD_STATES,
  getDownloadRecordById,
  saveDownloadRecord,
  recoverStaleDownloadRecords,
  getScanPreferences
} from "./storage/downloads.js";
import { sendNativeRequest } from "./scripts/native-client.js";

export const CONTEXT_MENU_ID = "defender-check-link";
export const PENDING_CHECK_KEY = "defender_pending_check";

const BURST_WINDOW_MS = 10_000;
const recentDownloadsByOrigin = new Map();
const notificationIdByDownload = new Map();

function trackOriginBurst(sourceDomain, fileCategory) {
  const key = sourceDomain || "__unknown_origin__";
  const now = Date.now();
  const prev = recentDownloadsByOrigin.get(key) || [];
  const recent = prev.filter((item) => now - item.ts <= BURST_WINDOW_MS);
  recent.push({ ts: now, fileCategory });
  if (recent.length > 20) recent.shift();
  recentDownloadsByOrigin.set(key, recent);

  const hasExe = recent.some((i) => i.fileCategory === "executable");
  const hasScript = recent.some((i) => i.fileCategory === "script");
  return {
    count: recent.length,
    burstHasExeAndScript: hasExe && hasScript
  };
}

/**
 * Enforces strictly ONE notification per downloadId:
 * - Creates once on start (when notificationCreated is false).
 * - Updates the exact same notificationId on progress/completion/interruption.
 * - Handles update failures gracefully without creating duplicates.
 */
async function upsertDownloadNotification(chromeApi, record, title, message, prefs) {
  if (!chromeApi?.notifications || prefs?.downloadNotifications === false) {
    return;
  }

  const notifId = record.notificationId || `defender-dl-${record.downloadId}`;
  const alreadyCreated =
    Boolean(record.notificationCreated) || notificationIdByDownload.has(record.downloadId);

  const options = {
    type: "basic",
    iconUrl: "assets/icons/icon128.png",
    title,
    message
  };

  if (alreadyCreated && typeof chromeApi.notifications.update === "function") {
    try {
      const updated = await new Promise((resolve) => {
        const p = chromeApi.notifications.update(notifId, options, (wasUpdated) =>
          resolve(Boolean(wasUpdated))
        );
        if (p && typeof p.then === "function") p.then(resolve, () => resolve(false));
      });
      if (updated) {
        notificationIdByDownload.set(record.downloadId, notifId);
        return;
      }
    } catch {
      // Fall through only if notification was never created or dismissed by user.
    }
  }

  if (!alreadyCreated && typeof chromeApi.notifications.create === "function") {
    notificationIdByDownload.set(record.downloadId, notifId);
    record.notificationId = notifId;
    record.notificationCreated = true;
    chromeApi.notifications.create(notifId, options);
  }
}

export function registerContextMenu(chromeApi = globalThis.chrome, lang = "en") {
  if (!chromeApi?.contextMenus) return;

  const createItem = () => {
    chromeApi.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: t(lang, "contextMenu.title", "Check this link with DEFENDER"),
      contexts: ["link"]
    });
  };

  if (typeof chromeApi.contextMenus.removeAll === "function") {
    chromeApi.contextMenus.removeAll(createItem);
  } else {
    createItem();
  }
}

export async function handleContextMenuClick(info, chromeApi = globalThis.chrome) {
  if (!info || info.menuItemId !== CONTEXT_MENU_ID) return false;

  const linkUrl = typeof info.linkUrl === "string" ? info.linkUrl : "";
  if (!linkUrl) return false;

  const storage = chromeApi?.storage?.local;
  if (storage && typeof storage.set === "function") {
    await new Promise((resolve) => {
      const p = storage.set(
        {
          [PENDING_CHECK_KEY]: {
            url: linkUrl,
            requestedAt: new Date().toISOString()
          }
        },
        resolve
      );
      if (p && typeof p.then === "function") p.then(resolve, resolve);
    });
  }

  if (typeof chromeApi?.action?.openPopup === "function") {
    try {
      await chromeApi.action.openPopup();
      return true;
    } catch {
      // Fallback to extension tab.
    }
  }

  if (typeof chromeApi?.tabs?.create === "function" && chromeApi?.runtime?.getURL) {
    chromeApi.tabs.create({ url: chromeApi.runtime.getURL("popup/popup.html") });
  }
  return true;
}

/**
 * Handles chrome.downloads.onCreated events.
 * Creates the single notification for the download.
 */
export async function handleDownloadCreated(item, chromeApi = globalThis.chrome) {
  if (!item || typeof item.id !== "number") return null;

  const storage = chromeApi?.storage?.local;
  const existing = await getDownloadRecordById(item.id, storage);
  if (existing) return existing;

  const preliminary = classifyDownload(item);
  const burst = trackOriginBurst(
    preliminary.sourceDomain || item.referrer || "",
    preliminary.fileCategory
  );
  const classification = classifyDownload(item, { recentOriginCount: burst.count });

  const record = {
    downloadId: item.id,
    notificationId: `defender-dl-${item.id}`,
    notificationCreated: false,
    filename: classification.filename,
    filePath: item.filename || "",
    fileCategory: classification.fileCategory,
    fileSize: typeof item.fileSize === "number" ? item.fileSize : -1,
    mime: item.mime || "",
    sourceDomain: classification.sourceDomain,
    urlRiskCode: classification.urlRiskCode,
    initiationClass: classification.initiationClass,
    isUnexpected: classification.isUnexpected,
    burstHasExeAndScript: burst.burstHasExeAndScript,
    reasons: classification.reasons,
    startTime: item.startTime || new Date().toISOString(),
    state: DOWNLOAD_STATES.DOWNLOADING,
    scanVerdict: "PENDING"
  };

  const [prefs, lang] = await Promise.all([
    getScanPreferences(storage),
    getSavedLanguage(storage)
  ]);

  await upsertDownloadNotification(
    chromeApi,
    record,
    t(lang, "download.startedTitle", "DEFENDER — Download started"),
    record.filename,
    prefs
  );

  await saveDownloadRecord(record, storage);
  return record;
}

/**
 * Handles chrome.downloads.onChanged events.
 * Updates the SAME notification in-place on completion, interruption, or cancellation.
 */
export async function handleDownloadChanged(delta, chromeApi = globalThis.chrome) {
  if (!delta || typeof delta.id !== "number") return null;

  const storage = chromeApi?.storage?.local;
  const existing = await getDownloadRecordById(delta.id, storage);
  if (!existing) return null;

  const updated = { ...existing };
  if (delta.filename?.current) {
    updated.filePath = delta.filename.current;
    const reclassified = classifyDownload({
      filename: delta.filename.current,
      url: existing.sourceDomain ? `https://${existing.sourceDomain}/` : "",
      mime: existing.mime
    });
    updated.filename = reclassified.filename;
    updated.fileCategory = reclassified.fileCategory;
  }

  const newState = delta.state?.current;
  if (newState === "interrupted") {
    const isCancelled = delta.error?.current === "USER_CANCELED";
    updated.state = isCancelled ? DOWNLOAD_STATES.CANCELLED : DOWNLOAD_STATES.FAILED;
    updated.scanVerdict = "UNKNOWN";

    const [prefs, lang] = await Promise.all([
      getScanPreferences(storage),
      getSavedLanguage(storage)
    ]);
    await upsertDownloadNotification(
      chromeApi,
      updated,
      `DEFENDER — ${updated.filename}`,
      t(
        lang,
        isCancelled ? "download.cancelledBody" : "download.interruptedBody",
        isCancelled ? "Download was cancelled." : "Download was interrupted before completion."
      ),
      prefs
    );
    await saveDownloadRecord(updated, storage);
    return updated;
  }

  if (newState === "complete") {
    if (updated.state === DOWNLOAD_STATES.SCAN_RESULT_AVAILABLE) {
      return updated;
    }

    if (!updated.filePath && typeof chromeApi?.downloads?.search === "function") {
      try {
        const items = await new Promise((resolve) => {
          const p = chromeApi.downloads.search({ id: delta.id }, (res) => resolve(res || []));
          if (p && typeof p.then === "function") p.then(resolve, () => resolve([]));
        });
        if (items[0]?.filename) {
          updated.filePath = items[0].filename;
          const resolvedName = extractFilename(items[0].filename);
          if (resolvedName) {
            updated.filename = resolvedName;
            const reclassified = classifyDownload({
              filename: items[0].filename,
              url: updated.sourceDomain ? `https://${updated.sourceDomain}/` : "",
              mime: updated.mime
            });
            updated.fileCategory = reclassified.fileCategory;
          }
        }
        if (typeof items[0]?.fileSize === "number") {
          updated.fileSize = items[0].fileSize;
        }
      } catch {
        // Proceed with existing metadata if search fails.
      }
    }

    updated.state = DOWNLOAD_STATES.SCANNING;
    updated.scanVerdict = "PENDING";
    await saveDownloadRecord(updated, storage);

    const [scanPreferences, lang] = await Promise.all([
      getScanPreferences(storage),
      getSavedLanguage(storage)
    ]);

    const requestPayload = {
      downloadId: updated.downloadId,
      filename: updated.filename,
      mime: updated.mime || "",
      fileSize: typeof updated.fileSize === "number" ? updated.fileSize : -1,
      sourceDomain: updated.sourceDomain || "",
      isUnexpected: Boolean(updated.isUnexpected),
      initiationClass: updated.initiationClass || "UNKNOWN",
      scanPreferences
    };
    if (updated.filePath) {
      requestPayload.filePath = updated.filePath;
    }

    const agentReply = await sendNativeRequest(
      "SCAN_REQUEST",
      requestPayload,
      { chromeApi, timeoutMs: 25000 }
    );

    let notifBody;
    if (agentReply.ok) {
      updated.state = DOWNLOAD_STATES.SCAN_RESULT_AVAILABLE;
      updated.scanVerdict = agentReply.data?.verdict || "UNKNOWN";
      updated.sha256 = agentReply.data?.sha256 || "";
      updated.detectedFormat = agentReply.data?.detectedFormat || "";
      updated.category = agentReply.data?.category || "";
      updated.scanTimestamp = agentReply.data?.scanTimestamp || new Date().toISOString();
      updated.indicators = Array.isArray(agentReply.data?.indicators)
        ? agentReply.data.indicators
        : [];
      updated.explanation = agentReply.data?.explanation || "";

      if (updated.scanVerdict === "SKIPPED_BY_POLICY") {
        notifBody = t(
          lang,
          "download.skippedBody",
          "Download completed — notification only. Security scanning was skipped by policy."
        );
      } else {
        const risk = assessDownloadRisk({
          filename: updated.filename,
          fileSize: updated.fileSize,
          initiationClass: updated.initiationClass,
          isUnexpected: updated.isUnexpected,
          urlRiskCode: updated.urlRiskCode,
          reasons: updated.reasons,
          indicators: updated.indicators,
          scanVerdict: updated.scanVerdict,
          burstHasExeAndScript: Boolean(updated.burstHasExeAndScript)
        });
        updated.riskLevel = risk.riskLevel;
        updated.riskScore = risk.score;
        updated.riskConfidence = risk.confidence;
        updated.riskExplanation = risk.explanation;
        updated.riskAction = risk.recommendedAction;

        if (risk.hasStartupPersistence && (risk.riskLevel === "MEDIUM" || risk.riskLevel === "HIGH" || risk.riskLevel === "CRITICAL")) {
          notifBody = t(
            lang,
            "download.suspiciousStartupBody",
            "Potentially suspicious startup-related commands detected. Review this file before running it."
          );
        } else {
          notifBody = `${t(lang, "download.completedRiskPrefix", "Download inspection completed. Risk:")} ${risk.riskLevel}.`;
        }
      }
    } else {
      updated.state = DOWNLOAD_STATES.FAILED;
      updated.scanVerdict = "SCAN_FAILED";
      updated.error = agentReply.error || "Local agent unavailable.";
      notifBody = t(lang, "download.statusUnknown", "Not scanned (agent unavailable)");
    }

    await saveDownloadRecord(updated, storage);

    const shouldNotify =
      scanPreferences.downloadNotifications !== false &&
      (updated.scanVerdict !== "SUSPICIOUS" || scanPreferences.suspiciousWarnings !== false);

    if (shouldNotify) {
      await upsertDownloadNotification(
        chromeApi,
        updated,
        `DEFENDER — ${updated.filename}`,
        notifBody,
        scanPreferences
      );
    }

    return updated;
  }

  return updated;
}

/**
 * Handles chrome.downloads.onErased events and cleans up notification mapping.
 */
export async function handleDownloadErased(downloadId, chromeApi = globalThis.chrome) {
  if (typeof downloadId !== "number") return null;
  notificationIdByDownload.delete(downloadId);
  const storage = chromeApi?.storage?.local;
  const existing = await getDownloadRecordById(downloadId, storage);
  if (!existing) return null;

  const updated = {
    ...existing,
    state: DOWNLOAD_STATES.CANCELLED,
    scanVerdict: "UNKNOWN"
  };
  await saveDownloadRecord(updated, storage);
  return updated;
}

// Attach live Chrome listeners only in the extension service worker context.
if (typeof chrome !== "undefined" && chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(async () => {
    const lang = await getSavedLanguage(chrome.storage?.local);
    registerContextMenu(chrome, lang);
    await recoverStaleDownloadRecords(chrome.storage?.local);
  });
}

if (typeof chrome !== "undefined" && chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(async () => {
    const lang = await getSavedLanguage(chrome.storage?.local);
    registerContextMenu(chrome, lang);
    await recoverStaleDownloadRecords(chrome.storage?.local);
  });
}

if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes[LANGUAGE_STORAGE_KEY]) {
      registerContextMenu(chrome, changes[LANGUAGE_STORAGE_KEY].newValue || "en");
    }
  });
}

if (typeof chrome !== "undefined" && chrome.contextMenus?.onClicked) {
  chrome.contextMenus.onClicked.addListener((info) => {
    handleContextMenuClick(info, chrome);
  });
}

if (typeof chrome !== "undefined" && chrome.downloads?.onCreated) {
  chrome.downloads.onCreated.addListener((item) => {
    handleDownloadCreated(item, chrome);
  });
}

if (typeof chrome !== "undefined" && chrome.downloads?.onChanged) {
  chrome.downloads.onChanged.addListener((delta) => {
    handleDownloadChanged(delta, chrome);
  });
}

if (typeof chrome !== "undefined" && chrome.downloads?.onErased) {
  chrome.downloads.onErased.addListener((downloadId) => {
    handleDownloadErased(downloadId, chrome);
  });
}
