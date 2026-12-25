/**
 * DEFENDER - Download Lifecycle State Manager (Phase 3.3)
 *
 * Persists active and recent download monitoring records in chrome.storage.local
 * with deduplication, stale-record recovery, and bounded retention.
 */

export const DOWNLOADS_STORAGE_KEY = "defender_download_records";
export const DOWNLOAD_PREFS_STORAGE_KEY = "defender_scan_preferences";
export const MAX_DOWNLOAD_RECORDS = 30;
export const STALE_DOWNLOAD_MS = 5 * 60 * 1000;

export const DEFAULT_SCAN_PREFERENCES = Object.freeze({
  documents: true,
  executables: true,
  scripts: true,
  archives: true,
  androidPackages: true,
  images: false,
  audio: false,
  videos: false,
  downloadNotifications: true,
  suspiciousWarnings: true,
  clamavEnabled: true
});

let writeQueue = Promise.resolve();

function enqueueWrite(task) {
  const next = writeQueue.then(task, task);
  writeQueue = next.catch(() => {});
  return next;
}

export const DOWNLOAD_STATES = Object.freeze({
  DETECTED: "DETECTED",
  DOWNLOADING: "DOWNLOADING",
  COMPLETED: "COMPLETED",
  SCAN_PENDING: "SCAN_PENDING",
  SCANNING: "SCANNING",
  SCAN_RESULT_AVAILABLE: "SCAN_RESULT_AVAILABLE",
  FAILED: "FAILED",
  CANCELLED: "CANCELLED"
});

function resolveStorage(storageOverride) {
  return storageOverride || globalThis?.chrome?.storage?.local;
}

export async function getDownloadRecords(storageOverride) {
  const area = resolveStorage(storageOverride);
  if (!area || typeof area.get !== "function") return [];

  try {
    const data = await new Promise((resolve) => {
      const p = area.get([DOWNLOADS_STORAGE_KEY], (res) => resolve(res || {}));
      if (p && typeof p.then === "function") p.then(resolve, () => resolve({}));
    });
    return Array.isArray(data[DOWNLOADS_STORAGE_KEY]) ? data[DOWNLOADS_STORAGE_KEY] : [];
  } catch {
    return [];
  }
}

export async function saveDownloadRecord(record, storageOverride) {
  const area = resolveStorage(storageOverride);
  if (!area || typeof area.set !== "function" || !record?.downloadId) {
    return [];
  }

  return enqueueWrite(async () => {
    const existing = await getDownloadRecords(area);
    const filtered = existing.filter((r) => r.downloadId !== record.downloadId);
    const updated = [
      {
        ...record,
        updatedAt: new Date().toISOString()
      },
      ...filtered
    ].slice(0, MAX_DOWNLOAD_RECORDS);

    await new Promise((resolve) => {
      const p = area.set({ [DOWNLOADS_STORAGE_KEY]: updated }, resolve);
      if (p && typeof p.then === "function") p.then(resolve, resolve);
    });

    return updated;
  });
}

export async function getDownloadRecordById(downloadId, storageOverride) {
  const records = await getDownloadRecords(storageOverride);
  return records.find((r) => r.downloadId === downloadId) || null;
}

/**
 * Recovers interrupted or stale pending records on browser/service-worker restart
 * so no record remains stuck indefinitely in DOWNLOADING or SCANNING.
 */
export async function recoverStaleDownloadRecords(storageOverride, nowMs = Date.now()) {
  const area = resolveStorage(storageOverride);
  const records = await getDownloadRecords(area);
  let changed = false;

  const updated = records.map((rec) => {
    const lastMs = Date.parse(rec.updatedAt || rec.startTime || "");
    const isStale = !Number.isNaN(lastMs) && nowMs - lastMs > STALE_DOWNLOAD_MS;
    if (
      isStale &&
      (rec.state === DOWNLOAD_STATES.DOWNLOADING ||
        rec.state === DOWNLOAD_STATES.SCAN_PENDING ||
        rec.state === DOWNLOAD_STATES.SCANNING)
    ) {
      changed = true;
      return {
        ...rec,
        state: DOWNLOAD_STATES.FAILED,
        scanVerdict: "UNKNOWN",
        error: "Download monitoring or scan timed out after restart.",
        updatedAt: new Date(nowMs).toISOString()
      };
    }
    return rec;
  });

  if (changed && area && typeof area.set === "function") {
    await new Promise((resolve) => {
      const p = area.set({ [DOWNLOADS_STORAGE_KEY]: updated }, resolve);
      if (p && typeof p.then === "function") p.then(resolve, resolve);
    });
  }

  return updated;
}

export async function getScanPreferences(storageOverride) {
  const area = resolveStorage(storageOverride);
  if (!area || typeof area.get !== "function") {
    return { ...DEFAULT_SCAN_PREFERENCES };
  }
  try {
    const data = await new Promise((resolve) => {
      const p = area.get([DOWNLOAD_PREFS_STORAGE_KEY], (res) => resolve(res || {}));
      if (p && typeof p.then === "function") p.then(resolve, () => resolve({}));
    });
    const raw = data?.[DOWNLOAD_PREFS_STORAGE_KEY];
    const merged = { ...DEFAULT_SCAN_PREFERENCES };
    if (raw && typeof raw === "object") {
      for (const key of Object.keys(DEFAULT_SCAN_PREFERENCES)) {
        if (typeof raw[key] === "boolean") {
          merged[key] = raw[key];
        }
      }
    }
    return merged;
  } catch {
    return { ...DEFAULT_SCAN_PREFERENCES };
  }
}

export async function saveScanPreferences(prefs, storageOverride) {
  const area = resolveStorage(storageOverride);
  const sanitized = { ...DEFAULT_SCAN_PREFERENCES };
  if (prefs && typeof prefs === "object") {
    for (const key of Object.keys(DEFAULT_SCAN_PREFERENCES)) {
      if (typeof prefs[key] === "boolean") {
        sanitized[key] = prefs[key];
      }
    }
  }
  if (area && typeof area.set === "function") {
    await new Promise((resolve) => {
      const p = area.set({ [DOWNLOAD_PREFS_STORAGE_KEY]: sanitized }, resolve);
      if (p && typeof p.then === "function") p.then(resolve, resolve);
    });
  }
  return sanitized;
}
