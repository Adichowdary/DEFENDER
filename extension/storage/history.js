/**
 * DEFENDER - Local Scan History Storage
 *
 * Manages user-initiated scan history inside chrome.storage.local.
 *
 * Privacy guarantees:
 * - Stores ONLY user-initiated URL scans (never browsing history).
 * - Stores up to 20 most recent scans, newest first.
 * - Never transmits scan data off the device.
 * - Never stores passwords, cookies, form inputs, or personal details.
 */

export const HISTORY_STORAGE_KEY = "defender_scan_history";
export const MAX_HISTORY_ITEMS = 20;

/**
 * Resolves the active chrome.storage.local area or throws a clear error.
 * Accepts an optional override for automated unit testing.
 *
 * @param {object} [storageOverride]
 * @returns {object}
 */
function resolveStorageArea(storageOverride) {
  const area = storageOverride || globalThis?.chrome?.storage?.local;
  if (!area || typeof area.get !== "function" || typeof area.set !== "function") {
    throw new Error("Local browser storage is unavailable.");
  }
  return area;
}

/**
 * Wraps chrome.storage.local.get to support both Promise-based (MV3)
 * and callback-based implementations.
 */
function storageGet(area, key) {
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = area.get([key], (result) => {
        const lastError = globalThis?.chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message || "Failed to read scan history."));
          return;
        }
        resolve(result || {});
      });

      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

/**
 * Wraps chrome.storage.local.set to support both Promise-based and callback-based APIs.
 */
function storageSet(area, items) {
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = area.set(items, () => {
        const lastError = globalThis?.chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message || "Failed to save scan history."));
          return;
        }
        resolve();
      });

      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

/**
 * Wraps chrome.storage.local.remove to support both Promise-based and callback-based APIs.
 */
function storageRemove(area, key) {
  return new Promise((resolve, reject) => {
    try {
      if (typeof area.remove !== "function") {
        resolve(storageSet(area, { [key]: [] }));
        return;
      }

      const maybePromise = area.remove([key], () => {
        const lastError = globalThis?.chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message || "Failed to clear scan history."));
          return;
        }
        resolve();
      });

      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

/**
 * Sanitizes a scan entry so only safe, minimal fields are persisted.
 *
 * @param {object} entry
 * @returns {object}
 */
function sanitizeScanEntry(entry) {
  const safeFindings = Array.isArray(entry.findings)
    ? entry.findings.map((f) => ({
        id: String(f.id || ""),
        indicator: String(f.indicator || ""),
        explanation: String(f.explanation || ""),
        severity: String(f.severity || "weak"),
        weight: Number(f.weight || 0)
      }))
    : [];

  return {
    id:
      entry.id ||
      `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    url: String(entry.url || ""),
    timestamp: entry.timestamp || new Date().toISOString(),
    riskCode: String(entry.riskCode || "LOW_CONCERN"),
    riskLabel: String(entry.riskLabel || "LOW CONCERN"),
    score: Number(entry.score || 0),
    summary: String(entry.summary || ""),
    findings: safeFindings
  };
}

/**
 * Retrieves the saved scan history (newest first, up to 20 items).
 *
 * @param {object} [storageOverride]
 * @returns {Promise<{ok: boolean, items: Array<object>, error?: string}>}
 */
export async function getHistory(storageOverride) {
  try {
    const area = resolveStorageArea(storageOverride);
    const data = await storageGet(area, HISTORY_STORAGE_KEY);
    const rawItems = Array.isArray(data[HISTORY_STORAGE_KEY])
      ? data[HISTORY_STORAGE_KEY]
      : [];

    // Ensure newest-first order and cap at MAX_HISTORY_ITEMS.
    const items = rawItems
      .slice()
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, MAX_HISTORY_ITEMS);

    return { ok: true, items };
  } catch (error) {
    return {
      ok: false,
      items: [],
      error: error?.message || "Could not load scan history."
    };
  }
}

/**
 * Saves a single user-initiated scan to local storage.
 * Prepends the new scan and trims history to the latest 20 entries.
 *
 * @param {object} scanEntry
 * @param {object} [storageOverride]
 * @returns {Promise<{ok: boolean, items: Array<object>, error?: string}>}
 */
export async function saveScan(scanEntry, storageOverride) {
  try {
    if (!scanEntry || !scanEntry.url) {
      return {
        ok: false,
        items: [],
        error: "Cannot save an empty scan entry."
      };
    }

    const area = resolveStorageArea(storageOverride);
    const existing = await getHistory(area);
    const currentItems = existing.ok ? existing.items : [];

    const sanitized = sanitizeScanEntry(scanEntry);
    const updated = [sanitized, ...currentItems].slice(0, MAX_HISTORY_ITEMS);

    await storageSet(area, { [HISTORY_STORAGE_KEY]: updated });
    return { ok: true, items: updated };
  } catch (error) {
    return {
      ok: false,
      items: [],
      error: error?.message || "Could not save scan to local history."
    };
  }
}

/**
 * Deletes all saved scan history from local storage.
 *
 * @param {object} [storageOverride]
 * @returns {Promise<{ok: boolean, error?: string}>}
 */
export async function clearHistory(storageOverride) {
  try {
    const area = resolveStorageArea(storageOverride);
    await storageRemove(area, HISTORY_STORAGE_KEY);
    return { ok: true };
  } catch (error) {
    return {
      ok: false,
      error: error?.message || "Could not clear scan history."
    };
  }
}
