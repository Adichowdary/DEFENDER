import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { assessDownloadRisk } from "../extension/scripts/download-intelligence.js";
import {
  handleDownloadCreated,
  handleDownloadChanged,
  handleDownloadErased
} from "../extension/background.js";
import {
  DOWNLOADS_STORAGE_KEY,
  getDownloadRecordById,
  recoverStaleDownloadRecords
} from "../extension/storage/downloads.js";

function createMockChrome({ agentData = null, agentError = null, searchItems = [] } = {}) {
  const storageMap = {};
  const notificationsState = new Map();
  const createdLog = [];
  const updatedLog = [];

  const chromeApi = {
    storage: {
      local: {
        async get(keys) {
          if (typeof keys === "string") {
            return { [keys]: storageMap[keys] };
          }
          if (Array.isArray(keys)) {
            const out = {};
            for (const k of keys) out[k] = storageMap[k];
            return out;
          }
          return { ...storageMap };
        },
        async set(obj) {
          Object.assign(storageMap, obj);
        },
        async remove(keys) {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) delete storageMap[k];
        }
      }
    },
    notifications: {
      async create(id, options) {
        notificationsState.set(id, options);
        createdLog.push({ id, options });
        return id;
      },
      async update(id, options) {
        if (!notificationsState.has(id)) {
          return false;
        }
        notificationsState.set(id, options);
        updatedLog.push({ id, options });
        return true;
      }
    },
    downloads: {
      async search(query) {
        if (query && typeof query.id === "number") {
          return searchItems.filter((item) => item.id === query.id);
        }
        return searchItems;
      }
    },
    runtime: {
      lastError: null,
      connectNative() {
        const msgListeners = [];
        const discListeners = [];
        return {
          onMessage: { addListener: (fn) => msgListeners.push(fn) },
          onDisconnect: { addListener: (fn) => discListeners.push(fn) },
          postMessage(msg) {
            queueMicrotask(() => {
              if (agentError) {
                chromeApi.runtime.lastError = { message: agentError };
                for (const fn of discListeners) fn();
                chromeApi.runtime.lastError = null;
              } else if (agentData) {
                const reply = {
                  requestId: msg.requestId,
                  ok: true,
                  type: "SCAN_RESULT",
                  data: agentData
                };
                for (const fn of msgListeners) fn(reply);
              }
            });
          },
          disconnect() {}
        };
      }
    }
  };

  return { chromeApi, storageMap, createdLog, updatedLog };
}

describe("Phase 3.4 Advanced Download Intelligence", () => {
  it("assesses LOW, MEDIUM, HIGH, and CRITICAL levels with anti-false-positive safeguards", () => {
    // Executable alone -> LOW
    const exeOnly = assessDownloadRisk({
      filename: "installer.exe",
      indicators: []
    });
    assert.equal(exeOnly.riskLevel, "LOW");

    // Single startup filename pattern alone -> LOW (anti-false-positive)
    const startupNameOnly = assessDownloadRisk({
      filename: "startup_utility.exe",
      indicators: [{ id: "STARTUP_FILENAME_PATTERN", severity: "weak", explanation: "startup name" }]
    });
    assert.equal(startupNameOnly.riskLevel, "LOW");

    // Automatic download alone -> LOW
    const autoOnly = assessDownloadRisk({
      filename: "archive.zip",
      isUnexpected: true,
      indicators: []
    });
    assert.equal(autoOnly.riskLevel, "LOW");

    // Registry persistence alone (1 moderate, score 25) -> MEDIUM
    const regOnly = assessDownloadRisk({
      filename: "helper.bat",
      indicators: [{ id: "REGISTRY_PERSISTENCE_REFERENCE", severity: "moderate", explanation: "Run key" }]
    });
    assert.equal(regOnly.riskLevel, "MEDIUM");
    assert.equal(regOnly.hasStartupPersistence, true);

    // Persistence + obfuscation (2 moderate = 50, persistence && meaningful >= 2) -> HIGH
    const highRisk = assessDownloadRisk({
      filename: "update.ps1",
      indicators: [
        { id: "STARTUP_FOLDER_REFERENCE", severity: "moderate", explanation: "Startup folder" },
        { id: "OBFUSCATED_SCRIPT_PATTERNS", severity: "moderate", explanation: "EncodedCommand" }
      ]
    });
    assert.equal(highRisk.riskLevel, "HIGH");

    // Corroborated strong disguise + persistence + obfuscation -> CRITICAL
    const criticalRisk = assessDownloadRisk({
      filename: "invoice.pdf.exe",
      indicators: [
        { id: "EXECUTABLE_DISGUISED_AS_DOCUMENT", severity: "strong", explanation: "PE disguised as PDF" },
        { id: "REGISTRY_PERSISTENCE_REFERENCE", severity: "moderate", explanation: "Run key" },
        { id: "DOWNLOAD_AND_EXECUTE_PATTERN", severity: "strong", explanation: "Download & execute" }
      ]
    });
    assert.equal(criticalRisk.riskLevel, "CRITICAL");
  });

  it("enforces strictly ONE notification per downloadId across lifecycle (image SKIPPED_BY_POLICY)", async () => {
    const item = {
      id: 101,
      url: "https://example.com/photo.png",
      filename: "C:\\Users\\test\\Downloads\\photo.png",
      fileSize: 4096,
      mime: "image/png",
      state: "in_progress"
    };
    const { chromeApi, createdLog, updatedLog } = createMockChrome({
      searchItems: [{ ...item, state: "complete" }],
      agentData: {
        verdict: "SKIPPED_BY_POLICY",
        category: "images",
        indicators: []
      }
    });

    await handleDownloadCreated(item, chromeApi);
    // Duplicate onCreated event should NOT create a second notification
    await handleDownloadCreated(item, chromeApi);
    await handleDownloadChanged({ id: 101, state: { current: "complete" } }, chromeApi);

    assert.equal(createdLog.length, 1);
    assert.equal(createdLog[0].id, "defender-dl-101");
    assert.ok(updatedLog.length >= 1);
    assert.ok(updatedLog.every((u) => u.id === "defender-dl-101"));
    const finalMsg = updatedLog[updatedLog.length - 1].options.message;
    assert.match(finalMsg, /skipped by policy/i);

    const saved = await getDownloadRecordById(101, chromeApi.storage.local);
    assert.equal(saved.scanVerdict, "SKIPPED_BY_POLICY");
    assert.equal(saved.notificationId, "defender-dl-101");
  });

  it("updates the same notification on cancellation and updates state on erase", async () => {
    const item = {
      id: 202,
      url: "https://example.com/app.exe",
      filename: "C:\\Users\\test\\Downloads\\app.exe",
      fileSize: 10240,
      state: "in_progress"
    };
    const { chromeApi, createdLog, updatedLog } = createMockChrome();

    await handleDownloadCreated(item, chromeApi);
    await handleDownloadChanged(
      { id: 202, state: { current: "interrupted" }, error: { current: "USER_CANCELED" } },
      chromeApi
    );
    const erased = await handleDownloadErased(202, chromeApi);

    assert.equal(createdLog.length, 1);
    assert.equal(updatedLog.length, 1);
    assert.equal(updatedLog[0].id, "defender-dl-202");
    assert.match(updatedLog[0].options.message, /cancelled/i);
    assert.equal(erased.state, "CANCELLED");
    assert.equal(erased.scanVerdict, "UNKNOWN");
  });

  it("detects burst exe+script downloads without duplicating notifications", async () => {
    const exeItem = {
      id: 301,
      url: "https://example.com/dropper.exe",
      filename: "C:\\Users\\test\\Downloads\\dropper.exe",
      fileSize: 2048,
      state: "in_progress"
    };
    const scriptItem = {
      id: 302,
      url: "https://example.com/startup.ps1",
      filename: "C:\\Users\\test\\Downloads\\startup.ps1",
      fileSize: 1024,
      state: "in_progress"
    };
    const { chromeApi, createdLog, updatedLog } = createMockChrome({
      searchItems: [
        { ...exeItem, state: "complete" },
        { ...scriptItem, state: "complete" }
      ],
      agentData: {
        verdict: "SUSPICIOUS",
        sha256: "a".repeat(64),
        detectedFormat: "script_text",
        indicators: [
          { id: "STARTUP_FOLDER_REFERENCE", severity: "moderate", explanation: "Startup folder reference" }
        ]
      }
    });

    await handleDownloadCreated(exeItem, chromeApi);
    await handleDownloadCreated(scriptItem, chromeApi);
    await handleDownloadChanged({ id: 302, state: { current: "complete" } }, chromeApi);

    assert.equal(createdLog.filter((c) => c.id === "defender-dl-301").length, 1);
    assert.equal(createdLog.filter((c) => c.id === "defender-dl-302").length, 1);
    assert.ok(updatedLog.some((u) => u.id === "defender-dl-302"));

    const rec = await getDownloadRecordById(302, chromeApi.storage.local);
    assert.equal(rec.state, "SCAN_RESULT_AVAILABLE");
    assert.equal(rec.burstHasExeAndScript, true);
    assert.equal(rec.riskLevel, "HIGH");
  });

  it("handles native agent disconnection as SCAN_FAILED and never CLEAN", async () => {
    const item = {
      id: 404,
      url: "https://example.com/tool.exe",
      filename: "C:\\Users\\test\\Downloads\\tool.exe",
      fileSize: 5120,
      state: "in_progress"
    };
    const { chromeApi, createdLog, updatedLog } = createMockChrome({
      searchItems: [{ ...item, state: "complete" }],
      agentError: "Specified native messaging host not found."
    });

    await handleDownloadCreated(item, chromeApi);
    await handleDownloadChanged({ id: 404, state: { current: "complete" } }, chromeApi);

    assert.equal(createdLog.length, 1);
    assert.equal(updatedLog.length, 1);
    const rec = await getDownloadRecordById(404, chromeApi.storage.local);
    assert.equal(rec.scanVerdict, "SCAN_FAILED");
    assert.notEqual(rec.scanVerdict, "CLEAN");
  });

  it("recovers stale interrupted SCANNING records on restart", async () => {
    const { chromeApi } = createMockChrome();
    await chromeApi.storage.local.set({
      [DOWNLOADS_STORAGE_KEY]: [
        { downloadId: 505, filename: "old.exe", state: "SCANNING", updatedAt: "2026-01-01T00:00:00.000Z" }
      ]
    });
    const recovered = await recoverStaleDownloadRecords(chromeApi.storage.local);
    assert.equal(recovered.length, 1);
    assert.equal(recovered[0].state, "FAILED");
    assert.equal(recovered[0].scanVerdict, "UNKNOWN");
  });
});
