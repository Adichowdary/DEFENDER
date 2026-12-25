import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { classifyDownload } from "../extension/scripts/download-classifier.js";
import {
  DOWNLOAD_STATES,
  getDownloadRecordById,
  saveDownloadRecord,
  recoverStaleDownloadRecords
} from "../extension/storage/downloads.js";
import {
  handleDownloadCreated,
  handleDownloadChanged,
  handleDownloadErased
} from "../extension/background.js";

function createMockChrome({ agentResponse = null, disconnect = false, lang = "en" } = {}) {
  const store = { defender_language: lang };
  const notifications = [];

  return {
    notificationsCreated: notifications,
    storage: {
      local: {
        get(keys, cb) {
          const res = {};
          for (const k of keys) if (k in store) res[k] = store[k];
          if (cb) cb(res);
          return Promise.resolve(res);
        },
        set(items, cb) {
          Object.assign(store, items);
          if (cb) cb();
          return Promise.resolve();
        }
      }
    },
    notifications: {
      create(id, opts) {
        notifications.push({ id, opts });
      }
    },
    runtime: {
      lastError: disconnect ? { message: "Native host not found." } : null,
      connectNative() {
        let msgCb = null;
        let discCb = null;
        return {
          onMessage: { addListener(cb) { msgCb = cb; } },
          onDisconnect: { addListener(cb) { discCb = cb; } },
          postMessage(msg) {
            setTimeout(() => {
              if (disconnect) discCb();
              else msgCb(agentResponse || { ok: true, type: msg.type, data: { verdict: "UNKNOWN" } });
            }, 5);
          },
          disconnect() {}
        };
      }
    }
  };
}

describe("Phase 3.3 Automatic Download Monitoring", () => {
  it("classifies normal user download vs JS blob, double-extension, RTLO, and executable downloads", () => {
    const normal = classifyDownload({
      filename: "C:\\Users\\test\\Downloads\\report.pdf",
      url: "https://example.com/files/report.pdf",
      referrer: "https://example.com/docs"
    });
    assert.equal(normal.initiationClass, "USER_INITIATED");
    assert.equal(normal.isUnexpected, false);

    const blobExe = classifyDownload({
      filename: "installer.exe",
      url: "blob:https://example.com/1234",
      referrer: ""
    });
    assert.equal(blobExe.initiationClass, "AUTOMATIC_OR_UNEXPECTED");
    assert.ok(blobExe.reasons.includes("JS_BLOB_OR_DATA_DOWNLOAD"));
    assert.ok(blobExe.reasons.includes("EXECUTABLE_FILE"));

    const doubleExt = classifyDownload({
      filename: "invoice.pdf.exe",
      url: "https://example.com/invoice.pdf.exe",
      referrer: "https://example.com"
    });
    assert.equal(doubleExt.isUnexpected, true);
    assert.ok(doubleExt.reasons.includes("DOUBLE_EXTENSION"));

    const rtlo = classifyDownload({
      filename: "report\u202Efdp.exe",
      url: "https://example.com/file"
    });
    assert.equal(rtlo.isUnexpected, true);
    assert.ok(rtlo.reasons.includes("RTLO_FILENAME_SPOOFING"));
  });

  it("detects multiple burst downloads from the same origin", () => {
    const burst = classifyDownload(
      { filename: "script.ps1", url: "https://example.com/s2.ps1", referrer: "https://example.com" },
      { recentOriginCount: 2 }
    );
    assert.equal(burst.isUnexpected, true);
    assert.ok(burst.reasons.includes("MULTIPLE_BURST_DOWNLOADS"));
  });

  it("handles created -> complete lifecycle with Native Messaging agent and deduplicates notifications", async () => {
    const chromeApi = createMockChrome({
      lang: "hi",
      agentResponse: { ok: true, type: "SCAN_REQUEST", data: { verdict: "UNKNOWN" } }
    });

    const item = {
      id: 101,
      filename: "C:\\Downloads\\payload.pdf.exe",
      url: "blob:https://evil.example/abc",
      fileSize: 2048,
      mime: "application/octet-stream"
    };

    const created = await handleDownloadCreated(item, chromeApi);
    assert.equal(created.state, DOWNLOAD_STATES.DOWNLOADING);
    assert.equal(chromeApi.notificationsCreated.length, 1);
    assert.ok(/[\u0900-\u097F]/.test(chromeApi.notificationsCreated[0].opts.title));

    // Duplicate onCreated for same ID must not duplicate notification
    await handleDownloadCreated(item, chromeApi);
    assert.equal(chromeApi.notificationsCreated.length, 1);

    const completed = await handleDownloadChanged({ id: 101, state: { current: "complete" } }, chromeApi);
    assert.equal(completed.state, DOWNLOAD_STATES.SCAN_RESULT_AVAILABLE);
    assert.equal(completed.scanVerdict, "UNKNOWN");
  });

  it("never marks unavailable or malformed agent scans as CLEAN", async () => {
    const chromeDisconnected = createMockChrome({ disconnect: true, lang: "te" });
    await handleDownloadCreated(
      { id: 202, filename: "setup.exe", url: "https://example.com/setup.exe" },
      chromeDisconnected
    );
    const failed = await handleDownloadChanged(
      { id: 202, state: { current: "complete" } },
      chromeDisconnected
    );
    assert.equal(failed.state, DOWNLOAD_STATES.FAILED);
    assert.equal(failed.scanVerdict, "SCAN_FAILED");
    assert.notEqual(failed.scanVerdict, "CLEAN");
  });

  it("handles interrupted, cancelled, erased downloads and recovers stale records", async () => {
    const chromeApi = createMockChrome();
    await handleDownloadCreated(
      { id: 303, filename: "a.zip", url: "https://example.com/a.zip", referrer: "https://example.com" },
      chromeApi
    );
    const cancelled = await handleDownloadChanged(
      { id: 303, state: { current: "interrupted" }, error: { current: "USER_CANCELED" } },
      chromeApi
    );
    assert.equal(cancelled.state, DOWNLOAD_STATES.CANCELLED);

    await handleDownloadCreated(
      { id: 404, filename: "b.zip", url: "https://example.com/b.zip", referrer: "https://example.com" },
      chromeApi
    );
    const erased = await handleDownloadErased(404, chromeApi);
    assert.equal(erased.state, DOWNLOAD_STATES.CANCELLED);

    // Stale record recovery
    await saveDownloadRecord(
      { downloadId: 505, filename: "stale.exe", state: DOWNLOAD_STATES.SCANNING },
      chromeApi.storage.local
    );
    await recoverStaleDownloadRecords(chromeApi.storage.local, Date.now() + 10 * 60 * 1000);
    const recovered = await getDownloadRecordById(505, chromeApi.storage.local);
    assert.equal(recovered.state, DOWNLOAD_STATES.FAILED);
    assert.equal(recovered.scanVerdict, "UNKNOWN");
  });
});
