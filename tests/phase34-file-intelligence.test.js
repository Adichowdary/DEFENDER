import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { handleDownloadCreated, handleDownloadChanged } from "../extension/background.js";
import {
  DOWNLOAD_STATES,
  DEFAULT_SCAN_PREFERENCES,
  getDownloadRecordById,
  getScanPreferences,
  saveScanPreferences
} from "../extension/storage/downloads.js";

describe("Phase 3.4 File Intelligence & SHA-256 Integration", () => {
  it("resolves filePath via chrome.downloads.search and stores hash/format/verdict without file contents", async () => {
    const store = { defender_language: "en" };
    let capturedRequest = null;

    const chromeApi = {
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
      downloads: {
        search(query, cb) {
          const items = [{ id: query.id, filename: "C:\\Users\\test\\Downloads\\invoice.pdf", fileSize: 512 }];
          if (cb) cb(items);
          return Promise.resolve(items);
        }
      },
      notifications: { create() {} },
      runtime: {
        lastError: null,
        connectNative() {
          let msgCb = null;
          return {
            onMessage: { addListener(cb) { msgCb = cb; } },
            onDisconnect: { addListener() {} },
            postMessage(msg) {
              capturedRequest = msg;
              setTimeout(() => {
                msgCb({
                  ok: true,
                  type: "SCAN_REQUEST",
                  requestId: msg.requestId,
                  data: {
                    downloadId: msg.downloadId,
                    filename: msg.filename,
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    detectedFormat: "pe_executable",
                    fileSize: 512,
                    scanTimestamp: "2026-12-25T00:40:00.000Z",
                    indicators: [{ id: "EXECUTABLE_DISGUISED_AS_DOCUMENT", severity: "strong", explanation: "Mismatch" }],
                    verdict: "SUSPICIOUS",
                    explanation: "Suspicious file characteristics detected."
                  }
                });
              }, 5);
            },
            disconnect() {}
          };
        }
      }
    };

    await handleDownloadCreated(
      { id: 701, url: "https://example.com/invoice.pdf", referrer: "https://example.com" },
      chromeApi
    );
    const done = await handleDownloadChanged({ id: 701, state: { current: "complete" } }, chromeApi);

    assert.equal(capturedRequest.filePath, "C:\\Users\\test\\Downloads\\invoice.pdf");
    assert.equal(done.state, DOWNLOAD_STATES.SCAN_RESULT_AVAILABLE);
    assert.equal(done.scanVerdict, "SUSPICIOUS");
    assert.equal(done.detectedFormat, "pe_executable");
    assert.equal(done.sha256.length, 64);

    const saved = await getDownloadRecordById(701, chromeApi.storage.local);
    assert.equal(saved.scanVerdict, "SUSPICIOUS");
    assert.equal("fileContents" in saved, false);
  });

  it("persists download scan preferences and handles SKIPPED_BY_POLICY without SHA-256", async () => {
    const store = { defender_language: "en" };
    let capturedPrefs = null;
    const mockStorage = {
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
    };

    const defs = await getScanPreferences(mockStorage);
    assert.deepEqual(defs, DEFAULT_SCAN_PREFERENCES);
    await saveScanPreferences({ ...defs, documents: false }, mockStorage);
    const updatedPrefs = await getScanPreferences(mockStorage);
    assert.equal(updatedPrefs.documents, false);
    assert.equal(updatedPrefs.images, false);

    const chromeApi = {
      storage: { local: mockStorage },
      downloads: {
        search(q, cb) {
          const items = [{ id: q.id, filename: "C:\\Users\\test\\Downloads\\photo.jpg", fileSize: 2048 }];
          if (cb) cb(items);
          return Promise.resolve(items);
        }
      },
      notifications: { create() {} },
      runtime: {
        lastError: null,
        connectNative() {
          let msgCb = null;
          return {
            onMessage: { addListener(cb) { msgCb = cb; } },
            onDisconnect: { addListener() {} },
            postMessage(msg) {
              capturedPrefs = msg.scanPreferences;
              setTimeout(() => {
                msgCb({
                  ok: true,
                  type: "SCAN_REQUEST",
                  requestId: msg.requestId,
                  data: {
                    downloadId: msg.downloadId,
                    filename: msg.filename,
                    detectedFormat: "jpeg_image",
                    category: "images",
                    fileSize: 2048,
                    scanTimestamp: "2026-12-25T08:20:00.000Z",
                    indicators: [],
                    verdict: "SKIPPED_BY_POLICY",
                    explanation: "Skipped ordinary image file."
                  }
                });
              }, 5);
            },
            disconnect() {}
          };
        }
      }
    };

    await handleDownloadCreated({ id: 702, url: "https://example.com/photo.jpg", referrer: "https://example.com" }, chromeApi);
    const done = await handleDownloadChanged({ id: 702, state: { current: "complete" } }, chromeApi);

    assert.equal(capturedPrefs.documents, false);
    assert.equal(done.scanVerdict, "SKIPPED_BY_POLICY");
    assert.equal(done.sha256, "");
  });
});
