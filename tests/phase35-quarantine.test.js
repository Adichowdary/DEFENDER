import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { TRANSLATIONS } from "../extension/scripts/i18n/translations.js";
import { sendNativeRequest } from "../extension/scripts/native-client.js";

describe("Phase 3.5 Quarantine & File Management", () => {
  it("provides complete en, hi, and te translations for all quarantine.html data-i18n keys", () => {
    const html = fs.readFileSync(path.resolve("extension/pages/quarantine.html"), "utf8");
    const matches = [...html.matchAll(/data-i18n="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(matches.length > 0);
    for (const key of matches) {
      assert.ok(TRANSLATIONS.en[key], `Missing en key: ${key}`);
      assert.ok(TRANSLATIONS.hi[key], `Missing hi key: ${key}`);
      assert.ok(TRANSLATIONS.te[key], `Missing te key: ${key}`);
    }
  });

  it("sends allowlisted quarantine operations and handles structured errors", async () => {
    const sent = [];
    const mockChrome = {
      runtime: {
        lastError: null,
        connectNative() {
          const msgListeners = [];
          return {
            onMessage: { addListener: (fn) => msgListeners.push(fn) },
            onDisconnect: { addListener() {} },
            postMessage(msg) {
              sent.push(msg);
              queueMicrotask(() => {
                if (msg.type === "LIST_QUARANTINE") {
                  for (const fn of msgListeners) {
                    fn({ requestId: msg.requestId, ok: true, data: { items: [] } });
                  }
                } else {
                  for (const fn of msgListeners) {
                    fn({
                      requestId: msg.requestId,
                      ok: false,
                      errorCode: "CONFIRMATION_REQUIRED",
                      error: "Explicit confirmation required."
                    });
                  }
                }
              });
            },
            disconnect() {}
          };
        }
      }
    };

    const listRes = await sendNativeRequest("LIST_QUARANTINE", {}, { chromeApi: mockChrome });
    assert.equal(listRes.ok, true);
    assert.deepEqual(listRes.data.items, []);

    const errRes = await sendNativeRequest(
      "DELETE_QUARANTINE",
      { quarantineId: "a".repeat(32), confirm: false },
      { chromeApi: mockChrome }
    );
    assert.equal(errRes.ok, false);
    assert.equal(errRes.errorCode, "CONFIRMATION_REQUIRED");
    assert.equal(sent.length, 2);
  });
});
