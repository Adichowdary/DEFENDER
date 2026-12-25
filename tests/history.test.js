import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  saveScan,
  getHistory,
  clearHistory,
  MAX_HISTORY_ITEMS
} from "../extension/storage/history.js";

function createMockStorage(initial = {}) {
  const store = { ...initial };
  return {
    get(keys, cb) {
      const result = {};
      for (const k of keys) {
        if (k in store) result[k] = store[k];
      }
      if (cb) cb(result);
      return Promise.resolve(result);
    },
    set(items, cb) {
      Object.assign(store, items);
      if (cb) cb();
      return Promise.resolve();
    },
    remove(keys, cb) {
      for (const k of keys) {
        delete store[k];
      }
      if (cb) cb();
      return Promise.resolve();
    }
  };
}

describe("local scan history", () => {
  it("saves scans and returns them newest first", async () => {
    const storage = createMockStorage();

    await saveScan(
      {
        url: "https://first.example",
        timestamp: "2026-01-01T10:00:00.000Z",
        riskCode: "LOW_CONCERN",
        riskLabel: "LOW CONCERN",
        score: 0,
        summary: "No obvious warning signs were identified.",
        findings: []
      },
      storage
    );

    await saveScan(
      {
        url: "https://second.example",
        timestamp: "2026-01-01T11:00:00.000Z",
        riskCode: "MEDIUM_CONCERN",
        riskLabel: "MEDIUM CONCERN",
        score: 25,
        summary: "Some suspicious characteristics were found. Be careful.",
        findings: []
      },
      storage
    );

    const res = await getHistory(storage);
    assert.equal(res.ok, true);
    assert.equal(res.items.length, 2);
    assert.equal(res.items[0].url, "https://second.example");
    assert.equal(res.items[1].url, "https://first.example");
  });

  it("caps stored history at 20 items", async () => {
    const storage = createMockStorage();

    for (let i = 1; i <= 25; i++) {
      await saveScan(
        {
          url: `https://site-${i}.example`,
          timestamp: new Date(Date.UTC(2026, 0, 1, 0, i, 0)).toISOString(),
          riskCode: "LOW_CONCERN",
          riskLabel: "LOW CONCERN",
          score: 0,
          summary: "No obvious warning signs were identified.",
          findings: []
        },
        storage
      );
    }

    const res = await getHistory(storage);
    assert.equal(res.ok, true);
    assert.equal(res.items.length, MAX_HISTORY_ITEMS);
    assert.equal(res.items[0].url, "https://site-25.example");
    assert.equal(res.items[19].url, "https://site-6.example");
  });

  it("clears all saved scan history", async () => {
    const storage = createMockStorage();
    await saveScan(
      {
        url: "https://example.com",
        riskCode: "LOW_CONCERN",
        riskLabel: "LOW CONCERN",
        score: 0,
        summary: "No obvious warning signs were identified.",
        findings: []
      },
      storage
    );

    const cleared = await clearHistory(storage);
    assert.equal(cleared.ok, true);

    const after = await getHistory(storage);
    assert.equal(after.ok, true);
    assert.equal(after.items.length, 0);
  });

  it("strips unexpected fields like passwords or cookies", async () => {
    const storage = createMockStorage();
    await saveScan(
      {
        url: "https://example.com",
        password: "secret",
        cookies: "session=123",
        riskCode: "LOW_CONCERN",
        riskLabel: "LOW CONCERN",
        score: 0,
        summary: "No obvious warning signs were identified.",
        findings: []
      },
      storage
    );

    const res = await getHistory(storage);
    assert.equal("password" in res.items[0], false);
    assert.equal("cookies" in res.items[0], false);
  });

  it("handles storage errors gracefully", async () => {
    const brokenStorage = {
      get() {
        return Promise.reject(new Error("Quota exceeded"));
      },
      set() {
        return Promise.reject(new Error("Quota exceeded"));
      },
      remove() {
        return Promise.reject(new Error("Remove failed"));
      }
    };

    const getRes = await getHistory(brokenStorage);
    assert.equal(getRes.ok, false);
    assert.match(getRes.error, /Quota exceeded/);

    const saveRes = await saveScan({ url: "https://example.com" }, brokenStorage);
    assert.equal(saveRes.ok, false);

    const clearRes = await clearHistory(brokenStorage);
    assert.equal(clearRes.ok, false);
  });
});
