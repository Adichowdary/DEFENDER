import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  SUPPORTED_LANGUAGES,
  DEFAULT_LANGUAGE,
  LANGUAGE_STORAGE_KEY,
  TRANSLATIONS,
  t,
  getSavedLanguage,
  saveLanguage
} from "../extension/scripts/i18n/translations.js";
import { registerContextMenu } from "../extension/background.js";

describe("Phase 2.6 Stage 4: Complete Multilingual Support", () => {
  it("provides complete translation key parity across en, hi, and te", () => {
    assert.deepEqual(SUPPORTED_LANGUAGES, ["en", "hi", "te"]);
    const enKeys = Object.keys(TRANSLATIONS.en);
    assert.ok(enKeys.length >= 90);

    for (const lang of ["hi", "te"]) {
      for (const key of enKeys) {
        const val = TRANSLATIONS[lang][key];
        assert.equal(
          typeof val,
          "string",
          `Missing translation key "${key}" for language "${lang}"`
        );
        assert.ok(val.trim().length > 0, `Empty translation "${key}" for "${lang}"`);
      }
    }
  });

  it("falls back to English for missing keys or unsupported languages", () => {
    assert.equal(t("fr", "popup.checkBtn"), "Check Website");
    assert.equal(t("hi", "nonexistent.key", "Fallback Text"), "Fallback Text");
    assert.equal(t("te", "nonexistent.key"), "nonexistent.key");
  });

  it("persists and restores selected language via chrome.storage.local", async () => {
    const store = {};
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

    assert.equal(await getSavedLanguage(mockStorage), DEFAULT_LANGUAGE);

    await saveLanguage("te", mockStorage);
    assert.equal(store[LANGUAGE_STORAGE_KEY], "te");
    assert.equal(await getSavedLanguage(mockStorage), "te");

    await saveLanguage("hi", mockStorage);
    assert.equal(await getSavedLanguage(mockStorage), "hi");

    // Unsupported language falls back safely to "en"
    await saveLanguage("xx", mockStorage);
    assert.equal(await getSavedLanguage(mockStorage), "en");
  });

  it("translates all three risk levels and Unicode scripts cleanly", () => {
    for (const code of ["LOW_CONCERN", "MEDIUM_CONCERN", "HIGH_CONCERN"]) {
      assert.ok(t("en", `risk.${code}.label`).length > 0);
      assert.ok(/[\u0900-\u097F]/.test(t("hi", `risk.${code}.summary`)));
      assert.ok(/[\u0C00-\u0C7F]/.test(t("te", `risk.${code}.summary`)));
    }
  });

  it("verifies every data-i18n attribute in popup, history, and settings exists in all languages", () => {
    const files = [
      "extension/popup/popup.html",
      "extension/pages/history.html",
      "extension/pages/settings.html"
    ];
    const attrRegex = /data-i18n(?:-[a-z]+)?="([^"]+)"/g;

    for (const file of files) {
      const html = fs.readFileSync(path.resolve(file), "utf8");
      let match;
      while ((match = attrRegex.exec(html)) !== null) {
        const key = match[1];
        for (const lang of SUPPORTED_LANGUAGES) {
          assert.ok(
            TRANSLATIONS[lang][key],
            `Missing key "${key}" from ${file} in language "${lang}"`
          );
        }
      }
    }
  });

  it("registers localized right-click context menu titles", () => {
    for (const lang of SUPPORTED_LANGUAGES) {
      const created = [];
      registerContextMenu(
        {
          contextMenus: {
            removeAll(cb) {
              cb();
            },
            create(opts) {
              created.push(opts);
            }
          }
        },
        lang
      );
      assert.equal(created.length, 1);
      assert.equal(created[0].title, t(lang, "contextMenu.title"));
    }
  });
});
