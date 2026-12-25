import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  CONTEXT_MENU_ID,
  PENDING_CHECK_KEY,
  registerContextMenu,
  handleContextMenuClick
} from "../extension/background.js";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";

describe("Phase 2.6 Stage 3: User Protection UX", () => {
  it("configures manifest.json with minimal storage + contextMenus permissions and background service worker", () => {
    const manifest = JSON.parse(fs.readFileSync(path.resolve("extension/manifest.json"), "utf8"));
    assert.equal(manifest.manifest_version, 3);
    assert.ok(manifest.permissions.includes("storage"));
    assert.ok(manifest.permissions.includes("contextMenus"));
    assert.equal(manifest.background?.service_worker, "background.js");
    assert.equal(manifest.background?.type, "module");
  });

  it("registers the right-click context menu item idempotently", () => {
    const created = [];
    let removedAll = false;
    const mockChrome = {
      contextMenus: {
        removeAll(cb) {
          removedAll = true;
          cb();
        },
        create(opts) {
          created.push(opts);
        }
      }
    };

    registerContextMenu(mockChrome);
    assert.equal(removedAll, true);
    assert.equal(created.length, 1);
    assert.equal(created[0].id, CONTEXT_MENU_ID);
    assert.equal(created[0].title, "Check this link with DEFENDER");
    assert.deepEqual(created[0].contexts, ["link"]);
  });

  it("handles valid, invalid, and unrelated context-menu clicks safely without visiting the link", async () => {
    const stored = {};
    let openedPopup = 0;
    const mockChrome = {
      storage: {
        local: {
          set(items, cb) {
            Object.assign(stored, items);
            if (cb) cb();
            return Promise.resolve();
          }
        }
      },
      action: {
        openPopup() {
          openedPopup += 1;
          return Promise.resolve();
        }
      }
    };

    // Unrelated menu item -> ignored
    const ignored = await handleContextMenuClick(
      { menuItemId: "other-item", linkUrl: "https://example.com" },
      mockChrome
    );
    assert.equal(ignored, false);
    assert.equal(openedPopup, 0);

    // Valid link -> queued in storage and popup opened
    const ok = await handleContextMenuClick(
      { menuItemId: CONTEXT_MENU_ID, linkUrl: "https://paypal.com.verify.example/login" },
      mockChrome
    );
    assert.equal(ok, true);
    assert.equal(openedPopup, 1);
    assert.equal(stored[PENDING_CHECK_KEY].url, "https://paypal.com.verify.example/login");

    // Dangerous javascript: link -> queued for safe validator rejection, never executed
    const jsLink = await handleContextMenuClick(
      { menuItemId: CONTEXT_MENU_ID, linkUrl: "javascript:alert(1)" },
      mockChrome
    );
    assert.equal(jsLink, true);
    assert.equal(validateUrl(stored[PENDING_CHECK_KEY].url).valid, false);
  });

  it("produces all three traffic-light risk levels with registrable destination domains", () => {
    const lowV = validateUrl("https://docs.github.com/en/guide");
    const lowR = assessRisk(analyzeUrl(lowV), buildAnalysisContext(lowV));
    assert.equal(lowR.riskCode, "LOW_CONCERN");
    assert.equal(buildAnalysisContext(lowV).domainParts.registrableDomain, "github.com");

    const medV = validateUrl("https://evil.example/paypal/verify/account");
    const medR = assessRisk(analyzeUrl(medV), buildAnalysisContext(medV));
    assert.equal(medR.riskCode, "MEDIUM_CONCERN");
    assert.equal(buildAnalysisContext(medV).domainParts.registrableDomain, "evil.example");

    const highV = validateUrl("http://paypal.com@192.0.2.1:4444/login/verify/password");
    const highR = assessRisk(analyzeUrl(highV), buildAnalysisContext(highV));
    assert.equal(highR.riskCode, "HIGH_CONCERN");
  });

  it("includes traffic-light, destination domain, and India 1930 / cybercrime.gov.in guidance in popup and settings", () => {
    const popupHtml = fs.readFileSync(path.resolve("extension/popup/popup.html"), "utf8");
    const settingsHtml = fs.readFileSync(path.resolve("extension/pages/settings.html"), "utf8");

    assert.ok(popupHtml.includes('id="traffic-light-dot"'));
    assert.ok(popupHtml.includes('id="destination-domain"'));
    assert.ok(popupHtml.includes("What should I do now?"));
    assert.ok(popupHtml.includes("1930"));
    assert.ok(popupHtml.includes("https://cybercrime.gov.in/"));

    assert.ok(settingsHtml.includes("1930"));
    assert.ok(settingsHtml.includes("https://cybercrime.gov.in/"));
  });

  it("ensures popup.css uses responsive width without horizontal overflow", () => {
    const popupCss = fs.readFileSync(path.resolve("extension/popup/popup.css"), "utf8");
    assert.ok(popupCss.includes("width: 100%"));
    assert.ok(popupCss.includes("overflow-x: hidden"));
  });

  it("verifies official logo asset, resized PNG icons, manifest references, and header alt text", () => {
    assert.equal(fs.existsSync(path.resolve("extension/assets/logo.png")), true);
    const manifest = JSON.parse(fs.readFileSync(path.resolve("extension/manifest.json"), "utf8"));

    for (const size of [16, 32, 48, 128]) {
      const rel = `assets/icons/icon${size}.png`;
      const full = path.resolve("extension", rel);
      assert.equal(fs.existsSync(full), true, `Missing ${rel}`);
      const buf = fs.readFileSync(full);
      assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
      assert.equal(buf.readUInt32BE(16), size);
      assert.equal(buf.readUInt32BE(20), size);
      assert.equal(manifest.icons[String(size)], rel);
      assert.equal(manifest.action.default_icon[String(size)], rel);
    }

    for (const page of [
      "extension/popup/popup.html",
      "extension/pages/history.html",
      "extension/pages/settings.html"
    ]) {
      const html = fs.readFileSync(path.resolve(page), "utf8");
      assert.ok(html.includes('src="../assets/icons/icon48.png"'), `Missing logo img in ${page}`);
      assert.ok(html.includes('alt="DEFENDER Logo"'), `Missing accessible alt text in ${page}`);
    }
  });
});
