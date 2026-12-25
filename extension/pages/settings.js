import { clearHistory } from "../storage/history.js";
import { getScanPreferences, saveScanPreferences } from "../storage/downloads.js";
import { sendNativeRequest } from "../scripts/native-client.js";
import {
  t,
  getSavedLanguage,
  saveLanguage
} from "../scripts/i18n/translations.js";

const clearHistoryBtn = document.getElementById("clear-history-btn");
const confirmGroup = document.getElementById("confirm-group");
const confirmClearBtn = document.getElementById("confirm-clear-btn");
const cancelClearBtn = document.getElementById("cancel-clear-btn");
const statusBanner = document.getElementById("status-banner");
const errorBanner = document.getElementById("error-banner");
const versionEl = document.getElementById("extension-version");
const languageSelect = document.getElementById("language-select");
const prefCheckboxes = document.querySelectorAll("input[data-pref-key]");
const clamavStatusText = document.getElementById("clamav-status-text");

let currentLang = "en";

if (typeof chrome !== "undefined" && chrome.runtime?.getManifest) {
  const manifest = chrome.runtime.getManifest();
  if (manifest?.version) {
    versionEl.textContent = manifest.version;
  }
}

function applyTranslations(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) {
      el.textContent = t(lang, key, el.textContent);
    }
  });
}

function clearBanners() {
  statusBanner.classList.add("hidden");
  errorBanner.classList.add("hidden");
}

languageSelect.addEventListener("change", async () => {
  clearBanners();
  const saved = await saveLanguage(languageSelect.value);
  applyTranslations(saved);
  statusBanner.textContent = t(saved, "settings.languageSaved");
  statusBanner.classList.remove("hidden");
});

clearHistoryBtn.addEventListener("click", () => {
  clearBanners();
  clearHistoryBtn.classList.add("hidden");
  confirmGroup.classList.remove("hidden");
});

cancelClearBtn.addEventListener("click", () => {
  confirmGroup.classList.add("hidden");
  clearHistoryBtn.classList.remove("hidden");
});

confirmClearBtn.addEventListener("click", async () => {
  clearBanners();
  const result = await clearHistory();
  confirmGroup.classList.add("hidden");
  clearHistoryBtn.classList.remove("hidden");

  if (!result.ok) {
    errorBanner.textContent = result.error || t(currentLang, "history.clearError");
    errorBanner.classList.remove("hidden");
    return;
  }

  statusBanner.textContent = t(currentLang, "settings.clearedMsg");
  statusBanner.classList.remove("hidden");
});

async function initSettings() {
  const lang = await getSavedLanguage();
  languageSelect.value = lang;
  applyTranslations(lang);

  const prefs = await getScanPreferences();
  prefCheckboxes.forEach((cb) => {
    const key = cb.dataset.prefKey;
    cb.checked = Boolean(prefs[key]);
    cb.addEventListener("change", async () => {
      clearBanners();
      const updated = {};
      prefCheckboxes.forEach((box) => {
        updated[box.dataset.prefKey] = box.checked;
      });
      await saveScanPreferences(updated);
      statusBanner.textContent = t(currentLang, "settings.scanPrefsSaved");
      statusBanner.classList.remove("hidden");
    });
  });

  if (clamavStatusText) {
    const res = await sendNativeRequest("GET_CLAMAV_STATUS", {});
    if (!res.ok) {
      clamavStatusText.textContent = t(currentLang, "settings.clamavAgentUnavailable", "Local agent unavailable");
    } else if (res.data?.installed) {
      const ver = res.data.engineVersion ? ` (v${res.data.engineVersion})` : "";
      clamavStatusText.textContent = `${t(currentLang, "settings.clamavInstalled", "Installed")}${ver}`;
    } else {
      clamavStatusText.textContent = t(currentLang, "settings.clamavNotInstalled", "Not installed (optional)");
    }
  }
}

initSettings();
