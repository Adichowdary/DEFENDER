import { getHistory, clearHistory } from "../storage/history.js";
import {
  t,
  getSavedLanguage,
  LANGUAGE_STORAGE_KEY
} from "../scripts/i18n/translations.js";

const historyList = document.getElementById("history-list");
const emptyState = document.getElementById("empty-state");
const clearHistoryBtn = document.getElementById("clear-history-btn");
const confirmGroup = document.getElementById("confirm-group");
const confirmClearBtn = document.getElementById("confirm-clear-btn");
const cancelClearBtn = document.getElementById("cancel-clear-btn");
const statusBanner = document.getElementById("status-banner");
const errorBanner = document.getElementById("error-banner");

let currentLang = "en";
let cachedItems = [];

function applyTranslations(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) {
      el.textContent = t(lang, key, el.textContent);
    }
  });

  renderHistory(cachedItems);
}

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.classList.remove("hidden");
}

function showStatus(message) {
  statusBanner.textContent = message;
  statusBanner.classList.remove("hidden");
}

function clearBanners() {
  errorBanner.classList.add("hidden");
  statusBanner.classList.add("hidden");
}

function formatTimestamp(isoString) {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return "Unknown time";
  }
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

function riskClassForCode(riskCode) {
  if (riskCode === "HIGH_CONCERN") return "risk-high";
  if (riskCode === "MEDIUM_CONCERN") return "risk-medium";
  return "risk-low";
}

function renderHistory(items) {
  cachedItems = Array.isArray(items) ? items : [];
  historyList.replaceChildren();

  if (cachedItems.length === 0) {
    emptyState.classList.remove("hidden");
    clearHistoryBtn.disabled = true;
    confirmGroup.classList.add("hidden");
    clearHistoryBtn.classList.remove("hidden");
    return;
  }

  emptyState.classList.add("hidden");
  clearHistoryBtn.disabled = false;

  for (const item of cachedItems) {
    const li = document.createElement("li");
    li.className = "history-card";

    const top = document.createElement("div");
    top.className = "card-top";

    const pill = document.createElement("span");
    pill.className = `risk-pill ${riskClassForCode(item.riskCode)}`;
    const translatedRisk = t(currentLang, `risk.${item.riskCode}.label`, item.riskLabel);
    pill.textContent = `${translatedRisk} (${item.score}/100)`;

    const meta = document.createElement("span");
    meta.className = "scan-meta";
    meta.textContent = formatTimestamp(item.timestamp);

    top.appendChild(pill);
    top.appendChild(meta);

    // Display URL as plain text (never translated, never a live clickable link).
    const urlEl = document.createElement("p");
    urlEl.className = "scan-url";
    urlEl.textContent = item.url;

    const summaryEl = document.createElement("p");
    summaryEl.className = "scan-summary";
    summaryEl.textContent = t(currentLang, `risk.${item.riskCode}.summary`, item.summary);

    li.appendChild(top);
    li.appendChild(urlEl);
    li.appendChild(summaryEl);

    if (Array.isArray(item.findings) && item.findings.length > 0) {
      const miniList = document.createElement("ul");
      miniList.className = "findings-mini-list";
      for (const finding of item.findings) {
        const fLi = document.createElement("li");
        const title = t(currentLang, `rule.${finding.id}.title`, finding.indicator);
        const sev = t(currentLang, `severity.${finding.severity}`, finding.severity);
        fLi.textContent = `${title} (${sev})`;
        miniList.appendChild(fLi);
      }
      li.appendChild(miniList);
    }

    historyList.appendChild(li);
  }
}

async function loadHistory() {
  clearBanners();
  currentLang = await getSavedLanguage();
  applyTranslations(currentLang);

  const result = await getHistory();
  if (!result.ok) {
    showError(result.error || t(currentLang, "history.loadError"));
    renderHistory([]);
    return;
  }
  renderHistory(result.items);
}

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
    showError(result.error || t(currentLang, "history.clearError"));
    return;
  }

  renderHistory([]);
  showStatus(t(currentLang, "history.clearedMsg"));
});

if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes[LANGUAGE_STORAGE_KEY]) {
      applyTranslations(changes[LANGUAGE_STORAGE_KEY].newValue || "en");
    }
  });
}

loadHistory();
