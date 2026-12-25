import { validateUrl } from "../scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../scripts/url-analyzer.js";
import { assessRisk } from "../scripts/risk-engine.js";
import { saveScan } from "../storage/history.js";
import {
  t,
  getSavedLanguage,
  LANGUAGE_STORAGE_KEY
} from "../scripts/i18n/translations.js";

const urlForm = document.getElementById("url-form");
const urlInput = document.getElementById("url-input");
const clearInputBtn = document.getElementById("clear-input-btn");
const inputError = document.getElementById("input-error");

const resultsSection = document.getElementById("results-section");
const riskBanner = document.getElementById("risk-banner");
const riskBadge = document.getElementById("risk-badge");
const riskScore = document.getElementById("risk-score");
const riskSummary = document.getElementById("risk-summary");
const destinationDomain = document.getElementById("destination-domain");
const scannedUrlDisplay = document.getElementById("scanned-url-display");
const breakdownText = document.getElementById("breakdown-text");
const findingsList = document.getElementById("findings-list");
const noFindingsMsg = document.getElementById("no-findings-msg");
const recommendedAction = document.getElementById("recommended-action");
const disclaimerList = document.getElementById("disclaimer-list");

const navButtons = document.querySelectorAll(".nav-btn");

let currentLang = "en";
let lastResultState = null;
let lastErrorCode = null;
let lastErrorFallback = "";

/**
 * Applies static i18n labels across the popup DOM.
 */
function applyStaticTranslations(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key) {
      el.textContent = t(lang, key, el.textContent);
    }
  });

  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (key) {
      el.setAttribute("placeholder", t(lang, key, el.getAttribute("placeholder")));
    }
  });

  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    const key = el.getAttribute("data-i18n-aria");
    if (key) {
      el.setAttribute("aria-label", t(lang, key, el.getAttribute("aria-label")));
    }
  });

  if (lastResultState) {
    renderAssessment(
      lastResultState.normalizedUrl,
      lastResultState.assessment,
      lastResultState.registrableDomain
    );
  }
  if (lastErrorCode) {
    showError(t(lang, `error.${lastErrorCode}`, lastErrorFallback), lastErrorCode, lastErrorFallback);
  }
}

function showError(message, reasonCode = null, fallback = "") {
  lastErrorCode = reasonCode;
  lastErrorFallback = fallback || message;
  inputError.textContent = message;
  inputError.classList.remove("hidden");
}

function clearError() {
  lastErrorCode = null;
  lastErrorFallback = "";
  inputError.textContent = "";
  inputError.classList.add("hidden");
}

function syncClearButton() {
  if (urlInput.value.length > 0) {
    clearInputBtn.classList.remove("hidden");
  } else {
    clearInputBtn.classList.add("hidden");
  }
}

/**
 * Renders the risk assessment results safely using textContent.
 * Actual URLs and domain names are NEVER translated.
 */
function renderAssessment(normalizedUrl, assessment, registrableDomain = "") {
  lastResultState = { normalizedUrl, assessment, registrableDomain };

  riskBanner.classList.remove("risk-low", "risk-medium", "risk-high");
  if (assessment.riskCode === "HIGH_CONCERN") {
    riskBanner.classList.add("risk-high");
  } else if (assessment.riskCode === "MEDIUM_CONCERN") {
    riskBanner.classList.add("risk-medium");
  } else {
    riskBanner.classList.add("risk-low");
  }

  riskBadge.textContent = t(
    currentLang,
    `risk.${assessment.riskCode}.label`,
    assessment.riskLabel
  );
  riskScore.textContent = `${t(currentLang, "popup.riskScore")} ${assessment.score}/100`;
  riskSummary.textContent = t(
    currentLang,
    `risk.${assessment.riskCode}.summary`,
    assessment.summary
  );
  destinationDomain.textContent = registrableDomain
    ? `${t(currentLang, "popup.destinationDomain")} ${registrableDomain}`
    : "";
  scannedUrlDisplay.textContent = normalizedUrl;
  breakdownText.textContent =
    currentLang === "en" ? assessment.breakdownText : "";
  recommendedAction.textContent = t(
    currentLang,
    `risk.${assessment.riskCode}.action`,
    assessment.recommendedAction
  );

  findingsList.replaceChildren();
  if (assessment.findings.length === 0) {
    noFindingsMsg.classList.remove("hidden");
  } else {
    noFindingsMsg.classList.add("hidden");
    for (const finding of assessment.findings) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const header = document.createElement("div");
      header.className = "finding-header";

      const title = document.createElement("span");
      title.className = "finding-title";
      title.textContent = t(
        currentLang,
        `rule.${finding.id}.title`,
        finding.indicator
      );

      const severity = document.createElement("span");
      severity.className = `severity-pill severity-${finding.severity}`;
      severity.textContent = t(
        currentLang,
        `severity.${finding.severity}`,
        finding.severity
      );

      header.appendChild(title);
      header.appendChild(severity);

      const explanation = document.createElement("p");
      explanation.className = "finding-explanation";
      explanation.textContent = t(
        currentLang,
        `rule.${finding.id}.desc`,
        finding.explanation
      );

      li.appendChild(header);
      li.appendChild(explanation);

      if (finding.evidence) {
        const evidenceEl = document.createElement("p");
        evidenceEl.className = "finding-evidence";
        evidenceEl.textContent = `${t(currentLang, "popup.evidenceLabel")} ${finding.evidence}`;
        li.appendChild(evidenceEl);
      }

      const weight = document.createElement("p");
      weight.className = "finding-weight";
      weight.textContent = `${t(currentLang, "popup.riskContribution")} +${finding.weight} ${t(currentLang, "popup.points")}`;

      li.appendChild(weight);
      findingsList.appendChild(li);
    }
  }

  disclaimerList.replaceChildren();
  for (let i = 1; i <= 4; i++) {
    const li = document.createElement("li");
    li.textContent = t(currentLang, `disclaimer.${i}`, assessment.disclaimers[i - 1]);
    disclaimerList.appendChild(li);
  }

  resultsSection.classList.remove("hidden");
}

async function runUrlScan(rawValue) {
  clearError();

  const validation = validateUrl(rawValue);
  if (!validation.valid) {
    lastResultState = null;
    resultsSection.classList.add("hidden");
    showError(
      t(currentLang, `error.${validation.reasonCode}`, validation.error),
      validation.reasonCode,
      validation.error
    );
    return;
  }

  const context = buildAnalysisContext(validation);
  const findings = analyzeUrl(validation);
  const assessment = assessRisk(findings, context);

  renderAssessment(
    validation.normalizedUrl,
    assessment,
    context.domainParts?.registrableDomain || validation.hostname
  );

  await saveScan({
    url: validation.normalizedUrl,
    timestamp: new Date().toISOString(),
    riskCode: assessment.riskCode,
    riskLabel: assessment.riskLabel,
    score: assessment.score,
    summary: assessment.summary,
    findings: assessment.findings
  });
}

async function handleUrlCheck(event) {
  event.preventDefault();
  await runUrlScan(urlInput.value);
}

const PENDING_CHECK_TTL_MS = 60_000;

async function loadPendingContextCheck() {
  if (typeof chrome === "undefined" || !chrome.storage?.local) {
    return;
  }
  const key = "defender_pending_check";
  try {
    const data = await chrome.storage.local.get([key]);
    const pending = data?.[key];
    if (pending && typeof pending.url === "string") {
      await chrome.storage.local.remove([key]);
      const requestedAtMs = Date.parse(pending.requestedAt || "");
      const isStale =
        !Number.isNaN(requestedAtMs) &&
        Date.now() - requestedAtMs > PENDING_CHECK_TTL_MS;
      if (isStale) {
        return;
      }
      urlInput.value = pending.url;
      syncClearButton();
      await runUrlScan(pending.url);
    }
  } catch {
    // Ignore storage read errors during popup initialization.
  }
}

function openExtensionPage(relativePath) {
  const targetUrl =
    typeof chrome !== "undefined" && chrome.runtime?.getURL
      ? chrome.runtime.getURL(relativePath)
      : `../${relativePath}`;

  if (typeof chrome !== "undefined" && chrome.tabs?.create) {
    chrome.tabs.create({ url: targetUrl });
  } else {
    window.open(targetUrl, "_blank", "noopener,noreferrer");
  }
}

urlForm.addEventListener("submit", handleUrlCheck);

urlInput.addEventListener("input", () => {
  clearError();
  syncClearButton();
});

clearInputBtn.addEventListener("click", () => {
  urlInput.value = "";
  lastResultState = null;
  clearError();
  syncClearButton();
  resultsSection.classList.add("hidden");
  urlInput.focus();
});

navButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.nav;
    if (target === "history") {
      openExtensionPage("pages/history.html");
    } else if (target === "quarantine") {
      openExtensionPage("pages/quarantine.html");
    } else if (target === "settings") {
      openExtensionPage("pages/settings.html");
    }
  });
});

if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes[LANGUAGE_STORAGE_KEY]) {
      applyStaticTranslations(changes[LANGUAGE_STORAGE_KEY].newValue || "en");
    }
    if (areaName === "local" && changes.defender_pending_check?.newValue?.url) {
      loadPendingContextCheck();
    }
  });
}

async function initPopup() {
  const lang = await getSavedLanguage();
  applyStaticTranslations(lang);
  syncClearButton();
  await loadPendingContextCheck();
}

initPopup();
