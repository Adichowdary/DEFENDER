import { sendNativeRequest } from "../scripts/native-client.js";
import { getDownloadRecords, saveDownloadRecord } from "../storage/downloads.js";
import {
  getSavedLanguage,
  LANGUAGE_STORAGE_KEY,
  t
} from "../scripts/i18n/translations.js";

function applyTranslations(lang) {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    el.textContent = t(lang, key, el.textContent);
  });
}

const statusBanner = document.getElementById("status-banner");
const errorBanner = document.getElementById("error-banner");
const refreshBtn = document.getElementById("refresh-btn");
const candidatesList = document.getElementById("candidates-list");
const candidatesEmpty = document.getElementById("candidates-empty");
const quarantineList = document.getElementById("quarantine-list");
const emptyState = document.getElementById("empty-state");

let currentLang = "en";

function showStatus(msg) {
  errorBanner.classList.add("hidden");
  statusBanner.textContent = msg;
  statusBanner.classList.remove("hidden");
}

function showError(msg) {
  statusBanner.classList.add("hidden");
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

function clearBanners() {
  statusBanner.classList.add("hidden");
  errorBanner.classList.add("hidden");
}

function formatBytes(bytes) {
  if (typeof bytes !== "number" || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function createMetaField(label, value) {
  const wrap = document.createElement("div");
  const lbl = document.createElement("span");
  lbl.textContent = `${label}: `;
  const val = document.createElement("span");
  val.className = "meta-value";
  val.textContent = value;
  wrap.appendChild(lbl);
  wrap.appendChild(val);
  return wrap;
}

function buildConfirmationBox({ message, isDanger = false, confirmLabel, cancelLabel, onConfirm }) {
  const box = document.createElement("div");
  box.className = isDanger ? "confirm-box danger hidden" : "confirm-box hidden";

  const text = document.createElement("p");
  text.className = "confirm-text";
  text.textContent = message;

  const btns = document.createElement("div");
  btns.className = "confirm-btns";

  const confirmBtn = document.createElement("button");
  confirmBtn.type = "button";
  confirmBtn.className = isDanger ? "danger-btn" : "primary-btn";
  confirmBtn.textContent = confirmLabel;

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "secondary-btn";
  cancelBtn.textContent = cancelLabel;

  cancelBtn.addEventListener("click", () => {
    box.classList.add("hidden");
  });

  confirmBtn.addEventListener("click", async () => {
    confirmBtn.disabled = true;
    await onConfirm();
    confirmBtn.disabled = false;
  });

  btns.appendChild(confirmBtn);
  btns.appendChild(cancelBtn);
  box.appendChild(text);
  box.appendChild(btns);
  return box;
}

function renderCandidates(records) {
  candidatesList.textContent = "";
  const eligible = records.filter(
    (r) =>
      r.filePath &&
      !r.quarantined &&
      r.state === "SCAN_RESULT_AVAILABLE" &&
      ["SUSPICIOUS", "MALICIOUS", "UNKNOWN", "SCAN_FAILED"].includes(r.scanVerdict)
  );

  if (eligible.length === 0) {
    candidatesEmpty.classList.remove("hidden");
    return;
  }
  candidatesEmpty.classList.add("hidden");

  for (const rec of eligible) {
    const li = document.createElement("li");
    li.className = "q-card";

    const header = document.createElement("div");
    header.className = "q-card-header";
    const nameEl = document.createElement("span");
    nameEl.className = "q-filename";
    nameEl.textContent = rec.filename || "unknown";
    const badge = document.createElement("span");
    const verdict = rec.scanVerdict || "UNKNOWN";
    badge.className = `verdict-badge verdict-${verdict.toLowerCase()}`;
    badge.textContent = verdict;
    header.appendChild(nameEl);
    header.appendChild(badge);
    li.appendChild(header);

    const grid = document.createElement("div");
    grid.className = "meta-grid";
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelSize", "File size"), formatBytes(rec.fileSize)));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelSha", "SHA-256"), rec.sha256 || "—"));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelDownloadDate", "Downloaded"), formatDate(rec.startTime)));
    li.appendChild(grid);

    const actions = document.createElement("div");
    actions.className = "card-actions";
    const qBtn = document.createElement("button");
    qBtn.type = "button";
    qBtn.className = "primary-btn";
    qBtn.textContent = t(currentLang, "quarantine.quarantineBtn", "Quarantine File");
    actions.appendChild(qBtn);
    li.appendChild(actions);

    const confirmBox = buildConfirmationBox({
      message: t(currentLang, "quarantine.confirmQuarantine", "Move this file into secure local quarantine?"),
      confirmLabel: t(currentLang, "history.confirmBtn", "Confirm"),
      cancelLabel: t(currentLang, "history.cancelBtn", "Cancel"),
      onConfirm: async () => {
        clearBanners();
        const reply = await sendNativeRequest("QUARANTINE_FILE", {
          downloadId: rec.downloadId,
          filename: rec.filename,
          filePath: rec.filePath,
          expectedSha256: rec.sha256 || undefined,
          verdict: rec.scanVerdict || "UNKNOWN",
          indicators: Array.isArray(rec.indicators) ? rec.indicators : [],
          category: rec.category || rec.fileCategory || "other",
          originalDownloadDate: rec.startTime || ""
        });
        if (!reply.ok) {
          showError(reply.error || t(currentLang, "quarantine.actionError", "Quarantine operation failed."));
          return;
        }
        await saveDownloadRecord({
          ...rec,
          quarantined: true,
          quarantineId: reply.data?.quarantineId || ""
        });
        showStatus(t(currentLang, "quarantine.quarantineSuccess", "File moved to secure quarantine and verified."));
        await loadAll();
      }
    });

    qBtn.addEventListener("click", () => {
      confirmBox.classList.toggle("hidden");
    });

    li.appendChild(confirmBox);
    candidatesList.appendChild(li);
  }
}

function renderVault(items) {
  quarantineList.textContent = "";
  if (!items || items.length === 0) {
    emptyState.classList.remove("hidden");
    return;
  }
  emptyState.classList.add("hidden");

  for (const item of items) {
    const li = document.createElement("li");
    li.className = "q-card";

    const header = document.createElement("div");
    header.className = "q-card-header";
    const nameEl = document.createElement("span");
    nameEl.className = "q-filename";
    nameEl.textContent = item.filename || "unknown";

    const badge = document.createElement("span");
    const verdict = item.verdict || "UNKNOWN";
    badge.className = `verdict-badge verdict-${verdict.toLowerCase()}`;
    badge.textContent = verdict;
    header.appendChild(nameEl);
    header.appendChild(badge);
    li.appendChild(header);

    const grid = document.createElement("div");
    grid.className = "meta-grid";
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelCategory", "Category"), item.category || "other"));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelSize", "File size"), formatBytes(item.fileSize)));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelSha", "SHA-256"), item.sha256 || "—"));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelDownloadDate", "Downloaded"), formatDate(item.originalDownloadDate)));
    grid.appendChild(createMetaField(t(currentLang, "quarantine.labelQuarantineDate", "Quarantined"), formatDate(item.quarantineDate)));
    li.appendChild(grid);

    if (Array.isArray(item.indicators) && item.indicators.length > 0) {
      const indList = document.createElement("ul");
      indList.className = "indicators-list";
      for (const ind of item.indicators) {
        const indLi = document.createElement("li");
        indLi.textContent = ind.explanation || ind.id || String(ind);
        indList.appendChild(indLi);
      }
      li.appendChild(indList);
    }

    const actions = document.createElement("div");
    actions.className = "card-actions";

    const restoreBtn = document.createElement("button");
    restoreBtn.type = "button";
    restoreBtn.className = "secondary-btn";
    restoreBtn.textContent = t(currentLang, "quarantine.restoreBtn", "Restore");

    const deleteBtn = document.createElement("button");
    deleteBtn.type = "button";
    deleteBtn.className = "danger-outline-btn";
    deleteBtn.textContent = t(currentLang, "quarantine.deleteBtn", "Permanently Delete");

    actions.appendChild(restoreBtn);
    actions.appendChild(deleteBtn);
    li.appendChild(actions);

    const restoreConfirm = buildConfirmationBox({
      message: item.unresolvedDetection
        ? t(
            currentLang,
            "quarantine.confirmRestoreUnresolved",
            "Warning: This file has unresolved security detections. Restore it to its original folder only if you trust it."
          )
        : t(currentLang, "quarantine.confirmRestore", "Restore this file to its original folder?"),
      confirmLabel: t(currentLang, "history.confirmBtn", "Confirm"),
      cancelLabel: t(currentLang, "history.cancelBtn", "Cancel"),
      onConfirm: async () => {
        clearBanners();
        const reply = await sendNativeRequest("RESTORE_QUARANTINE", {
          quarantineId: item.quarantineId,
          confirm: true
        });
        if (!reply.ok) {
          showError(reply.error || t(currentLang, "quarantine.actionError", "Restore failed."));
          return;
        }
        showStatus(t(currentLang, "quarantine.restoreSuccess", "File verified and restored."));
        await loadAll();
      }
    });

    const deleteConfirm = buildConfirmationBox({
      message: t(
        currentLang,
        "quarantine.confirmDelete",
        "Warning: Permanent deletion cannot be undone. Delete this quarantined file?"
      ),
      isDanger: true,
      confirmLabel: t(currentLang, "history.confirmBtn", "Confirm"),
      cancelLabel: t(currentLang, "history.cancelBtn", "Cancel"),
      onConfirm: async () => {
        clearBanners();
        const reply = await sendNativeRequest("DELETE_QUARANTINE", {
          quarantineId: item.quarantineId,
          confirm: true
        });
        if (!reply.ok) {
          showError(reply.error || t(currentLang, "quarantine.actionError", "Deletion failed."));
          return;
        }
        showStatus(t(currentLang, "quarantine.deleteSuccess", "Quarantined file permanently deleted."));
        await loadAll();
      }
    });

    restoreBtn.addEventListener("click", () => {
      deleteConfirm.classList.add("hidden");
      restoreConfirm.classList.toggle("hidden");
    });

    deleteBtn.addEventListener("click", () => {
      restoreConfirm.classList.add("hidden");
      deleteConfirm.classList.toggle("hidden");
    });

    li.appendChild(restoreConfirm);
    li.appendChild(deleteConfirm);
    quarantineList.appendChild(li);
  }
}

export async function loadAll() {
  const records = await getDownloadRecords();
  renderCandidates(records);

  const reply = await sendNativeRequest("LIST_QUARANTINE", {});
  if (!reply.ok) {
    renderVault([]);
    showError(reply.error || t(currentLang, "quarantine.agentUnavailable", "Local DEFENDER agent is unavailable."));
    return;
  }
  renderVault(reply.data?.items || []);
}

async function init() {
  currentLang = await getSavedLanguage();
  applyTranslations(currentLang);
  await loadAll();
}

refreshBtn.addEventListener("click", async () => {
  clearBanners();
  await loadAll();
});

if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes[LANGUAGE_STORAGE_KEY]) {
      currentLang = changes[LANGUAGE_STORAGE_KEY].newValue || "en";
      applyTranslations(currentLang);
      loadAll();
    }
  });
}

init();
