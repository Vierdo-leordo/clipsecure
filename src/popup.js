/**
 * ClipSecure popup UI controller.
 * Communicates with background.js exclusively via frozen runtime message contracts.
 */
(function () {
  "use strict";

  const MAX_PREVIEW_CHARS = 200;
  const MAX_HISTORY_ITEMS = 10;

  const FALLBACK_RULE_NAMES = {
    "R-01": "Encoded or hidden PowerShell",
    "R-02": "Abused Windows tools",
    "R-03": "Download and execute",
    "R-04": "PowerShell download or execution",
    "R-05": "Base64-like content with execution keyword",
    "R-06": "Multiple command chaining",
    "R-07": "macOS download or execution",
    "R-08": "Malicious domain or raw IP URL",
    "R-09": "Command obfuscation"
  };

  const els = {
    headerPill: document.getElementById("header-status-pill"),
    offlineBanner: document.getElementById("offline-banner"),
    errorBanner: document.getElementById("error-banner"),
    errorMessage: document.getElementById("error-message"),
    btnRetry: document.getElementById("btn-retry"),
    viewLoading: document.getElementById("view-loading"),
    viewWarning: document.getElementById("view-warning"),
    viewDeleted: document.getElementById("view-deleted"),
    viewIdle: document.getElementById("view-idle"),
    warningCard: document.getElementById("warning-card"),
    warningBadge: document.getElementById("warning-badge"),
    warningScore: document.getElementById("warning-score"),
    warningTitle: document.getElementById("warning-title"),
    warningReason: document.getElementById("warning-reason"),
    warningRules: document.getElementById("warning-rules"),
    warningPreview: document.getElementById("warning-preview"),
    btnDelete: document.getElementById("btn-delete"),
    btnIgnore: document.getElementById("btn-ignore"),
    linkReport: document.getElementById("link-report"),
    deletedDomain: document.getElementById("deleted-domain"),
    btnClosePopup: document.getElementById("btn-close-popup"),
    blockedCount: document.getElementById("blocked-count"),
    historyEmpty: document.getElementById("history-empty"),
    historyList: document.getElementById("history-list")
  };

  let ruleNameMap = { ...FALLBACK_RULE_NAMES };
  let activeWarningEvent = null;
  let currentView = "loading";
  let isBusy = false;

  function sendMessage(payload) {
    return new Promise((resolve, reject) => {
      if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.sendMessage) {
        reject(new Error("Extension messaging API is unavailable."));
        return;
      }

      chrome.runtime.sendMessage(payload, (response) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message || "Extension runtime error."));
          return;
        }
        resolve(response || { ok: false, error: "Empty response from service worker." });
      });
    });
  }

  async function loadRuleNames() {
    try {
      const rulesUrl =
        typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL
          ? chrome.runtime.getURL("src/rules.json")
          : "rules.json";
      const res = await fetch(rulesUrl);
      if (!res.ok) {
        return;
      }
      const data = await res.json();
      if (data && Array.isArray(data.rules)) {
        const nextMap = { ...FALLBACK_RULE_NAMES };
        for (const rule of data.rules) {
          if (rule && typeof rule.id === "string" && typeof rule.name === "string" && rule.name.trim()) {
            nextMap[rule.id] = rule.name.trim();
          }
        }
        ruleNameMap = nextMap;
      }
    } catch (_) {
      // Retain fallback rule names if rules.json cannot be fetched.
    }
  }

  function showError(message) {
    els.errorMessage.textContent = message || "An unexpected error occurred.";
    els.errorBanner.classList.remove("is-hidden");
  }

  function clearError() {
    els.errorBanner.classList.add("is-hidden");
    els.errorMessage.textContent = "";
  }

  function setHeaderPill(text, tone) {
    els.headerPill.textContent = text;
    els.headerPill.className = `status-pill status-pill--${tone}`;
  }

  function setOfflineState(isOffline) {
    els.offlineBanner.classList.toggle("is-hidden", !isOffline);
  }

  function switchView(viewName) {
    currentView = viewName;
    els.viewLoading.classList.toggle("is-hidden", viewName !== "loading");
    els.viewWarning.classList.toggle("is-hidden", viewName !== "warning");
    els.viewDeleted.classList.toggle("is-hidden", viewName !== "deleted");
    els.viewIdle.classList.toggle("is-hidden", viewName !== "idle");
  }

  function getDisplayDomain(event) {
    if (event && typeof event.domain === "string" && event.domain.trim()) {
      return event.domain.trim();
    }
    if (event && typeof event.page_url === "string" && event.page_url.trim()) {
      try {
        return new URL(event.page_url).hostname || event.page_url;
      } catch (_) {
        return event.page_url;
      }
    }
    return "this website";
  }

  function getPreviewText(event) {
    const raw =
      event && typeof event.text_preview === "string" && event.text_preview.length > 0
        ? event.text_preview
        : event && typeof event.text_full === "string"
          ? event.text_full
          : "";

    if (!raw) {
      return "(No clipboard text available)";
    }
    if (raw.length <= MAX_PREVIEW_CHARS) {
      return raw;
    }
    return raw.slice(0, MAX_PREVIEW_CHARS - 3) + "...";
  }

  function getHumanRuleName(rule) {
    if (!rule || typeof rule !== "object") {
      return "Suspicious command pattern";
    }
    if (typeof rule.name === "string" && rule.name.trim()) {
      return rule.name.trim();
    }
    if (typeof rule.id === "string" && ruleNameMap[rule.id]) {
      return ruleNameMap[rule.id];
    }
    if (typeof rule.reason === "string" && rule.reason.trim()) {
      return rule.reason.trim();
    }
    return "Suspicious command pattern";
  }

  function setActionButtonsBusy(busy, activeLabel) {
    isBusy = busy;
    els.btnDelete.disabled = busy;
    els.btnIgnore.disabled = busy;
    els.btnDelete.textContent = busy && activeLabel === "delete" ? "Deleting..." : "Delete Command";
    els.btnIgnore.textContent = busy && activeLabel === "ignore" ? "Ignoring..." : "Ignore";
  }

  function renderWarning(event, stateOffline) {
    activeWarningEvent = event;
    const cfg = globalThis.CLIPSECURE_CONFIG || {};
    const fullMin = typeof cfg.DETAIL_FULL_MIN_SCORE === "number" ? cfg.DETAIL_FULL_MIN_SCORE : 60;
    const isMalicious =
      event.verdict === "malicious" || (typeof event.score === "number" && event.score >= fullMin);
    const tone = isMalicious ? "malicious" : "suspicious";

    setHeaderPill(isMalicious ? "Malicious" : "Suspicious", tone);
    setOfflineState(Boolean(event.checked_offline || stateOffline));

    els.warningCard.className = `warning-card warning-card--${tone}`;
    els.warningBadge.textContent = isMalicious ? "Malicious" : "Suspicious";
    els.warningBadge.className = `verdict-badge verdict-badge--${tone}`;

    const scoreNum = typeof event.score === "number" ? event.score : null;
    els.warningScore.textContent = scoreNum !== null ? `${scoreNum}/100` : "";

    els.warningTitle.textContent = isMalicious
      ? "Immediate Action Required"
      : "This page copied a command";

    const domain = getDisplayDomain(event);
    const plainReason =
      (typeof event.reason === "string" && event.reason.trim()) ||
      "This clipboard text matches a suspicious command pattern.";
    els.warningReason.textContent = `Reason: ${plainReason} (from ${domain})`;

    els.warningRules.innerHTML = "";
    const matched = Array.isArray(event.matched_rules) ? event.matched_rules : [];
    const seen = new Set();
    for (const rule of matched) {
      const name = getHumanRuleName(rule);
      if (seen.has(name)) {
        continue;
      }
      seen.add(name);
      const li = document.createElement("li");
      li.textContent = name;
      els.warningRules.appendChild(li);
    }

    els.warningPreview.textContent = getPreviewText(event);
    setActionButtonsBusy(false);
    switchView("warning");
  }

  function formatShortTimestamp(isoString) {
    if (!isoString) {
      return "Unknown time";
    }
    const parsed = new Date(isoString);
    if (Number.isNaN(parsed.getTime())) {
      return String(isoString);
    }
    try {
      return parsed.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
      });
    } catch (_) {
      return parsed.toISOString();
    }
  }

  function formatUserAction(action) {
    if (action === "deleted") {
      return "Deleted";
    }
    if (action === "ignored") {
      return "Ignored";
    }
    return "Flagged";
  }

  function renderIdle(state) {
    activeWarningEvent = null;
    const isOffline = Boolean(state && state.checked_offline);
    setOfflineState(isOffline);
    setHeaderPill(isOffline ? "Offline" : "Active", isOffline ? "offline" : "neutral");

    const blockedCount =
      state && typeof state.blocked_count === "number"
        ? state.blocked_count
        : Array.isArray(state && state.events)
          ? state.events.length
          : 0;
    els.blockedCount.textContent = String(blockedCount);

    const events = Array.isArray(state && state.events)
      ? state.events.slice(0, MAX_HISTORY_ITEMS)
      : [];

    els.historyList.innerHTML = "";
    if (events.length === 0) {
      els.historyEmpty.classList.remove("is-hidden");
      els.historyList.classList.add("is-hidden");
    } else {
      els.historyEmpty.classList.add("is-hidden");
      els.historyList.classList.remove("is-hidden");

      for (const evt of events) {
        const li = document.createElement("li");
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "history-item-btn";
        btn.addEventListener("click", () => {
          if (evt && evt.event_id) {
            openReportForEvent(evt.event_id);
          }
        });

        const topRow = document.createElement("div");
        topRow.className = "history-row-top";

        const domainSpan = document.createElement("span");
        domainSpan.className = "history-domain";
        domainSpan.textContent = getDisplayDomain(evt);

        const verdictSpan = document.createElement("span");
        const isMal = evt && evt.verdict === "malicious";
        verdictSpan.className = `history-verdict history-verdict--${isMal ? "malicious" : "suspicious"}`;
        verdictSpan.textContent = isMal ? "Malicious" : "Suspicious";

        topRow.appendChild(domainSpan);
        topRow.appendChild(verdictSpan);

        const bottomRow = document.createElement("div");
        bottomRow.className = "history-row-bottom";

        const timeSpan = document.createElement("span");
        timeSpan.textContent = formatShortTimestamp(evt && evt.created_at);

        const actionSpan = document.createElement("span");
        actionSpan.textContent = formatUserAction(evt && evt.user_action);

        bottomRow.appendChild(timeSpan);
        bottomRow.appendChild(actionSpan);

        btn.appendChild(topRow);
        btn.appendChild(bottomRow);
        li.appendChild(btn);
        els.historyList.appendChild(li);
      }
    }

    switchView("idle");
  }

  function renderDeleted(event) {
    activeWarningEvent = null;
    setHeaderPill("Cleared", "neutral");
    setOfflineState(Boolean(event && event.checked_offline));
    els.deletedDomain.textContent = getDisplayDomain(event);
    switchView("deleted");
  }

  function closePopupWindow() {
    try {
      window.close();
    } catch (_) {
      // Ignore if window.close is blocked in non-popup contexts.
    }
  }

  async function refreshState() {
    clearError();
    switchView("loading");
    setHeaderPill("Checking", "neutral");

    try {
      const [state] = await Promise.all([sendMessage({ type: "GET_STATE" }), loadRuleNames()]);
      if (!state || !state.ok) {
        throw new Error((state && state.error) || "Could not load ClipSecure state.");
      }

      if (state.pending_warning) {
        renderWarning(state.pending_warning, state.checked_offline);
      } else {
        renderIdle(state);
      }
    } catch (err) {
      setHeaderPill("Offline", "offline");
      setOfflineState(true);
      showError(err && err.message ? err.message : "Failed to load extension state.");
      renderIdle({ blocked_count: 0, events: [], checked_offline: true });
    }
  }

  async function clearClipboardFromPopup() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText("");
        return true;
      }
    } catch (_) {
      // Fall back to copy event clearing below.
    }

    try {
      let copiedEmpty = false;
      const onCopy = (e) => {
        e.preventDefault();
        if (e.clipboardData) {
          e.clipboardData.setData("text/plain", "");
          copiedEmpty = true;
        }
      };
      document.addEventListener("copy", onCopy, { once: true });
      const ok = document.execCommand("copy");
      return Boolean(ok || copiedEmpty);
    } catch (_) {
      return false;
    }
  }

  async function handleDeleteCommand() {
    if (isBusy || !activeWarningEvent) {
      return;
    }
    clearError();
    setActionButtonsBusy(true, "delete");

    try {
      const targetEvent = activeWarningEvent;
      const clearedLocally = await clearClipboardFromPopup();
      const res = await sendMessage({
        type: "DELETE_COMMAND",
        event_id: targetEvent.event_id,
        clipboard_cleared: clearedLocally
      });
      if (!res || !res.ok || !res.cleared) {
        throw new Error((res && res.error) || "Could not clear the clipboard.");
      }
      renderDeleted(targetEvent);
    } catch (err) {
      setActionButtonsBusy(false);
      showError(err && err.message ? err.message : "Clipboard deletion failed.");
    }
  }

  async function handleIgnoreWarning() {
    if (isBusy || !activeWarningEvent) {
      return;
    }
    clearError();
    setActionButtonsBusy(true, "ignore");

    try {
      const res = await sendMessage({
        type: "IGNORE_WARNING",
        event_id: activeWarningEvent.event_id
      });
      if (!res || !res.ok) {
        throw new Error((res && res.error) || "Failed to dismiss warning.");
      }
      closePopupWindow();
      await refreshState();
    } catch (err) {
      setActionButtonsBusy(false);
      showError(err && err.message ? err.message : "Could not dismiss warning.");
    }
  }

  async function openReportForEvent(eventId) {
    if (!eventId) {
      return;
    }
    clearError();
    try {
      const res = await sendMessage({
        type: "OPEN_REPORT",
        event_id: eventId
      });
      if (!res || !res.ok) {
        throw new Error((res && res.error) || "Could not open report page.");
      }
    } catch (err) {
      showError(err && err.message ? err.message : "Failed to open report page.");
    }
  }

  els.btnDelete.addEventListener("click", handleDeleteCommand);
  els.btnIgnore.addEventListener("click", handleIgnoreWarning);
  els.linkReport.addEventListener("click", (event) => {
    event.preventDefault();
    if (activeWarningEvent && activeWarningEvent.event_id) {
      openReportForEvent(activeWarningEvent.event_id);
    }
  });

  els.btnClosePopup.addEventListener("click", () => {
    closePopupWindow();
    refreshState();
  });

  els.btnRetry.addEventListener("click", refreshState);

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && currentView === "warning" && !isBusy) {
      event.preventDefault();
      handleIgnoreWarning();
    }
  });

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === "local" && (changes.pending_warning || changes.events || changes.blocked_count) && !isBusy) {
        refreshState();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", refreshState);
})();
