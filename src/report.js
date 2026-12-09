/**
 * ClipSecure incident report page controller.
 * Reads event_id from query string, requests GET_EVENT via runtime messaging,
 * enforces score-based detail gating via CLIPSECURE_CONFIG, and exports JSON/print.
 */
(function () {
  "use strict";

  const REPORT_SCHEMA_VERSION = "1.0.0";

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
    reportActions: document.getElementById("report-actions"),
    btnDownloadJson: document.getElementById("btn-download-json"),
    btnPrint: document.getElementById("btn-print"),
    stateLoading: document.getElementById("state-loading"),
    stateError: document.getElementById("state-error"),
    errorDetail: document.getElementById("error-detail"),
    btnReload: document.getElementById("btn-reload"),
    reportContent: document.getElementById("report-content"),
    summaryBanner: document.getElementById("summary-banner"),
    verdictBadge: document.getElementById("verdict-badge"),
    offlineBadge: document.getElementById("offline-badge"),
    riskScore: document.getElementById("risk-score"),
    reportHeadline: document.getElementById("report-headline"),
    reportTime: document.getElementById("report-time"),
    reportExplanation: document.getElementById("report-explanation"),
    valUrl: document.getElementById("val-url"),
    valDomain: document.getElementById("val-domain"),
    valTitle: document.getElementById("val-title"),
    valExtVersion: document.getElementById("val-ext-version"),
    valUserAgent: document.getElementById("val-user-agent"),
    rulesCount: document.getElementById("rules-count"),
    rulesList: document.getElementById("rules-list"),
    copiedDetails: document.getElementById("copied-details"),
    copiedMeta: document.getElementById("copied-meta"),
    valCopiedText: document.getElementById("val-copied-text"),
    truncatedNote: document.getElementById("truncated-note"),
    basicNoticeCard: document.getElementById("basic-notice-card"),
    basicNoticeText: document.getElementById("basic-notice-text"),
    attackerDetailsCard: document.getElementById("attacker-details-card"),
    valIps: document.getElementById("val-ips"),
    valRdns: document.getElementById("val-rdns"),
    valRegCreated: document.getElementById("val-reg-created"),
    valRegRegistrar: document.getElementById("val-reg-registrar"),
    valWriteMethod: document.getElementById("val-write-method"),
    valEventId: document.getElementById("val-event-id"),
    techMissingExplanation: document.getElementById("tech-missing-explanation"),
    portalLink: document.getElementById("portal-link")
  };

  let ruleNameMap = { ...FALLBACK_RULE_NAMES };
  let renderedEvent = null;
  let wasDetailsOpenBeforePrint = false;

  function getConfig() {
    const cfg = globalThis.CLIPSECURE_CONFIG || {};
    return {
      CYBERCRIME_PORTAL_URL: cfg.CYBERCRIME_PORTAL_URL || "",
      EXTENSION_VERSION: cfg.EXTENSION_VERSION || "1.0.0",
      DETAIL_FULL_MIN_SCORE:
        typeof cfg.DETAIL_FULL_MIN_SCORE === "number" ? cfg.DETAIL_FULL_MIN_SCORE : 60,
      DETAIL_BASIC_MIN_SCORE:
        typeof cfg.DETAIL_BASIC_MIN_SCORE === "number" ? cfg.DETAIL_BASIC_MIN_SCORE : 25
    };
  }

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
      // Keep fallback names when rules.json cannot be fetched.
    }
  }

  function showLoading() {
    els.stateLoading.classList.remove("is-hidden");
    els.stateError.classList.add("is-hidden");
    els.reportContent.classList.add("is-hidden");
    els.reportActions.classList.add("is-hidden");
  }

  function showError(message) {
    els.stateLoading.classList.add("is-hidden");
    els.reportContent.classList.add("is-hidden");
    els.reportActions.classList.add("is-hidden");
    els.errorDetail.textContent = message;
    els.stateError.classList.remove("is-hidden");
  }

  function configurePortalLink() {
    const cfg = getConfig();
    const rawUrl = typeof cfg.CYBERCRIME_PORTAL_URL === "string" ? cfg.CYBERCRIME_PORTAL_URL.trim() : "";
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        els.portalLink.href = parsed.href;
        els.portalLink.textContent = parsed.href;
        return;
      }
    } catch (_) {
      // Invalid URL in config; keep safe fallback state.
    }
    els.portalLink.removeAttribute("href");
    els.portalLink.textContent = "Cybercrime portal URL not configured";
  }

  function formatLocalTimestamp(isoString) {
    if (!isoString) {
      return "Unavailable";
    }
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) {
      return String(isoString);
    }
    try {
      return date.toLocaleString(undefined, {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        timeZoneName: "short"
      });
    } catch (_) {
      return String(isoString);
    }
  }

  function getDisplayDomain(event) {
    if (event && typeof event.domain === "string" && event.domain.trim()) {
      return event.domain.trim();
    }
    if (event && typeof event.page_url === "string" && event.page_url.trim()) {
      try {
        return new URL(event.page_url).hostname || "Unavailable";
      } catch (_) {
        return "Unavailable";
      }
    }
    return "Unavailable";
  }

  function getRuleDisplayName(rule) {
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

  function isFullDetailReport(event, cfg) {
    if (typeof event.score === "number") {
      return event.score >= cfg.DETAIL_FULL_MIN_SCORE;
    }
    return event.detail_level === "full";
  }

  function renderReport(event) {
    const cfg = getConfig();
    renderedEvent = event;

    const score = typeof event.score === "number" ? event.score : null;
    const isFull = isFullDetailReport(event, cfg);
    const isMalicious =
      event.verdict === "malicious" || (score !== null && score >= cfg.DETAIL_FULL_MIN_SCORE);
    const tone = isMalicious ? "malicious" : "suspicious";

    els.summaryBanner.className = `summary-banner summary-banner--${tone}`;
    els.verdictBadge.textContent = isMalicious ? "Malicious" : "Suspicious";
    els.verdictBadge.className = `verdict-badge verdict-badge--${tone}`;
    els.offlineBadge.classList.toggle("is-hidden", !event.checked_offline);
    els.riskScore.textContent = score !== null ? `${score} / 100` : "N/A";

    els.reportHeadline.textContent = "ClickFix report";
    els.reportTime.textContent = `Detected: ${formatLocalTimestamp(event.created_at)}`;
    els.reportExplanation.textContent =
      (typeof event.explanation === "string" && event.explanation.trim()) ||
      (typeof event.reason === "string" && event.reason.trim()) ||
      "ClipSecure flagged this clipboard write because it matched ClickFix-style command patterns.";

    els.valUrl.textContent =
      typeof event.page_url === "string" && event.page_url.trim() ? event.page_url : "Unavailable";
    els.valDomain.textContent = getDisplayDomain(event);
    els.valTitle.textContent =
      typeof event.page_title === "string" && event.page_title.trim() ? event.page_title : "Untitled page";
    els.valExtVersion.textContent =
      typeof event.extension_version === "string" && event.extension_version.trim()
        ? event.extension_version
        : cfg.EXTENSION_VERSION;
    els.valUserAgent.textContent =
      typeof event.user_agent === "string" && event.user_agent.trim() ? event.user_agent : "Unavailable";

    // Matched rules with plain meaning each
    const rules = Array.isArray(event.matched_rules) ? event.matched_rules : [];
    els.rulesCount.textContent = `${rules.length} matched`;
    els.rulesList.innerHTML = "";
    if (rules.length === 0) {
      const li = document.createElement("li");
      li.className = "rule-item";
      const p = document.createElement("p");
      p.className = "rule-reason";
      p.textContent = "No individual rule breakdown was provided for this event.";
      li.appendChild(p);
      els.rulesList.appendChild(li);
    } else {
      for (const rule of rules) {
        const li = document.createElement("li");
        li.className = "rule-item";

        const head = document.createElement("div");
        head.className = "rule-head";

        const nameSpan = document.createElement("span");
        nameSpan.className = "rule-name";
        nameSpan.textContent = getRuleDisplayName(rule);
        head.appendChild(nameSpan);

        if (isFull && typeof rule.weight === "number") {
          const weightSpan = document.createElement("span");
          weightSpan.className = "rule-weight";
          weightSpan.textContent = `Weight +${rule.weight}`;
          head.appendChild(weightSpan);
        }

        const reasonP = document.createElement("p");
        reasonP.className = "rule-reason";
        reasonP.textContent =
          typeof rule.reason === "string" && rule.reason.trim()
            ? rule.reason
            : "Matched suspicious command characteristics.";

        li.appendChild(head);
        li.appendChild(reasonP);
        els.rulesList.appendChild(li);
      }
    }

    // Copied command in collapsed block
    const copiedText =
      typeof event.text_full === "string" && event.text_full.length > 0
        ? event.text_full
        : typeof event.text_preview === "string"
          ? event.text_preview
          : "";

    els.copiedDetails.open = false;
    els.valCopiedText.textContent = copiedText || "(No clipboard text recorded)";
    els.copiedMeta.textContent = `${copiedText.length} characters`;
    els.truncatedNote.classList.toggle("is-hidden", !event.truncated);

    // Score-based detail gating
    if (isFull) {
      els.basicNoticeCard.classList.add("is-hidden");
      els.attackerDetailsCard.classList.remove("is-hidden");

      const ips = Array.isArray(event.ip_addresses)
        ? event.ip_addresses.filter((ip) => typeof ip === "string" && ip.trim())
        : [];
      const hasIps = ips.length > 0;
      els.valIps.textContent = hasIps ? ips.join(", ") : "Could not resolve";

      const rdns =
        typeof event.reverse_dns === "string" && event.reverse_dns.trim()
          ? event.reverse_dns.trim()
          : null;
      els.valRdns.textContent = rdns || "Could not resolve";

      const reg =
        event.registration_info && typeof event.registration_info === "object"
          ? event.registration_info
          : null;
      const regCreated =
        reg && typeof reg.created === "string" && reg.created.trim() ? reg.created.trim() : null;
      const regRegistrar =
        reg && typeof reg.registrar === "string" && reg.registrar.trim() ? reg.registrar.trim() : null;

      els.valRegCreated.textContent = regCreated || "Unavailable";
      els.valRegRegistrar.textContent = regRegistrar || "Unavailable";
      els.valWriteMethod.textContent =
        typeof event.write_method === "string" && event.write_method.trim()
          ? event.write_method
          : "Unavailable";
      els.valEventId.textContent = event.event_id || "Unavailable";

      const missingParts = !hasIps || !rdns || !regCreated || !regRegistrar;
      if (missingParts) {
        els.techMissingExplanation.classList.remove("is-hidden");
        els.techMissingExplanation.textContent = event.checked_offline
          ? "Network details could not be resolved because this event was analyzed offline."
          : "Some network or registration fields could not be resolved for this domain.";
      } else {
        els.techMissingExplanation.classList.add("is-hidden");
        els.techMissingExplanation.textContent = "";
      }
    } else {
      els.attackerDetailsCard.classList.add("is-hidden");
      els.valIps.textContent = "";
      els.valRdns.textContent = "";
      els.valRegCreated.textContent = "";
      els.valRegRegistrar.textContent = "";
      els.basicNoticeText.textContent =
        `Technical details such as the IP address are shown only when the risk score is ${cfg.DETAIL_FULL_MIN_SCORE} or above.`;
      els.basicNoticeCard.classList.remove("is-hidden");
    }

    configurePortalLink();

    els.stateLoading.classList.add("is-hidden");
    els.stateError.classList.add("is-hidden");
    els.reportContent.classList.remove("is-hidden");
    els.reportActions.classList.remove("is-hidden");
  }

  function buildFileTimestamp(isoString) {
    const date = isoString ? new Date(isoString) : new Date();
    const safeDate = Number.isNaN(date.getTime()) ? new Date() : date;
    return safeDate.toISOString().replace(/[:.]/g, "-");
  }

  function downloadJsonReport() {
    if (!renderedEvent) {
      return;
    }
    const exportPayload = {
      schema_version: REPORT_SCHEMA_VERSION,
      ...renderedEvent
    };
    const jsonString = JSON.stringify(exportPayload, null, 2);
    const blob = new Blob([jsonString], { type: "application/json" });
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `clickfix-report-${buildFileTimestamp(renderedEvent.created_at)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function initReport() {
    showLoading();
    configurePortalLink();

    const params = new URLSearchParams(window.location.search);
    const eventId = params.get("event_id");

    if (!eventId || !eventId.trim()) {
      showError("No incident identifier was provided for this report.");
      return;
    }

    try {
      const [response] = await Promise.all([
        sendMessage({ type: "GET_EVENT", event_id: eventId.trim() }),
        loadRuleNames()
      ]);

      if (!response || !response.ok || !response.event) {
        showError("The requested incident report could not be found in local storage.");
        return;
      }

      renderReport(response.event);
    } catch (err) {
      showError(
        err && err.message
          ? `Unable to load incident report: ${err.message}`
          : "Unable to load incident report."
      );
    }
  }

  els.btnDownloadJson.addEventListener("click", downloadJsonReport);
  els.btnPrint.addEventListener("click", () => window.print());
  els.btnReload.addEventListener("click", initReport);

  window.addEventListener("beforeprint", () => {
    wasDetailsOpenBeforePrint = els.copiedDetails.open;
    els.copiedDetails.open = true;
  });

  window.addEventListener("afterprint", () => {
    els.copiedDetails.open = wasDetailsOpenBeforePrint;
  });

  document.addEventListener("DOMContentLoaded", initReport);
})();
