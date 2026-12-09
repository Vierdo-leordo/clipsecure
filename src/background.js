/**
 * ClipSecure MV3 background service worker.
 * Orchestrates local scoring, backend /v1/check calls with offline fallback,
 * event storage, warning popup triggers, and UI/content message contracts.
 */
if (typeof importScripts === "function") {
  importScripts("config.js", "score.js");
}

const DEBOUNCE_WINDOW_MS = 2500;
const BACKEND_TIMEOUT_MS = 2000;
const recentEventsCache = new Map();

/**
 * Generate a UUID v4 string for install_id.
 */
function generateUuidV4() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

/**
 * Generate a unique event ID with the frozen "evt_" prefix.
 */
function generateEventId() {
  const timePart = Date.now().toString(36);
  const randPart = Math.random().toString(36).slice(2, 10);
  return `evt_${timePart}${randPart}`;
}

/**
 * Format an ISO 8601 timestamp with local timezone offset.
 */
function formatLocalIsoTimestamp(date = new Date()) {
  const pad = (n) => String(Math.floor(Math.abs(n))).padStart(2, "0");
  const offsetMinutes = -date.getTimezoneOffset();
  const sign = offsetMinutes >= 0 ? "+" : "-";
  const offsetHours = pad(offsetMinutes / 60);
  const offsetMins = pad(offsetMinutes % 60);

  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T` +
    `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}` +
    `${sign}${offsetHours}:${offsetMins}`
  );
}

/**
 * Extract hostname safely from a page URL.
 */
function extractDomain(pageUrl) {
  try {
    if (!pageUrl) {
      return "";
    }
    return new URL(pageUrl).hostname || "";
  } catch (_) {
    return "";
  }
}

/**
 * Build a 200-character preview with collapsed whitespace.
 */
function buildTextPreview(text) {
  const collapsed = String(text || "").trim().replace(/\s+/g, " ");
  if (collapsed.length <= 200) {
    return collapsed;
  }
  return collapsed.slice(0, 197) + "...";
}

/**
 * Ensure required storage keys exist in chrome.storage.local.
 */
async function ensureStorageInitialized() {
  const cfg = globalThis.CLIPSECURE_CONFIG;
  const stored = await chrome.storage.local.get([
    "install_id",
    "events",
    "blocked_count",
    "pending_warning",
    "backend_base_url",
    "settings"
  ]);

  const updates = {};
  if (!stored.install_id) {
    updates.install_id = generateUuidV4();
  }
  if (!Array.isArray(stored.events)) {
    updates.events = [];
  }
  if (typeof stored.blocked_count !== "number") {
    updates.blocked_count = Array.isArray(stored.events) ? stored.events.length : 0;
  }
  if (stored.pending_warning === undefined) {
    updates.pending_warning = null;
  }
  if (!stored.backend_base_url) {
    updates.backend_base_url = cfg.BACKEND_BASE_URL;
  }
  if (!stored.settings || typeof stored.settings !== "object") {
    updates.settings = { enabled: true };
  }

  if (Object.keys(updates).length > 0) {
    await chrome.storage.local.set(updates);
  }

  return {
    install_id: stored.install_id || updates.install_id,
    events: Array.isArray(stored.events) ? stored.events : updates.events,
    blocked_count:
      typeof stored.blocked_count === "number" ? stored.blocked_count : updates.blocked_count,
    pending_warning:
      stored.pending_warning !== undefined ? stored.pending_warning : updates.pending_warning,
    backend_base_url: stored.backend_base_url || updates.backend_base_url,
    settings: stored.settings || updates.settings
  };
}

/**
 * Check and update the in-memory debounce cache to avoid duplicate checks
 * for identical clipboard writes from the same domain within 2.5 seconds.
 */
function isDebouncedDuplicate(domain, textFull) {
  const now = Date.now();
  for (const [key, timestamp] of recentEventsCache.entries()) {
    if (now - timestamp > DEBOUNCE_WINDOW_MS) {
      recentEventsCache.delete(key);
    }
  }

  const cacheKey = `${domain}::${textFull}`;
  const lastSeen = recentEventsCache.get(cacheKey);
  if (lastSeen && now - lastSeen <= DEBOUNCE_WINDOW_MS) {
    return true;
  }
  recentEventsCache.set(cacheKey, now);
  return false;
}

/**
 * Call POST /v1/check on the backend with a timeout.
 * Throws on network failure, timeout, or non-200 response.
 */
async function checkWithBackend(backendBaseUrl, payload) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), BACKEND_TIMEOUT_MS);

  try {
    const baseUrl = String(backendBaseUrl || globalThis.CLIPSECURE_CONFIG.BACKEND_BASE_URL).replace(
      /\/+$/,
      ""
    );
    const response = await fetch(`${baseUrl}/v1/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal
    });

    if (!response.ok) {
      throw new Error(`Backend returned HTTP ${response.status}`);
    }

    return await response.json();
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Update the extension toolbar badge to reflect whether a warning awaits review.
 */
async function syncActionBadge(pendingWarning) {
  if (typeof chrome === "undefined" || !chrome.action || !chrome.action.setBadgeText) {
    return;
  }
  try {
    if (pendingWarning) {
      const isMalicious = pendingWarning.verdict === "malicious" || (pendingWarning.score || 0) >= 60;
      await chrome.action.setBadgeBackgroundColor({ color: isMalicious ? "#b91c1c" : "#d97706" });
      await chrome.action.setBadgeText({ text: "!" });
    } else {
      await chrome.action.setBadgeText({ text: "" });
    }
  } catch (_) {
    // Ignore badge API errors in restricted contexts.
  }
}

/**
 * Store a warning event newest-first (max 200), keeping blocked_count in sync.
 * If storage quota is exceeded, trims text_full on oldest events before retrying.
 */
async function storeWarningEvent(event) {
  const cfg = globalThis.CLIPSECURE_CONFIG;
  const state = await ensureStorageInitialized();
  const updatedEvents = [event, ...state.events].slice(0, cfg.MAX_EVENTS);
  const blockedCount = updatedEvents.length;

  try {
    await chrome.storage.local.set({
      events: updatedEvents,
      blocked_count: blockedCount,
      pending_warning: event
    });
  } catch (err) {
    // Trim text_full from oldest events if QUOTA_BYTES is reached.
    const trimmedEvents = updatedEvents.map((item, idx) =>
      idx > 20 && item.text_full && item.text_full.length > 200
        ? { ...item, text_full: item.text_preview || item.text_full.slice(0, 200), truncated: true }
        : item
    );
    await chrome.storage.local.set({
      events: trimmedEvents,
      blocked_count: trimmedEvents.length,
      pending_warning: event
    });
  }

  await syncActionBadge(event);
}

/**
 * Open the warning popup reliably: focus an existing popup window if open,
 * try chrome.action.openPopup() first, and fall back to a properly sized
 * chrome.windows.create() popup window if openPopup() throws.
 */
async function openWarningPopup() {
  const popupUrl = chrome.runtime.getURL("src/popup.html");

  try {
    const existingTabs = await chrome.tabs.query({ url: popupUrl });
    for (const tab of existingTabs) {
      if (typeof tab.windowId === "number") {
        const win = await chrome.windows.get(tab.windowId);
        if (win && win.type === "popup") {
          await chrome.windows.update(win.id, { focused: true });
          return;
        }
      }
    }
  } catch (_) {
    // Continue to openPopup / create fallback.
  }

  try {
    await chrome.action.openPopup();
    return;
  } catch (_) {
    // Fallback for older Chrome versions or missing active browser window focus.
  }

  try {
    await chrome.windows.create({
      type: "popup",
      width: 396,
      height: 560,
      focused: true,
      url: popupUrl
    });
  } catch (_) {
    // Ignore window creation failures (e.g., headless environments).
  }
}

/**
 * Process a CLIPBOARD_WRITE message from content.js.
 */
async function handleClipboardWrite(msg) {
  const cfg = globalThis.CLIPSECURE_CONFIG;
  if (!msg || typeof msg.text !== "string" || msg.text.trim().length === 0) {
    return { ok: true, ignored: true };
  }

  const rawText = msg.text;
  const truncated = Boolean(msg.truncated) || rawText.length > cfg.MAX_TEXT_CHARS;
  const textFull = rawText.length > cfg.MAX_TEXT_CHARS ? rawText.slice(0, cfg.MAX_TEXT_CHARS) : rawText;
  const pageUrl = typeof msg.page_url === "string" ? msg.page_url : "";
  const pageTitle = typeof msg.page_title === "string" ? msg.page_title : "";
  const writeMethod = typeof msg.write_method === "string" ? msg.write_method : "unknown";
  const domain = extractDomain(pageUrl);

  if (isDebouncedDuplicate(domain, textFull)) {
    return { ok: true, debounced: true };
  }

  const rules = await globalThis.CLIPSECURE_SCORE.loadRules();
  const localResult = globalThis.CLIPSECURE_SCORE.scoreText(textFull, rules);

  // Privacy promise (FR-07, NFR-04): discard immediately if no local rule matched.
  if (!localResult.matched_rules || localResult.matched_rules.length === 0) {
    return { ok: true, ignored: true, score: 0, verdict: "safe" };
  }

  const state = await ensureStorageInitialized();
  const eventId = generateEventId();
  const userAgent = typeof navigator !== "undefined" && navigator.userAgent ? navigator.userAgent : "";

  let finalScore = localResult.score;
  let finalVerdict = localResult.verdict;
  let finalMatchedRules = localResult.matched_rules;
  let finalReason = localResult.reason;
  let finalExplanation = localResult.explanation;
  let checkedOffline = false;
  let ipAddresses = null;
  let reverseDns = null;
  let registrationInfo = null;

  try {
    const backendData = await checkWithBackend(state.backend_base_url, {
      install_id: state.install_id,
      event_id: eventId,
      page_url: pageUrl,
      domain,
      page_title: pageTitle,
      write_method: writeMethod,
      text: textFull,
      local_score: localResult.score,
      local_verdict: localResult.verdict,
      matched_rules: localResult.matched_rules,
      extension_version: cfg.EXTENSION_VERSION,
      user_agent: userAgent
    });

    if (typeof backendData.score === "number") {
      finalScore = Math.min(100, Math.max(0, backendData.score));
    }
    if (typeof backendData.verdict === "string") {
      finalVerdict = backendData.verdict;
    }
    if (Array.isArray(backendData.matched_rules)) {
      finalMatchedRules = backendData.matched_rules;
    }
    if (typeof backendData.reason === "string" && backendData.reason) {
      finalReason = backendData.reason;
    }
    if (typeof backendData.explanation === "string" && backendData.explanation) {
      finalExplanation = backendData.explanation;
    }

    ipAddresses = Array.isArray(backendData.ip_addresses) ? backendData.ip_addresses : null;
    reverseDns = typeof backendData.reverse_dns === "string" ? backendData.reverse_dns : null;
    registrationInfo =
      backendData.registration_info && typeof backendData.registration_info === "object"
        ? backendData.registration_info
        : null;
  } catch (_) {
    // Offline fallback (FR-08, NFR-03): rely on local scoring and mark offline.
    checkedOffline = true;
    ipAddresses = null;
    reverseDns = null;
    registrationInfo = null;
  }

  // Only suspicious (25-59) and malicious (60-100) verdicts trigger storage & warning.
  if (finalVerdict !== "suspicious" && finalVerdict !== "malicious") {
    return {
      ok: true,
      ignored: true,
      score: finalScore,
      verdict: finalVerdict,
      checked_offline: checkedOffline
    };
  }

  const isFullDetail = finalScore >= cfg.DETAIL_FULL_MIN_SCORE;
  const event = {
    event_id: eventId,
    created_at: formatLocalIsoTimestamp(),
    page_url: pageUrl,
    domain,
    page_title: pageTitle,
    write_method: writeMethod,
    text_preview: buildTextPreview(textFull),
    text_full: textFull,
    truncated,
    verdict: finalVerdict,
    score: finalScore,
    matched_rules: finalMatchedRules,
    reason: finalReason,
    explanation: finalExplanation,
    checked_offline: checkedOffline,
    ip_addresses: isFullDetail ? ipAddresses : null,
    reverse_dns: isFullDetail ? reverseDns : null,
    registration_info: isFullDetail ? registrationInfo : null,
    detail_level: isFullDetail ? "full" : "basic",
    user_action: "none",
    extension_version: cfg.EXTENSION_VERSION,
    user_agent: userAgent
  };

  await storeWarningEvent(event);
  //await openWarningPopup();

  return { ok: true, event };
}

/**
 * Clear the system clipboard only when explicitly requested via DELETE_COMMAND.
 * Uses scripting on an active web tab in ISOLATED world so clipboardWrite applies.
 */
async function clearSystemClipboard() {
  if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText("");
      return { cleared: true };
    } catch (_) {
      // Service workers generally lack navigator.clipboard; fall through to tab script.
    }
  }

  const isHttpTab = (tab) =>
    tab && tab.id && tab.url && (tab.url.startsWith("http://") || tab.url.startsWith("https://"));

  let targetTab = null;
  const activeFocusedTabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  targetTab = activeFocusedTabs.find(isHttpTab) || null;

  if (!targetTab) {
    const activeNormalTabs = await chrome.tabs.query({ active: true, windowType: "normal" });
    targetTab = activeNormalTabs.find(isHttpTab) || null;
  }

  if (!targetTab) {
    const anyWebTabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
    targetTab = anyWebTabs.find(isHttpTab) || null;
  }

  if (!targetTab) {
    return {
      cleared: false,
      error: "No active http/https tab available to clear the clipboard."
    };
  }

  const results = await chrome.scripting.executeScript({
    target: { tabId: targetTab.id },
    world: "ISOLATED",
    func: async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText("");
          return true;
        }
      } catch (_) {
        // Document may not be focused while popup is open; use execCommand copy event.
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
  });

  const cleared = Boolean(results && results[0] && results[0].result);
  return cleared
    ? { cleared: true }
    : { cleared: false, error: "Browser blocked clipboard clearing on the active tab." };
}

/**
 * Update user_action on a stored event and optionally clear pending_warning.
 */
async function updateEventAction(eventId, userAction) {
  const state = await ensureStorageInitialized();
  const updatedEvents = state.events.map((evt) =>
    !eventId || evt.event_id === eventId ? { ...evt, user_action: userAction } : evt
  );
  const shouldClearPending =
    !state.pending_warning || !eventId || state.pending_warning.event_id === eventId;

  const nextPending = shouldClearPending ? null : state.pending_warning;
  await chrome.storage.local.set({
    events: updatedEvents,
    pending_warning: nextPending
  });
  await syncActionBadge(nextPending);
}

/**
 * Route incoming runtime messages according to frozen contract C2.
 */
async function handleRuntimeMessage(message) {
  if (!message || typeof message.type !== "string") {
    return { ok: false, error: "Invalid message format." };
  }

  switch (message.type) {
    case "CLIPBOARD_WRITE":
      return handleClipboardWrite(message);

    case "GET_STATE": {
      const state = await ensureStorageInitialized();
      const latest = state.pending_warning || state.events[0] || null;
      return {
        ok: true,
        pending_warning: state.pending_warning,
        events: state.events,
        blocked_count: state.blocked_count,
        checked_offline: Boolean(latest && latest.checked_offline)
      };
    }

    case "GET_EVENT": {
      const state = await ensureStorageInitialized();
      const found =
        (state.pending_warning && state.pending_warning.event_id === message.event_id
          ? state.pending_warning
          : null) ||
        state.events.find((evt) => evt.event_id === message.event_id) ||
        null;
      return { ok: Boolean(found), event: found };
    }

    case "GET_EVENTS": {
      const state = await ensureStorageInitialized();
      const limit =
        typeof message.limit === "number" && message.limit > 0
          ? message.limit
          : state.events.length;
      return {
        ok: true,
        events: state.events.slice(0, limit)
      };
    }

    case "DELETE_COMMAND": {
      if (message.clipboard_cleared === true) {
        await updateEventAction(message.event_id, "deleted");
        return { ok: true, cleared: true };
      }
      const result = await clearSystemClipboard();
      if (result.cleared) {
        await updateEventAction(message.event_id, "deleted");
        return { ok: true, cleared: true };
      }
      return { ok: false, cleared: false, error: result.error };
    }

    case "IGNORE_WARNING": {
      await updateEventAction(message.event_id, "ignored");
      return { ok: true };
    }

    case "OPEN_REPORT": {
      const baseReportUrl = chrome.runtime.getURL("src/report.html");
      const url = message.event_id
        ? `${baseReportUrl}?event_id=${encodeURIComponent(message.event_id)}`
        : baseReportUrl;
      let targetWindowId;
      try {
        const normalWindows = await chrome.windows.getAll({ windowTypes: ["normal"] });
        const preferred = normalWindows.find((w) => w.focused) || normalWindows[0];
        if (preferred && typeof preferred.id === "number") {
          targetWindowId = preferred.id;
        }
      } catch (_) {
        // Fall back to default chrome.tabs.create behavior.
      }
      const createOpts = targetWindowId !== undefined ? { windowId: targetWindowId, url, active: true } : { url, active: true };
      const tab = await chrome.tabs.create(createOpts);
      if (typeof tab.windowId === "number") {
        chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
      }
      return { ok: true, tab_id: tab.id };
    }

    default:
      return { ok: false, error: `Unknown message type: ${message.type}` };
  }
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    ensureStorageInitialized()
      .then((state) => syncActionBadge(state.pending_warning))
      .catch(() => {});
  });
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    ensureStorageInitialized()
      .then((state) => syncActionBadge(state.pending_warning))
      .catch(() => {});
  });
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    handleRuntimeMessage(message)
      .then((res) => sendResponse(res))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err && err.message ? err.message : "Unexpected error"
        })
      );
    return true;
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    handleRuntimeMessage,
    handleClipboardWrite,
    ensureStorageInitialized,
    clearSystemClipboard,
    generateUuidV4
  };
}
