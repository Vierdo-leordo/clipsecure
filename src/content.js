/**
 * ClipSecure isolated-world bridge (FR-03, FR-05, FR-06).
 * Claims the transferred MessageChannel port from inject.js, validates messages,
 * forwards clipboard events to the background service worker, and renders the
 * warning card directly inside the page so it never depends on the browser
 * popup window.
 */
(function () {
  "use strict";

  const MAX_TEXT_CHARS = 8000;
  const HANDSHAKE_TYPE = "CLIPSECURE_HANDSHAKE";
  const MESSAGE_TYPE = "CLIPBOARD_WRITE";
  const OVERLAY_HOST_ID = "clipsecure-warning-host";

  const RULE_NAMES = {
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

  let bridgePort = null;

  /* ------------------------------------------------------------------ */
  /* Warning card (shadow DOM so page CSS cannot hide or restyle it)      */
  /* ------------------------------------------------------------------ */

  const CARD_CSS = `
    :host { all: initial; }
    .backdrop {
      position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
      background: rgba(15, 23, 42, .45); padding: 16px; z-index: 2147483647;
    }
    .wrap {
      width: 380px; max-width: 100%; max-height: 90vh;
      display: flex; flex-direction: column; overflow: hidden;
      background: #f5f6f4; color: #14191d; border: 1px solid #d4d9d4;
      border-radius: 12px; box-shadow: 0 24px 60px rgba(15, 23, 42, .45);
      font-family: "Segoe UI Variable Display", "Segoe UI", Arial, sans-serif; font-size: 13px;
      line-height: 1.45; text-align: left;
    }
    header {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      padding: 11px 16px; background: #fff; border-bottom: 1px solid #d4d9d4;
    }
    .brand { display: flex; align-items: center; gap: 9px; }
    .brand-name { font-size: 13.5px; font-weight: 600; letter-spacing: .01em; }
    .pill {
      font-size: 11px; font-weight: 600; padding: 3px 9px; border-radius: 999px;
      border: 1px solid #94a3b8; background: #eef2f6; color: #334155;
    }
    .pill--malicious { border-color: #dc2626; background: #fdf2f2; color: #9f1239; }
    .pill--suspicious { border-color: #d97706; background: #fef8eb; color: #92400e; }
    .body { padding: 18px 16px 16px; overflow-y: auto; }
    .icon-wrap {
      display: flex; align-items: center; justify-content: center; margin: 0 auto 12px;
      width: 64px; height: 64px; border-radius: 50%;
      background: #fdf2f2; border: 1px solid #fecaca;
    }
    .icon-wrap--suspicious { background: #fef8eb; border-color: #fcd9a4; }
    .top { display: flex; align-items: center; justify-content: center; gap: 10px; margin-bottom: 8px; }
    .badge {
      font-size: 11px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase;
      padding: 3px 8px; border-radius: 4px; border: 1px solid #dc2626;
      background: #fdf2f2; color: #9f1239;
    }
    .badge--suspicious { border-color: #d97706; background: #fef8eb; color: #92400e; }
    .score { font-family: Consolas, ui-monospace, monospace; font-size: 12px; font-weight: 600; color: #49535b; }
    h1 { margin: 0 0 10px; font-size: 19px; line-height: 1.25; font-weight: 650; color: #14191d; text-align: center; }
    .reason { margin: 0 0 12px; font-size: 13px; color: #49535b; }
    ul.rules { margin: 0 0 12px; padding: 0; list-style: none; display: flex; flex-wrap: wrap; gap: 6px; }
    ul.rules li {
      font-size: 11.5px; padding: 3px 8px; border-radius: 4px;
      border: 1px solid #d4d9d4; background: #ecefea; color: #334155;
    }
    pre.preview {
      margin: 0 0 14px; padding: 10px 12px; max-height: 96px; overflow: auto;
      background: #eef0ed; border: 1px solid #d4d9d4; border-radius: 6px;
      font-family: Consolas, ui-monospace, monospace; font-size: 11.5px; line-height: 1.5;
      color: #14191d; white-space: pre-wrap; word-break: break-all;
    }
    .actions { display: flex; align-items: center; gap: 10px; }
    button { font-family: inherit; font-size: 13px; font-weight: 600; cursor: pointer; border-radius: 6px; padding: 9px 14px; }
    .btn-danger { flex: 1; border: 1px solid #b91c1c; background: #b91c1c; color: #fff; }
    .btn-danger:hover { background: #991b1b; }
    .btn-secondary { border: 1px solid #b7c0b7; background: #fff; color: #1e293b; }
    .btn-secondary:hover { background: #ecefea; }
    .link { font-size: 13px; font-weight: 600; color: #1e293b; text-decoration: underline; cursor: pointer; }
    .deleted h1 { font-size: 17px; }
    .deleted p { margin: 0 0 16px; color: #49535b; }
    .mono { font-family: Consolas, ui-monospace, monospace; }
  `;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function alertTriangleSvg(tone) {
    const NS = "http://www.w3.org/2000/svg";
    const color = tone === "malicious" ? "#b91c1c" : "#b45309";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("width", "34");
    svg.setAttribute("height", "34");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const triangle = document.createElementNS(NS, "path");
    triangle.setAttribute("d", "M12 3.2L22.2 20.4H1.8L12 3.2Z");
    triangle.setAttribute("fill", color);
    const mark = document.createElementNS(NS, "path");
    mark.setAttribute("d", "M12 8.6V14.4");
    mark.setAttribute("stroke", "#ffffff");
    mark.setAttribute("stroke-width", "2.1");
    mark.setAttribute("stroke-linecap", "round");
    const dot = document.createElementNS(NS, "circle");
    dot.setAttribute("cx", "12");
    dot.setAttribute("cy", "17.4");
    dot.setAttribute("r", "1.25");
    dot.setAttribute("fill", "#ffffff");
    svg.appendChild(triangle);
    svg.appendChild(mark);
    svg.appendChild(dot);
    return svg;
  }

  function shieldSvg() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("width", "24");
    svg.setAttribute("height", "24");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(NS, "path");
    path.setAttribute("d", "M12 2.5L19.5 5.4V11.2C19.5 16 16.3 20.1 12 21.5C7.7 20.1 4.5 16 4.5 11.2V5.4L12 2.5Z");
    path.setAttribute("fill", "#1e293b");
    const check = document.createElementNS(NS, "path");
    check.setAttribute("d", "M9.2 12.1L11.1 14L15.1 9.8");
    check.setAttribute("fill", "none");
    check.setAttribute("stroke", "#ffffff");
    check.setAttribute("stroke-width", "2");
    check.setAttribute("stroke-linecap", "round");
    check.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    svg.appendChild(check);
    return svg;
  }

  function displayDomain(event) {
    if (event && typeof event.domain === "string" && event.domain.trim()) return event.domain.trim();
    try {
      if (event && event.page_url) return new URL(event.page_url).hostname || event.page_url;
    } catch (_) {
      // fall through
    }
    return "this website";
  }

  function previewText(event) {
    const raw =
      event && typeof event.text_preview === "string" && event.text_preview
        ? event.text_preview
        : event && typeof event.text_full === "string"
          ? event.text_full
          : "";
    if (!raw) return "(No clipboard text available)";
    return raw.length > 200 ? raw.slice(0, 197) + "..." : raw;
  }

  function ruleNames(event) {
    const names = [];
    const rules = Array.isArray(event && event.matched_rules) ? event.matched_rules : [];
    for (const rule of rules) {
      const name =
        rule && typeof rule.name === "string" && rule.name.trim()
          ? rule.name.trim()
          : rule && rule.id && RULE_NAMES[rule.id]
            ? RULE_NAMES[rule.id]
            : rule && typeof rule.reason === "string" && rule.reason.trim()
            ? rule.reason.trim()
            : rule && rule.id
              ? String(rule.id)
              : "";
      if (name && names.indexOf(name) === -1) names.push(name);
    }
    return names;
  }

  function removeOverlay() {
    const existing = document.getElementById(OVERLAY_HOST_ID);
    if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
  }

  function send(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(payload, (response) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
            return;
          }
          resolve(response || { ok: false, error: "Empty response." });
        });
      } catch (err) {
        resolve({ ok: false, error: String(err && err.message ? err.message : err) });
      }
    });
  }

  function showWarningOverlay(event) {
    if (!event || !event.event_id) return;

    removeOverlay();

    const host = document.createElement("div");
    host.id = OVERLAY_HOST_ID;
    const shadow = host.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = CARD_CSS;
    shadow.appendChild(style);

    const backdrop = el("div", "backdrop");
    const wrap = el("div", "wrap");
    const header = el("header");
    const brand = el("div", "brand");
    brand.appendChild(shieldSvg());
    brand.appendChild(el("span", "brand-name", "ClipSecure"));
    header.appendChild(brand);

    const isMalicious =
      event.verdict === "malicious" || (typeof event.score === "number" && event.score >= 60);
    const pill = el(
      "span",
      "pill " + (isMalicious ? "pill--malicious" : "pill--suspicious"),
      isMalicious ? "Malicious" : "Suspicious"
    );
    header.appendChild(pill);
    wrap.appendChild(header);

    const body = el("div", "body");

    const iconWrap = el("div", "icon-wrap " + (isMalicious ? "" : "icon-wrap--suspicious"));
    iconWrap.appendChild(alertTriangleSvg(isMalicious ? "malicious" : "suspicious"));
    body.appendChild(iconWrap);

    body.appendChild(
      el("h1", "", isMalicious ? "Immediate Action Required" : "This page copied a command")
    );

    const top = el("div", "top");
    top.appendChild(
      el("span", "badge " + (isMalicious ? "" : "badge--suspicious"), isMalicious ? "Malicious" : "Suspicious")
    );
    if (typeof event.score === "number") top.appendChild(el("span", "score", event.score + "/100"));
    body.appendChild(top);

    const reason = (typeof event.reason === "string" && event.reason.trim()) || "This clipboard text matches a suspicious command pattern.";
    body.appendChild(el("p", "reason", "Reason: " + reason + " (from " + displayDomain(event) + ")"));

    const names = ruleNames(event);
    if (names.length) {
      const ul = el("ul", "rules");
      for (const name of names) ul.appendChild(el("li", "", name));
      body.appendChild(ul);
    }

    body.appendChild(el("pre", "preview", previewText(event)));

    const actions = el("div", "actions");
    const btnDelete = el("button", "btn-danger", "Delete Command");
    btnDelete.type = "button";
    const btnIgnore = el("button", "btn-secondary", "Ignore");
    btnIgnore.type = "button";
    const linkReport = el("span", "link", "Report");
    actions.appendChild(btnDelete);
    actions.appendChild(btnIgnore);
    actions.appendChild(linkReport);
    body.appendChild(actions);

    btnDelete.addEventListener("click", async (clickEvent) => {
      clickEvent.preventDefault();
      clickEvent.stopPropagation();
      btnDelete.disabled = true;
      btnIgnore.disabled = true;
      btnDelete.textContent = "Deleting...";
      const res = await send({ type: "DELETE_COMMAND", event_id: event.event_id });
      if (res && res.ok && res.cleared) {
        showDeletedState(shadow, wrap, event);
      } else {
        btnDelete.disabled = false;
        btnIgnore.disabled = false;
        btnDelete.textContent = "Delete Command";
        body.appendChild(
          el("p", "reason", (res && res.error) || "Could not clear the clipboard.")
        );
      }
    });

    btnIgnore.addEventListener("click", async (clickEvent) => {
      clickEvent.preventDefault();
      clickEvent.stopPropagation();
      await send({ type: "IGNORE_WARNING", event_id: event.event_id });
      removeOverlay();
    });

    linkReport.addEventListener("click", async (clickEvent) => {
      clickEvent.preventDefault();
      clickEvent.stopPropagation();
      const res = await send({ type: "OPEN_REPORT", event_id: event.event_id });
      if (!res || !res.ok) {
        body.appendChild(el("p", "reason", (res && res.error) || "Could not open the report."));
      }
    });

    wrap.appendChild(body);
    backdrop.appendChild(wrap);
    shadow.appendChild(backdrop);

    // Keep clicks inside the card from reaching the page underneath. These run in
    // the bubble phase, after the card's own buttons have handled the event.
    for (const type of ["click", "mousedown", "mouseup", "keydown", "keyup"]) {
      backdrop.addEventListener(type, (pageEvent) => pageEvent.stopPropagation());
    }

    (document.body || document.documentElement).appendChild(host);
  }

  function showDeletedState(shadow, wrap, event) {
    const body = wrap.querySelector(".body");
    if (!body) return;
    const pill = wrap.querySelector(".pill");
    if (pill) {
      pill.className = "pill";
      pill.textContent = "Cleared";
    }
    body.textContent = "";
    body.className = "body deleted";
    body.appendChild(el("h1", "", "Command deleted. Your clipboard is clean."));
    const copy = el("p");
    copy.appendChild(document.createTextNode("The flagged clipboard entry from "));
    copy.appendChild(el("span", "mono", displayDomain(event)));
    copy.appendChild(document.createTextNode(" has been cleared."));
    body.appendChild(copy);
    const close = el("button", "btn-secondary", "Close");
    close.type = "button";
    close.addEventListener("click", (clickEvent) => {
      clickEvent.preventDefault();
      clickEvent.stopPropagation();
      removeOverlay();
    });
    body.appendChild(close);
    void shadow;
  }

  /* ------------------------------------------------------------------ */
  /* Detection bridge                                                     */
  /* ------------------------------------------------------------------ */

  function forwardToBackground(payload) {
    try {
      if (!payload || payload.type !== MESSAGE_TYPE) {
        return;
      }
      if (typeof payload.text !== "string" || payload.text.trim().length === 0) {
        return;
      }

      const rawText = payload.text;
      const truncated = Boolean(payload.truncated) || rawText.length > MAX_TEXT_CHARS;
      const text = rawText.length > MAX_TEXT_CHARS ? rawText.slice(0, MAX_TEXT_CHARS) : rawText;

      chrome.runtime
        .sendMessage({
          type: MESSAGE_TYPE,
          text,
          truncated,
          page_url:
            typeof payload.page_url === "string" && payload.page_url
              ? payload.page_url
              : String(window.location && window.location.href ? window.location.href : ""),
          page_title:
            typeof payload.page_title === "string"
              ? payload.page_title
              : String(document && document.title ? document.title : ""),
          write_method:
            typeof payload.write_method === "string" && payload.write_method
              ? payload.write_method
              : "unknown"
        })
        .then((response) => {
          if (response && response.ok && response.event) {
            showWarningOverlay(response.event);
          }
        })
        .catch(() => {
          // Ignore errors when the service worker is waking up or page is unloading.
        });
    } catch (_) {
      // Never break page execution.
    }
  }

  /**
   * Accept the single MessageChannel handshake from inject.js at document_start.
   * Once claimed, all further window messages are ignored.
   */
  function onWindowMessage(event) {
    if (bridgePort) {
      return;
    }
    if (event.source !== window) {
      return;
    }
    const data = event.data;
    if (
      !data ||
      data.source !== "clipsecure-inject" ||
      data.type !== HANDSHAKE_TYPE ||
      !event.ports ||
      event.ports.length === 0
    ) {
      return;
    }

    bridgePort = event.ports[0];
    bridgePort.onmessage = function (portEvent) {
      forwardToBackground(portEvent.data);
    };
    bridgePort.start();

    window.removeEventListener("message", onWindowMessage, true);
  }

  window.addEventListener("message", onWindowMessage, true);

  // Second detection path (FR-05, FR-06): sample clipboard only on an explicit
  // user paste gesture (Ctrl+V / Cmd+V), never from the background.
  window.addEventListener(
    "keydown",
    function (event) {
      try {
        const isPasteKey =
          (event.ctrlKey || event.metaKey) &&
          !event.altKey &&
          typeof event.key === "string" &&
          event.key.toLowerCase() === "v";

        if (!isPasteKey) {
          return;
        }
        if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
          return;
        }

        navigator.clipboard
          .readText()
          .then((text) => {
            if (typeof text === "string" && text.trim().length > 0) {
              forwardToBackground({
                type: MESSAGE_TYPE,
                text,
                page_url: String(window.location.href || ""),
                page_title: String(document.title || ""),
                write_method: "paste_shortcut"
              });
            }
          })
          .catch(() => {});
      } catch (_) {
        // Ignore clipboard read denials.
      }
    },
    true
  );
})();
