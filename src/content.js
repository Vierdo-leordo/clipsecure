/**
 * ClipSecure isolated-world bridge (FR-03, FR-05, FR-06).
 * Claims the transferred MessageChannel port from inject.js, validates messages,
 * and forwards clipboard events to the background service worker.
 */
(function () {
  "use strict";

  const MAX_TEXT_CHARS = 8000;
  const HANDSHAKE_TYPE = "CLIPSECURE_HANDSHAKE";
  const HANDSHAKE_REQUEST_TYPE = "CLIPSECURE_HANDSHAKE_REQUEST";
  const HANDSHAKE_ACK_TYPE = "CLIPSECURE_HANDSHAKE_ACK";
  const MESSAGE_TYPE = "CLIPBOARD_WRITE";

  let bridgePort = null;

  /**
   * Forward a validated clipboard event to background.js.
   */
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
    try {
      bridgePort.postMessage({ type: HANDSHAKE_ACK_TYPE });
    } catch (_) {
      // Ignore ack failure if port closed.
    }

    window.removeEventListener("message", onWindowMessage, true);
  }

  window.addEventListener("message", onWindowMessage, true);
  setTimeout(function () {
    if (bridgePort) {
      return;
    }
    try {
      window.postMessage({ source: "clipsecure-content", type: HANDSHAKE_REQUEST_TYPE }, "*");
    } catch (_) {
      // Ignore handshake request errors.
    }
  }, 50);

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
