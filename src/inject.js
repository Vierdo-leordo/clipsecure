/**
 * ClipSecure main-world clipboard monitor (FR-01, FR-02, FR-03, FR-04, NFR-07).
 * Runs at document_start in the page's MAIN world to intercept clipboard writes
 * without altering original clipboard behavior, return values, or rejections.
 */
(function () {
  "use strict";

  if (globalThis.__clipsecureInjected) {
    return;
  }
  globalThis.__clipsecureInjected = true;

  const MAX_TEXT_CHARS = 8000;
  const MAX_PENDING_MESSAGES = 10;
  const HANDSHAKE_TYPE = "CLIPSECURE_HANDSHAKE";
  const HANDSHAKE_REQUEST_TYPE = "CLIPSECURE_HANDSHAKE_REQUEST";
  const HANDSHAKE_ACK_TYPE = "CLIPSECURE_HANDSHAKE_ACK";
  const MESSAGE_TYPE = "CLIPBOARD_WRITE";

  // Create a dedicated MessageChannel at document_start so page scripts cannot
  // forge messages after the isolated content script claims port2.
  const ports = [];
  let ackedPort = null;
  let handshakeAcked = false;
  const pendingPayloads = [];

  function flushPendingPayloads(targetPort) {
    if (!targetPort) {
      return;
    }
    for (const nextPayload of pendingPayloads) {
      try {
        targetPort.postMessage(nextPayload);
      } catch (_) {
        break;
      }
    }
  }

  function initiateHandshake() {
    if (handshakeAcked || ports.length >= 3) {
      return;
    }
    try {
      const channel = new MessageChannel();
      const port1 = channel.port1;
      port1.onmessage = function (portEvent) {
        if (portEvent && portEvent.data && portEvent.data.type === HANDSHAKE_ACK_TYPE) {
          handshakeAcked = true;
          ackedPort = port1;
        }
      };
      port1.start();
      ports.push(port1);
      flushPendingPayloads(port1);
      window.postMessage(
        { source: "clipsecure-inject", type: HANDSHAKE_TYPE },
        "*",
        [channel.port2]
      );
    } catch (_) {
      // Ignore environments where MessageChannel cannot be created.
    }
  }

  window.addEventListener(
    "message",
    function (event) {
      if (handshakeAcked || event.source !== window) {
        return;
      }
      const data = event.data;
      if (data && data.source === "clipsecure-content" && data.type === HANDSHAKE_REQUEST_TYPE) {
        initiateHandshake();
      }
    },
    true
  );

  initiateHandshake();

  /**
   * Safely forward a detected clipboard write over the transferred MessagePort.
   * Enforces the 8,000-character limit and never throws into page code.
   */
  function reportClipboardWrite(rawText, writeMethod) {
    try {
      if (typeof rawText !== "string") {
        return;
      }
      if (rawText.trim().length === 0) {
        return;
      }

      const truncated = rawText.length > MAX_TEXT_CHARS;
      const text = truncated ? rawText.slice(0, MAX_TEXT_CHARS) : rawText;

      const payload = {
        type: MESSAGE_TYPE,
        text,
        truncated,
        page_url: String(window.location && window.location.href ? window.location.href : ""),
        page_title: String(document && document.title ? document.title : ""),
        write_method: writeMethod
      };

      if (handshakeAcked && ackedPort) {
        ackedPort.postMessage(payload);
        return;
      }

      if (pendingPayloads.length >= MAX_PENDING_MESSAGES) {
        pendingPayloads.shift();
      }
      pendingPayloads.push(payload);

      if (ports.length === 0) {
        initiateHandshake();
      } else {
        for (const p of ports) {
          try {
            p.postMessage(payload);
          } catch (_) {}
        }
      }
    } catch (_) {
      // Never break website behavior if detection reporting fails.
    }
  }

  /**
   * Read the currently selected text for document.execCommand('copy').
   * Falls back to input/textarea selection when window.getSelection() is empty.
   */
  function getSelectedText() {
    try {
      const selection = window.getSelection ? window.getSelection() : null;
      const selected = selection ? selection.toString() : "";
      if (selected) {
        return selected;
      }

      const active = document.activeElement;
      if (
        active &&
        (active.tagName === "TEXTAREA" || active.tagName === "INPUT") &&
        typeof active.value === "string" &&
        typeof active.selectionStart === "number" &&
        typeof active.selectionEnd === "number"
      ) {
        return active.value.slice(active.selectionStart, active.selectionEnd);
      }
    } catch (_) {
      // Ignore selection access errors.
    }
    return "";
  }

  // 1. Wrap Clipboard.prototype.writeText (handles navigator.clipboard.writeText).
  try {
    if (
      typeof Clipboard !== "undefined" &&
      Clipboard.prototype &&
      typeof Clipboard.prototype.writeText === "function"
    ) {
      const originalWriteText = Clipboard.prototype.writeText;
      Clipboard.prototype.writeText = function writeText(data) {
        try {
          if (arguments.length > 0 && data !== undefined && data !== null) {
            reportClipboardWrite(String(data), "navigator.clipboard.writeText");
          }
        } catch (_) {
          // Never interrupt the original call.
        }
        return originalWriteText.apply(this, arguments);
      };
    } else if (
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      const originalWriteText = navigator.clipboard.writeText;
      navigator.clipboard.writeText = function writeText(data) {
        try {
          if (arguments.length > 0 && data !== undefined && data !== null) {
            reportClipboardWrite(String(data), "navigator.clipboard.writeText");
          }
        } catch (_) {
          // Never interrupt the original call.
        }
        return originalWriteText.apply(this, arguments);
      };
    }
  } catch (_) {
    // Ignore environments where Clipboard API cannot be wrapped.
  }

  // 2. Wrap Clipboard.prototype.write (async ClipboardItem payloads).
  try {
    if (
      typeof Clipboard !== "undefined" &&
      Clipboard.prototype &&
      typeof Clipboard.prototype.write === "function"
    ) {
      const originalWrite = Clipboard.prototype.write;
      Clipboard.prototype.write = function write(items) {
        const originalResult = originalWrite.apply(this, arguments);
        try {
          if (items && typeof items[Symbol.iterator] === "function") {
            for (const item of items) {
              if (item && typeof item.getType === "function") {
                const types = Array.isArray(item.types) ? item.types : [];
                if (types.length === 0 || types.includes("text/plain")) {
                  Promise.resolve(item.getType("text/plain"))
                    .then((blob) => (blob && typeof blob.text === "function" ? blob.text() : ""))
                    .then((text) => {
                      if (typeof text === "string" && text.length > 0) {
                        reportClipboardWrite(text, "Clipboard.prototype.write");
                      }
                    })
                    .catch(() => {});
                }
              }
            }
          }
        } catch (_) {
          // Keep original return Promise untouched.
        }
        return originalResult;
      };
    }
  } catch (_) {
    // Ignore environments where Clipboard.prototype.write cannot be wrapped.
  }

  // 3. Wrap document.execCommand('copy').
  try {
    if (
      typeof Document !== "undefined" &&
      Document.prototype &&
      typeof Document.prototype.execCommand === "function"
    ) {
      const originalExecCommand = Document.prototype.execCommand;
      Document.prototype.execCommand = function execCommand(commandId) {
        let copiedText = "";
        const isCopy =
          typeof commandId === "string" && commandId.toLowerCase() === "copy";

        if (isCopy) {
          copiedText = getSelectedText();
        }

        const result = originalExecCommand.apply(this, arguments);

        try {
          if (isCopy && result) {
            const finalText = copiedText || getSelectedText();
            if (finalText) {
              reportClipboardWrite(finalText, "document.execCommand('copy')");
            }
          }
        } catch (_) {
          // Never alter execCommand return value.
        }

        return result;
      };
    }
  } catch (_) {
    // Ignore environments where execCommand cannot be wrapped.
  }
})();
