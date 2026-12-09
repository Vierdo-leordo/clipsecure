# ClipSecure — Member 1: Detection Engine

## Overview
This document covers the **Member 1 (Detection Engine)** implementation for the ClipSecure Chrome/Edge Manifest V3 extension. It detects ClickFix-style clipboard hijacking attempts in real time without altering normal website clipboard behavior.

## Owned Files
- `manifest.json` — MV3 manifest, permissions, popup path (`src/popup.html`), and `document_start` script registration in `ISOLATED` and `MAIN` worlds.
- `src/config.js` — Frozen shared constants (`globalThis.CLIPSECURE_CONFIG`).
- `src/rules.json` — All 9 detection rules (`R-01` to `R-09`), weights, plain-language reasons, and verdict thresholds.
- `src/score.js` — Case-insensitive, normalized rule scorer that reads weights/thresholds exclusively from `src/rules.json`.
- `src/inject.js` — `MAIN`-world clipboard hooks (`navigator.clipboard.writeText`, `Clipboard.prototype.write`, `document.execCommand('copy')`), 8,000-character limit, and `MessageChannel` handshake.
- `src/content.js` — `ISOLATED`-world bridge that claims the transferred `MessagePort`, validates messages, listens for `Ctrl+V`/`Cmd+V` user paste gestures (FR-05/FR-06), and forwards `CLIPBOARD_WRITE` events to the service worker.
- `src/background.js` — Service worker handling local-first privacy filtering, `POST /v1/check` with offline fallback, event storage (newest-first, max 200), UUID v4 `install_id`, `blocked_count`, `pending_warning`, debounce, popup opening, and UI message contracts (`GET_STATE`, `GET_EVENT`, `GET_EVENTS`, `DELETE_COMMAND`, `IGNORE_WARNING`, `OPEN_REPORT`).
- `test/fixtures/samples.json` — 10 harmless malicious-pattern test strings and 20 normal strings.

## Detection Flow
1. At `document_start`, `src/content.js` (`ISOLATED` world) registers a one-time `window` message listener, then `src/inject.js` (`MAIN` world) creates a `MessageChannel`, transfers `port2` via `window.postMessage`, and wraps clipboard APIs.
2. When a page calls `writeText`, `write`, or `execCommand('copy')`, `inject.js` preserves the original call, `this`, arguments, return value, and rejected Promises, and safely posts `{ type: "CLIPBOARD_WRITE", text, page_url, page_title, write_method }` (capped at 8,000 chars) over `port1`.
3. `content.js` validates the payload and forwards it to `background.js` via `chrome.runtime.sendMessage`. It also samples `navigator.clipboard.readText()` only on user `Ctrl+V`/`Cmd+V` keydown events.
4. `background.js` debounces rapid duplicates and scores the text locally with `score.js` + `rules.json`:
   - **0 rule matches**: discarded immediately; never sent to the backend and never stored.
   - **1+ rule matches**: sends `POST /v1/check` to `BACKEND_BASE_URL`. If the request fails or returns non-200, falls back to local scoring with `checked_offline: true`.
5. If the final verdict is `suspicious` (25–59) or `malicious` (60–100), `background.js` prepends the event to `events` (max 200), syncs `blocked_count`, sets `pending_warning`, and opens the warning via `chrome.action.openPopup()` (with `chrome.windows.create` fallback).
6. Clipboard contents are **never** cleared automatically; clearing happens only when the user clicks Delete Command (`DELETE_COMMAND`).

## Rules & Scoring
| Rule | Weight | Description |
|---|---:|---|
| R-01 | 40 | Encoded or hidden PowerShell |
| R-02 | 30 | Abused Windows tools |
| R-03 | 35 | Download and execute |
| R-04 | 25 | PowerShell download or execution |
| R-05 | 30 | Base64-like content with execution keyword |
| R-06 | 10 | Multiple command chaining |
| R-07 | 30 | macOS download or execution |
| R-08 | 25 | Malicious domain blocklist / raw IP URL |
| R-09 | 15 | Command obfuscation |

Verdicts (total capped at 100):
- `0–24`: `safe`
- `25–59`: `suspicious` (`detail_level: "basic"`)
- `60–100`: `malicious` (`detail_level: "full"`)

## Chrome Installation (Unpacked)
1. Open Chrome/Edge (version 111+ for `world: "MAIN"`, 127+ for `chrome.action.openPopup()`).
2. Navigate to `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the `clipsecure` repository root folder.
4. Serve any test page over `http://localhost` (e.g., `python3 -m http.server 8000`) because `navigator.clipboard` requires a secure context (`localhost` works; `file://` does not).

## Fixture Testing
Run the Node verification script or test `src/score.js` against `test/fixtures/samples.json`:
- All 10 `malicious` fixtures must score `>= 60`.
- All 20 `normal` fixtures must score `< 25`.

## Limitations
- Address-bar paste detection (the second half of FR-05) is intentionally omitted because content scripts cannot inspect the browser omnibox.
- Clipboard writes originating inside cross-origin sandboxed iframes may not be intercepted in v1.
- `DELETE_COMMAND` clipboard clearing relies on an active `http://` or `https://` tab when invoked from the service worker (or `navigator.clipboard` if available in the caller context).
