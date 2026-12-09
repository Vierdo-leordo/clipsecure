/**
 * Shared configuration constants for ClipSecure.
 * Loaded via importScripts('config.js') in the service worker and
 * <script src="config.js"> in extension UI pages.
 */
globalThis.CLIPSECURE_CONFIG = {
  CYBERCRIME_PORTAL_URL: "https://cybercrime.gov.in/",
  BACKEND_BASE_URL: "http://localhost:8787",
  EXTENSION_VERSION: "1.0.0",
  MAX_TEXT_CHARS: 8000,
  MAX_EVENTS: 200,
  DETAIL_FULL_MIN_SCORE: 60,
  DETAIL_BASIC_MIN_SCORE: 25
};
