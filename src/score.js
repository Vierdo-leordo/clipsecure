/**
 * Local detection scoring engine for ClipSecure.
 * Reads rule definitions, weights, and score thresholds from rules.json.
 * Works in both the Chrome Extension service worker and Node.js test scripts.
 */
(function (root) {
  "use strict";

  let cachedRules = null;

  /**
   * Normalize clipboard text before rule matching:
   * converts to lowercase and collapses all whitespace runs to a single space.
   */
  function normalizeText(text) {
    if (typeof text !== "string") {
      return "";
    }
    return text.trim().replace(/\s+/g, " ").toLowerCase();
  }

  /**
   * Compile a rule's pattern strings into case-insensitive RegExp objects.
   */
  function compilePatterns(patterns) {
    if (!Array.isArray(patterns)) {
      return [];
    }
    return patterns.map((pattern) => new RegExp(pattern, "i"));
  }

  /**
   * Check whether a single rule matches the normalized text.
   * Supports "all" (every pattern must match) and "any" (at least one matches).
   */
  function ruleMatches(rule, normalizedText) {
    const regexes = compilePatterns(rule.patterns);
    if (regexes.length === 0) {
      return false;
    }

    if (rule.match_mode === "all") {
      return regexes.every((rx) => rx.test(normalizedText));
    }
    return regexes.some((rx) => rx.test(normalizedText));
  }

  /**
   * Determine the verdict label from a numeric score and rules.json thresholds.
   */
  function getVerdict(score, thresholds) {
    if (score >= thresholds.malicious_min) {
      return "malicious";
    }
    if (score >= thresholds.suspicious_min) {
      return "suspicious";
    }
    return "safe";
  }

  /**
   * Build a plain-language reason and a longer explanation from matched rules.
   */
  function buildSummary(verdict, matchedRules) {
    if (matchedRules.length === 0) {
      return {
        reason: "No suspicious command patterns were found.",
        explanation: "The copied text did not match any ClipSecure detection rules."
      };
    }

    // Use the highest-weighted matched rule's reason as the primary summary.
    const sorted = [...matchedRules].sort((a, b) => b.weight - a.weight);
    const primaryReason = sorted[0].reason;
    const ruleIds = matchedRules.map((r) => r.id).join(", ");

    const verdictLabel =
      verdict === "malicious"
        ? "looks like a dangerous command"
        : verdict === "suspicious"
          ? "looks suspicious"
          : "matched a minor pattern";

    const explanation =
      `This copied text ${verdictLabel} because it triggered ${matchedRules.length} ` +
      `detection rule${matchedRules.length > 1 ? "s" : ""} (${ruleIds}): ` +
      matchedRules.map((r) => r.reason).join(" ");

    return {
      reason: primaryReason,
      explanation
    };
  }

  /**
   * Score clipboard text against the loaded ruleset.
   * Returns { score, verdict, matched_rules, reason, explanation }.
   */
  function scoreText(text, rulesData) {
    if (!rulesData || !Array.isArray(rulesData.rules) || !rulesData.thresholds) {
      throw new Error("Invalid ruleset passed to scoreText.");
    }

    const normalized = normalizeText(text);
    if (!normalized) {
      return {
        score: 0,
        verdict: "safe",
        matched_rules: [],
        reason: "No clipboard content was present.",
        explanation: "The copied text was empty."
      };
    }

    const matchedRules = [];
    let rawScore = 0;

    for (const rule of rulesData.rules) {
      if (ruleMatches(rule, normalized)) {
        matchedRules.push({
          id: rule.id,
          weight: rule.weight,
          reason: rule.reason
        });
        rawScore += rule.weight;
      }
    }

    const maxScore = rulesData.thresholds.max_score;
    const score = Math.min(maxScore, rawScore);
    const verdict = getVerdict(score, rulesData.thresholds);
    const { reason, explanation } = buildSummary(verdict, matchedRules);

    return {
      score,
      verdict,
      matched_rules: matchedRules,
      reason,
      explanation
    };
  }

  /**
   * Load and cache src/rules.json inside the Chrome extension context.
   */
  async function loadRules() {
    if (cachedRules) {
      return cachedRules;
    }
    const url = chrome.runtime.getURL("src/rules.json");
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Failed to load rules.json (${response.status})`);
    }
    cachedRules = await response.json();
    return cachedRules;
  }

  const api = {
    normalizeText,
    scoreText,
    loadRules
  };

  root.CLIPSECURE_SCORE = api;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
