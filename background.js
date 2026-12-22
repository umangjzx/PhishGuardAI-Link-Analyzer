// PhishGuard service worker. Sends ONLY the URL being checked to the configured
// local PhishGuard API (POST <apiBase>/analyze) and records the result.
// States: safe | suspicious | dangerous | error ("could not check"; never treated as safe).

const DEFAULT_API_BASE = "http://127.0.0.1:5000";
const LOCAL_HOSTS = ["127.0.0.1", "localhost"];
const FETCH_TIMEOUT_MS = 20000;

// Only http(s) URLs are ever sent to the API.
function isCheckableUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch (e) {
    return false;
  }
}

// The API must be a local http address (matches the manifest host_permissions).
function normalizeApiBase(value) {
  try {
    const u = new URL(String(value).trim());
    if (u.protocol !== "http:" || !LOCAL_HOSTS.includes(u.hostname)) return null;
    return u.origin;
  } catch (e) {
    return null;
  }
}

async function getApiBase() {
  const stored = await chrome.storage.local.get("apiBase");
  return normalizeApiBase(stored.apiBase) || DEFAULT_API_BASE;
}

function errorResult(url, message) {
  return { url, state: "error", message, checkedAt: Date.now() };
}

// Returns {url, state, risk_score, summary, ...}. Never throws; fails open with state "error".
async function checkUrl(url) {
  if (!isCheckableUrl(url)) {
    return { url, state: "skipped", message: "Only http/https URLs are checked.", checkedAt: Date.now() };
  }
  let result;
  try {
    const apiBase = await getApiBase();
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
    let resp;
    try {
      resp = await fetch(`${apiBase}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal: ctl.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (!resp.ok) {
      result = errorResult(url, `Could not check: API returned HTTP ${resp.status}.`);
    } else {
      const data = await resp.json();
      const okShape =
        data && typeof data === "object" &&
        ["safe", "suspicious", "dangerous"].includes(data.verdict) &&
        typeof data.safe === "boolean" &&
        (data.verdict === "dangerous") === !data.safe;
      if (!okShape) {
        result = errorResult(url, "Could not check: unexpected API response.");
      } else {
        result = {
          url,
          state: data.verdict,
          risk_score: typeof data.risk_score === "number" ? data.risk_score : null,
          summary: typeof data.summary === "string" ? data.summary : "",
          checkedAt: Date.now(),
        };
      }
    }
  } catch (e) {
    result = errorResult(url, "Could not check: PhishGuard API is not reachable.");
  }
  try {
    await chrome.storage.local.set({ lastVerdict: result });
  } catch (e) {
    /* storage failure must not break the check */
  }
  return result;
}

const BADGES = {
  safe: ["OK", "#2e7d32"],
  suspicious: ["!", "#f9a825"],
  dangerous: ["X", "#c62828"],
  error: ["?", "#757575"],
};

function setBadge(tabId, state) {
  const b = BADGES[state];
  if (!b || tabId == null || tabId < 0) return;
  try {
    chrome.action.setBadgeText({ tabId, text: b[0] });
    chrome.action.setBadgeBackgroundColor({ tabId, color: b[1] });
  } catch (e) {
    /* tab may be gone */
  }
}

// Messages from content.js: {action: "analyzeLink", link}. Replies with the result.
function onMessage(message, sender, sendResponse) {
  if (!message || message.action !== "analyzeLink" || typeof message.link !== "string") return false;
  checkUrl(message.link).then(sendResponse);
  return true; // keep the channel open for the async response
}

// Top-level navigations: check, show a badge, and send dangerous pages to the warning page.
async function onCommitted(details) {
  if (details.frameId !== 0 || !isCheckableUrl(details.url)) return;
  const result = await checkUrl(details.url);
  setBadge(details.tabId, result.state);
  if (result.state === "dangerous") {
    try {
      await chrome.tabs.update(details.tabId, { url: chrome.runtime.getURL("blocked_page.html") });
    } catch (e) {
      /* tab closed */
    }
  }
}

chrome.runtime.onMessage.addListener(onMessage);
chrome.webNavigation.onCommitted.addListener(onCommitted);

if (typeof module !== "undefined") {
  module.exports = { checkUrl, isCheckableUrl, normalizeApiBase, onMessage, onCommitted, DEFAULT_API_BASE };
}
