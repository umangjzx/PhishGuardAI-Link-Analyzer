const DEFAULT_API_BASE = "http://127.0.0.1:5000";
const LABELS = { safe: "Safe", suspicious: "Suspicious", dangerous: "Dangerous", error: "Could not check" };

function normalizeApiBase(value) {
  try {
    const u = new URL(String(value).trim());
    if (u.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(u.hostname)) return null;
    return u.origin;
  } catch (e) {
    return null;
  }
}

chrome.storage.local.get(["lastVerdict", "apiBase"]).then(({ lastVerdict, apiBase }) => {
  document.getElementById("api").value = apiBase || DEFAULT_API_BASE;
  if (!lastVerdict) return;
  const s = document.getElementById("state");
  s.textContent = LABELS[lastVerdict.state] || lastVerdict.state;
  s.className = lastVerdict.state;
  document.getElementById("url").textContent = lastVerdict.url;
  const parts = [];
  if (typeof lastVerdict.risk_score === "number") parts.push("Risk score: " + lastVerdict.risk_score);
  parts.push(lastVerdict.summary || lastVerdict.message || "");
  document.getElementById("summary").textContent = parts.join(" - ");
});

document.getElementById("save").addEventListener("click", async () => {
  const base = normalizeApiBase(document.getElementById("api").value);
  const msg = document.getElementById("msg");
  if (!base) {
    msg.textContent = "Must be http://127.0.0.1:<port> or http://localhost:<port>";
    return;
  }
  await chrome.storage.local.set({ apiBase: base });
  document.getElementById("api").value = base;
  msg.textContent = "Saved";
});
