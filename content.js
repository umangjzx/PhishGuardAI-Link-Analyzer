// Checks a link when the user clicks it (via the background worker) and shows a banner
// for suspicious/dangerous/could-not-check results. It never blocks or alters navigation.
document.addEventListener(
  "click",
  function (event) {
    try {
      const a = event.target && event.target.closest ? event.target.closest("a[href]") : null;
      if (!a || !/^https?:$/.test(a.protocol)) return;
      chrome.runtime.sendMessage({ action: "analyzeLink", link: a.href }, (result) => {
        if (chrome.runtime.lastError || !result) return;
        if (result.state === "safe" || result.state === "skipped") return;
        showBanner(result);
      });
    } catch (e) {
      /* extension reloaded or page restricted */
    }
  },
  true
);

function showBanner(result) {
  const old = document.getElementById("phishguard-banner");
  if (old) old.remove();
  const colors = { dangerous: "#c62828", suspicious: "#f9a825", error: "#616161" };
  const label = {
    dangerous: "PhishGuard: dangerous link",
    suspicious: "PhishGuard: suspicious link",
    error: "PhishGuard: could not check this link",
  }[result.state] || "PhishGuard";
  const bar = document.createElement("div");
  bar.id = "phishguard-banner";
  bar.style.cssText =
    "position:fixed;top:0;left:0;right:0;z-index:2147483647;padding:10px 16px;font:14px Arial,sans-serif;" +
    "color:#fff;background:" + (colors[result.state] || "#616161");
  bar.textContent = label + " - " + (result.summary || result.message || "") + " (" + result.url + ")";
  bar.addEventListener("click", () => bar.remove());
  (document.body || document.documentElement).appendChild(bar);
  setTimeout(() => bar.remove(), 15000);
}
