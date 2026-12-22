const test = require("node:test");
const assert = require("node:assert");

let store, fetchCalls, fetchImpl;
function setup() {
  store = {};
  fetchCalls = [];
  const listeners = {};
  globalThis.chrome = {
    storage: { local: {
      get: async (k) => (typeof k === "string" ? { [k]: store[k] } : {}),
      set: async (o) => Object.assign(store, o),
    } },
    runtime: { onMessage: { addListener: (f) => (listeners.msg = f) }, getURL: (p) => "chrome-extension://x/" + p },
    webNavigation: { onCommitted: { addListener: (f) => (listeners.nav = f) } },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    tabs: { update: async (id, o) => (listeners.updated = [id, o]) },
  };
  globalThis.fetch = (url, opts) => { fetchCalls.push([url, opts]); return fetchImpl(url, opts); };
  delete require.cache[require.resolve("../background.js")];
  return { bg: require("../background.js"), listeners };
}
const json = (body, status = 200) => async () => ({ ok: status < 300, status, json: async () => body });

test("safe verdict", async () => {
  const { bg } = setup();
  fetchImpl = json({ url: "https://a.com", safe: true, verdict: "safe", risk_score: 3, summary: "ok" });
  const r = await bg.checkUrl("https://a.com");
  assert.equal(r.state, "safe");
  assert.equal(fetchCalls[0][0], "http://127.0.0.1:5000/analyze");
  assert.deepEqual(JSON.parse(fetchCalls[0][1].body), { url: "https://a.com" });
  assert.equal(store.lastVerdict.state, "safe");
});

test("phishing verdict via message handler and navigation redirect", async () => {
  const { bg, listeners } = setup();
  fetchImpl = json({ safe: false, verdict: "dangerous", risk_score: 90, summary: "bad" });
  const res = await new Promise((resolve) => {
    assert.equal(listeners.msg({ action: "analyzeLink", link: "http://evil.test/" }, {}, resolve), true);
  });
  assert.equal(res.state, "dangerous");
  await listeners.nav({ frameId: 0, tabId: 5, url: "http://evil.test/" });
  assert.equal(listeners.updated[0], 5);
  assert.match(listeners.updated[1].url, /blocked_page\.html$/);
});

test("API down fails open with visible error, never safe", async () => {
  const { bg } = setup();
  fetchImpl = async () => { throw new TypeError("fetch failed"); };
  const r = await bg.checkUrl("https://a.com");
  assert.equal(r.state, "error");
  assert.match(r.message, /Could not check/);
  assert.equal(store.lastVerdict.state, "error");
});

test("non-2xx and malformed responses are errors", async () => {
  const { bg } = setup();
  fetchImpl = json({}, 500);
  assert.equal((await bg.checkUrl("https://a.com")).state, "error");
  for (const bad of [{}, null, { safe: true }, { safe: "yes", verdict: "safe" }, { safe: true, verdict: "dangerous" }, { safe: false, verdict: "safe" }]) {
    fetchImpl = json(bad);
    assert.equal((await bg.checkUrl("https://a.com")).state, "error");
  }
  fetchImpl = async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError("bad json"); } });
  assert.equal((await bg.checkUrl("https://a.com")).state, "error");
});

test("only http/https URLs are sent", async () => {
  const { bg } = setup();
  fetchImpl = json({ safe: true, verdict: "safe" });
  for (const u of ["javascript:alert(1)", "file:///etc/passwd", "chrome://settings", "ftp://x.com", "data:text/html,hi", "not a url", ""]) {
    assert.equal((await bg.checkUrl(u)).state, "skipped");
  }
  assert.equal(fetchCalls.length, 0);
  await bg.checkUrl("http://ok.com");
  assert.equal(fetchCalls.length, 1);
});

test("API base is configurable but local-only", async () => {
  const { bg } = setup();
  fetchImpl = json({ safe: true, verdict: "safe" });
  store.apiBase = "http://localhost:8123/";
  await bg.checkUrl("https://a.com");
  assert.equal(fetchCalls[0][0], "http://localhost:8123/analyze");
  store.apiBase = "http://evil.example.com:5000";
  await bg.checkUrl("https://a.com");
  assert.equal(fetchCalls[1][0], "http://127.0.0.1:5000/analyze");
  assert.equal(bg.normalizeApiBase("https://localhost:5000"), null);
});
