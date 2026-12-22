# PhishGuard: AI link analyzer

A FastAPI analysis service plus a Manifest V3 browser extension prototype that sends each top-level navigation URL and each clicked link to it. Every verdict is backed by
visible evidence (not a black box), and an optional **AI investigator** decides which checks to run and explains the result in plain language.

## How it works

```
extension --POST /analyze--> FastAPI --> Investigator
                                         |- lexical_analysis   offline URL heuristics (brand look-alikes, IP hosts, punycode, bad TLDs...)
                                         |- check_reputation   OpenPhish feed, Google Safe Browsing, VirusTotal, URLhaus
                                         |- domain_age         RDAP registration date (free, no key)
                                         '- inspect_page       SSRF-safe fetch -> credential-harvesting patterns
                                  evidence -> deterministic scorer -> safe | suspicious | dangerous
```

- **The verdict is computed from evidence by a deterministic scorer, never by the LLM.** The model only chooses tools and writes the explanation, so a prompt-injected or wrong model cannot call a phishing page safe. Page text is treated as untrusted data.
- Blocklist hits (OpenPhish / Safe Browsing / URLhaus) always yield `dangerous`. `suspicious` only warns; `safe` is `false` only for `dangerous`, and `background.js` acts on that flag.
- **No keys needed:** lexical checks, OpenPhish, RDAP domain age and page inspection are free and keyless. Add keys in `.env` for more evidence.
- **Free AI options:** `LLM_PROVIDER=groq | gemini | openrouter | ollama` (see `.env.example`). Any OpenAI-compatible endpoint works. With no LLM, or on any LLM error, it falls back to the rules engine.
- **Safe by design:** the server fetches pages only from public internet addresses (private, loopback and link-local ranges are refused, redirects are re-checked, size and time are capped), and CORS only allows browser extensions and localhost.

## Architecture

A Manifest V3 browser extension sends each navigated URL to a local FastAPI service. The service gathers evidence with four tools (run by a rules engine, or chosen by an optional LLM) and a deterministic scorer produces the verdict.

```mermaid
flowchart LR
    subgraph extsg["Browser extension"]
        Cs["content.js: link clicks, warning banner"]
        Bg["background.js: onMessage and webNavigation listeners"]
        Pop["popup: last verdict, API URL"]
        Blocked["blocked_page.html"]
    end
    subgraph apisg["FastAPI service: app.py"]
        Analyze["POST /analyze"]
        Health["GET /health"]
        Inv["Investigator"]
        Rules["analyzer.analyze (rules mode)"]
        Score["Deterministic scorer"]
    end
    subgraph toolsg["Tools"]
        Lex["lexical_analysis"]
        Rep["check_reputation"]
        Age["domain_age"]
        Page["inspect_page"]
    end
    LLM["Optional LLM: Groq / Gemini / OpenRouter / Ollama"]
    Feeds["OpenPhish, Safe Browsing, VirusTotal, URLhaus"]
    RDAP["rdap.org"]
    Web["Target page (public addresses only)"]

    Cs -->|"analyzeLink message"| Bg
    Bg -->|"POST url to configured local API"| Analyze
    Bg -->|"lastVerdict in chrome.storage"| Pop
    Bg -->|"dangerous: redirect tab"| Blocked
    Analyze --> Inv
    Inv -->|"no LLM or LLM error"| Rules
    Inv -->|"LLM picks tools"| LLM
    Rules --> Lex
    Rules --> Rep
    Rules --> Age
    Rules --> Page
    LLM --> Lex
    LLM --> Rep
    LLM --> Age
    LLM --> Page
    Rep --> Feeds
    Age --> RDAP
    Page -->|"SSRF-checked fetch"| Web
    Lex --> Score
    Rep --> Score
    Age --> Score
    Page --> Score
    Score -->|"safe, suspicious or dangerous"| Analyze
```

- **Extension**: `manifest.json` (MV3; permissions `storage`, `webNavigation`; host access only to `127.0.0.1`/`localhost`), `background.js` (checks top-level navigations and `analyzeLink` messages from `content.js`; POSTs only the URL, and only http/https URLs, to `<API URL>/analyze`; stores the last verdict, sets a badge, and sends `dangerous` pages to `blocked_page.html`. The navigation has already started by then, so this is not a pre-navigation block), `content.js` (checks clicked links and shows a warning banner; never blocks the click), `popup.html`/`popup.js` (last verdict and API URL setting, default `http://127.0.0.1:5000`, local addresses only). If the API cannot be reached or replies with something unexpected, the state is "could not check" (badge `?`), never "safe"; the extension fails open, i.e. it does not block.
- **API**: `app.py` (`/analyze`, `/health`, CORS limited to extensions and localhost)
- **Orchestration**: `phishguard/agent.py` (`Investigator`, LLM tool-calling loop with rules fallback) and `phishguard/analyzer.py` (tool registry, `score`, `analyze`)
- **Checks**: `phishguard/features.py` (lexical heuristics), `phishguard/intel.py` (reputation feeds, RDAP domain age, page inspection), `phishguard/net.py` (public-address-only fetching)
- **Verdict**: `phishguard/models.py` (`Finding`, `Verdict`); blocklist hits force `dangerous` in `analyzer.score`

## Current status / known gaps

The extension is wired end to end: `content.js` is registered as a content script, `background.js` has the `onMessage` listener, the popup shows the last verdict and lets you set the API URL, and the stale `rules.json` and "Flask" comments are gone.

- **Not verified in a real browser.** The background logic is covered by Node tests with a mocked `chrome` and `fetch` (`node --test extension_tests/`), and the API by `pytest`. The extension itself has not been loaded in Chrome yet; use the checklist below.
- Detection happens as navigation commits (a dangerous page is then redirected to the warning page), not before the request is made.
- The API URL is limited to `http://127.0.0.1:<port>` or `http://localhost:<port>`; a remote API would need new `host_permissions`.
- `scam_detector.pkl` and `tfidf_vectorizer.pkl` are unused by any code (see Changelog) and are kept only for reference.

### Manual test checklist

1. `python app.py`; check `http://127.0.0.1:5000/health`.
2. `chrome://extensions` -> Developer mode -> Load unpacked -> this folder; confirm no manifest errors.
3. Open a normal site: badge shows `OK`; popup shows "Safe" and the URL.
4. Open `http://paypal.com.secure-login.xyz/verify` (or a known phishing test URL): the tab is replaced by the warning page, badge/popup show "Dangerous".
5. On a page with links, click one: a banner appears for suspicious/dangerous links.
6. Stop the API and navigate: badge `?` and popup "Could not check"; the page still loads.
7. Set a different port in the popup, restart the API on it, repeat step 3. Try `http://example.com:5000` and confirm it is rejected.

## Run

```bash
pip install -r requirements.txt
cp .env.example .env          # optional
python app.py                 # http://127.0.0.1:5000  (interactive docs at /docs)
```

```bash
curl -X POST localhost:5000/analyze -H "Content-Type: application/json" \
  -d '{"url":"http://paypal.com.secure-login.xyz/verify"}'
```

Load the extension via `chrome://extensions` -> Developer mode -> Load unpacked -> this folder.

Docker: `docker build -t phishguard . && docker run -p 5000:5000 --env-file .env phishguard`

## Develop

```bash
pip install -r requirements-dev.txt
python -m pytest              # 23 tests, no network needed
```

## Changelog (v2)

- Rewritten on FastAPI with typed models and OpenAPI docs; modular `phishguard/` package; tests and CI.
- Now returns `verdict`, `risk_score` and the `findings` behind it (still includes `safe` for the extension).
- Fixed: API keys were hardcoded (now `.env`); server-side request forgery risk (arbitrary URL fetches); failures were reported as "safe"; fragile URL parsing; the old exact-match whitelist.
- Removed unused Selenium / python-whois dependencies and the Chrome-in-Docker image.
- Note: the bundled `scam_detector.pkl` TF-IDF model scores about 0.5 on everything (it is uninformative), so it is not used.
