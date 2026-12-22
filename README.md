# PhishGuard: AI link analyzer

A FastAPI analysis service plus a Manifest V3 browser extension prototype that sends each top-level navigation URL to it (the extension is only partly wired; see *Current status / known gaps*). Every verdict is backed by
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
        Bg["background.js: webNavigation and tabs listeners"]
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

    Bg -->|"POST url"| Analyze
    Bg -->|"unsafe: open warning page, close tab"| Blocked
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

- **Extension**: `manifest.json`, `background.js` (on `webNavigation.onCommitted` for top-level frames and `tabs.onUpdated` URL changes, posts the URL to `http://localhost:5000/analyze`; when `safe` is false it opens `blocked_page.html` and closes the original tab after about 2 s. The navigation has already started by then, so this is not a pre-navigation block), `popup.html`
- **API**: `app.py` (`/analyze`, `/health`, CORS limited to extensions and localhost)
- **Orchestration**: `phishguard/agent.py` (`Investigator`, LLM tool-calling loop with rules fallback) and `phishguard/analyzer.py` (tool registry, `score`, `analyze`)
- **Checks**: `phishguard/features.py` (lexical heuristics), `phishguard/intel.py` (reputation feeds, RDAP domain age, page inspection), `phishguard/net.py` (public-address-only fetching)
- **Verdict**: `phishguard/models.py` (`Finding`, `Verdict`); blocklist hits force `dangerous` in `analyzer.score`

## Current status / known gaps

The API service is the mature part; the extension is a thin prototype. Verified in the code today:

- `content.js` sends an `analyzeLink` message via `chrome.runtime.sendMessage`, but `background.js` has no `chrome.runtime.onMessage` listener, and `manifest.json` has no `content_scripts` entry, so `content.js` is never injected. Link-click interception does not happen.
- What actually runs is `background.js`: it listens to `webNavigation.onCommitted` (top frame) and `tabs.onUpdated`, so it analyzes navigations as they happen rather than intercepting links beforehand. Both listeners can fire for the same URL, so a page may be analyzed twice.
- `rules.json` (a redirect to `http://localhost:5000/analyze?url={url}`) is not referenced by `manifest.json` and is inactive. The manifest also lacks the `declarativeNetRequest` permission.
- `scam_detector.pkl` and `tfidf_vectorizer.pkl` are not loaded by any code (see Changelog).
- Comments in `background.js` still say "Flask backend"; the backend is FastAPI.
- `popup.html` is a static placeholder with no controls or results.
- The extension hardcodes `http://localhost:5000`, so the service must be running locally; if it is unreachable the extension shows an error notification and does not block.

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
