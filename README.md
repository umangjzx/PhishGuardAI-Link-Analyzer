# PhishGuard: AI link analyzer

A browser extension plus a **FastAPI** service that checks links before you open them. Every verdict is backed by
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
- Blocklist hits (OpenPhish / Safe Browsing / URLhaus) always yield `dangerous`. `suspicious` only warns; the extension blocks `dangerous` (`safe: false`).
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

- **Extension**: `manifest.json`, `background.js` (posts the URL to `http://localhost:5000/analyze`, opens `blocked_page.html` when `safe` is false), `popup.html`
- **API**: `app.py` (`/analyze`, `/health`, CORS limited to extensions and localhost)
- **Orchestration**: `phishguard/agent.py` (`Investigator`, LLM tool-calling loop with rules fallback) and `phishguard/analyzer.py` (tool registry, `score`, `analyze`)
- **Checks**: `phishguard/features.py` (lexical heuristics), `phishguard/intel.py` (reputation feeds, RDAP domain age, page inspection), `phishguard/net.py` (public-address-only fetching)
- **Verdict**: `phishguard/models.py` (`Finding`, `Verdict`); blocklist hits force `dangerous` in `analyzer.score`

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
