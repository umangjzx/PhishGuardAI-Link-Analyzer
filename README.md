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
