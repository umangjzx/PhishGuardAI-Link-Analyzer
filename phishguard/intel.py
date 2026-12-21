"""Network checks: free community feeds, domain age via RDAP, and page inspection.

Every check is optional and fails soft: a missing API key or a network error yields no
finding instead of a wrong verdict.
"""

from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from .features import BRANDS, split_url
from .models import Finding
from .net import USER_AGENT, UnsafeTarget, safe_get

TIMEOUT = 6
OPENPHISH_FEED = "https://openphish.com/feed.txt"  # free community feed, no key
_feed_cache: dict = {"at": 0.0, "urls": set()}
URGENCY = ("urgent", "immediately", "suspended", "verify your", "confirm your", "limited time",
           "act now", "your account will be", "unusual activity", "security alert")


def _post_json(url: str, **kwargs):
    return requests.post(url, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, **kwargs)


def openphish(url: str, ttl: int = 3600) -> list[Finding]:
    """Exact-match against the OpenPhish community feed (cached for an hour)."""
    now = time.time()
    if now - _feed_cache["at"] > ttl:
        try:
            resp = requests.get(OPENPHISH_FEED, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
            resp.raise_for_status()
            _feed_cache.update(at=now, urls={line.strip().rstrip("/") for line in resp.text.splitlines() if line.strip()})
        except requests.RequestException:
            return []
    if url.rstrip("/") in _feed_cache["urls"]:
        return [Finding("openphish_listed", 80, "URL is listed in the OpenPhish phishing feed")]
    return []


def google_safe_browsing(url: str) -> list[Finding]:
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return []
    payload = {"client": {"clientId": "phishguard", "clientVersion": "2.0"},
               "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                              "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                              "threatEntries": [{"url": url}]}}
    try:
        resp = _post_json(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=payload)
        resp.raise_for_status()
    except requests.RequestException:
        return []
    matches = resp.json().get("matches")
    if matches:
        kinds = ", ".join(sorted({m.get("threatType", "?") for m in matches}))
        return [Finding("safe_browsing_flagged", 80, f"Google Safe Browsing flags this URL ({kinds})")]
    return [Finding("safe_browsing_clear", -5, "Not flagged by Google Safe Browsing")]


def virustotal(domain: str) -> list[Finding]:
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key or not domain:
        return []
    try:
        resp = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", timeout=TIMEOUT,
                            headers={"x-apikey": key, "User-Agent": USER_AGENT})
        if resp.status_code != 200:
            return []
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    except (requests.RequestException, KeyError, ValueError):
        return []
    bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
    if bad >= 3:
        return [Finding("virustotal_flagged", 50, f"{bad} security vendors flag this domain on VirusTotal")]
    if bad > 0:
        return [Finding("virustotal_minor", 15, f"{bad} vendor(s) flag this domain on VirusTotal")]
    return [Finding("virustotal_clear", -5, "No vendor flags this domain on VirusTotal")]


def urlhaus(url: str) -> list[Finding]:
    """abuse.ch URLhaus malware-URL database (free key: set URLHAUS_API_KEY)."""
    key = os.environ.get("URLHAUS_API_KEY")
    if not key:
        return []
    try:
        resp = _post_json("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={"Auth-Key": key})
        data = resp.json()
    except (requests.RequestException, ValueError):
        return []
    if data.get("query_status") == "ok":
        return [Finding("urlhaus_listed", 80, "URL is listed in abuse.ch URLhaus (malware distribution)")]
    return []


def domain_age(domain: str) -> list[Finding]:
    """Registration age from RDAP (free, keyless). New domains are a strong phishing signal."""
    if not domain:
        return []
    try:
        resp = requests.get(f"https://rdap.org/domain/{domain}", timeout=TIMEOUT,
                            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
        if resp.status_code != 200:
            return []
        events = resp.json().get("events", [])
        created = next(e["eventDate"] for e in events if e.get("eventAction") == "registration")
        age_days = (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
    except (requests.RequestException, StopIteration, KeyError, ValueError):
        return []
    if age_days < 30:
        return [Finding("domain_very_new", 30, f"Domain registered only {age_days} days ago")]
    if age_days < 180:
        return [Finding("domain_new", 12, f"Domain registered {age_days} days ago")]
    if age_days > 1825:
        return [Finding("domain_established", -10, f"Domain registered {age_days // 365} years ago")]
    return []


def analyze_html(html: str, final_url: str) -> list[Finding]:
    """Inspect page content for classic credential-harvesting patterns."""
    out: list[Finding] = []
    soup = BeautifulSoup(html, "html.parser")
    host, registered, _ = split_url(final_url)
    text = soup.get_text(" ", strip=True).lower()

    has_password = bool(soup.find("input", {"type": "password"}))
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        target = urlparse(action).hostname
        if form.find("input", {"type": "password"}):
            if target and split_url(action)[1] != registered:
                out.append(Finding("form_posts_elsewhere", 30, f"Password form submits to a different site ({target})"))
            elif urlparse(final_url).scheme != "https":
                out.append(Finding("password_over_http", 20, "Password form on an unencrypted page"))
            break
    if has_password and not any(f.check == "form_posts_elsewhere" for f in out):
        out.append(Finding("login_form", 5, "Page asks for a password"))

    title = (soup.title.string or "").lower() if soup.title and soup.title.string else ""
    for brand, real in BRANDS.items():
        if (brand in title or brand in text[:400]) and registered != real and has_password:
            out.append(Finding("brand_in_content", 25, f"Page presents itself as {brand} but is hosted on {registered}"))
            break
    hits = [u for u in URGENCY if u in text]
    if len(hits) >= 2:
        out.append(Finding("urgency_language", 10, "Pressure language: " + ", ".join(hits[:3])))
    if soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}):
        out.append(Finding("meta_refresh", 8, "Page redirects automatically via meta refresh"))
    if any(i.get("style", "").replace(" ", "").find("display:none") >= 0 or i.get("width") in ("0", "1")
           for i in soup.find_all("iframe")):
        out.append(Finding("hidden_iframe", 15, "Page embeds a hidden iframe"))
    return out


def inspect_page(url: str) -> list[Finding]:
    """Fetch the page through the SSRF guard and analyse it."""
    try:
        final_url, html = safe_get(url)
    except UnsafeTarget as exc:
        return [Finding("blocked_target", 0, f"Page not fetched: {exc}")]
    except requests.RequestException as exc:
        return [Finding("unreachable", 5, f"Page could not be fetched ({type(exc).__name__})")]
    findings = analyze_html(html, final_url)
    if split_url(final_url)[1] != split_url(url)[1]:
        findings.append(Finding("redirects_offsite", 10, f"Redirects to a different site: {split_url(final_url)[1]}"))
    return findings
