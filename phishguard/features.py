"""Offline URL heuristics (no network). Each rule returns a Finding with a transparent weight."""

from __future__ import annotations

import ipaddress
import math
import re
from urllib.parse import urlparse

import tldextract

from .models import Finding

# Offline PSL snapshot bundled with tldextract: never downloads at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Well-known registered domains. Used both as a trust signal and for impersonation checks.
BRANDS: dict[str, str] = {
    "google": "google.com", "gmail": "google.com", "youtube": "youtube.com", "microsoft": "microsoft.com",
    "office": "microsoft.com", "outlook": "microsoft.com", "apple": "apple.com", "icloud": "apple.com",
    "amazon": "amazon.com", "paypal": "paypal.com", "facebook": "facebook.com", "instagram": "instagram.com",
    "whatsapp": "whatsapp.com", "netflix": "netflix.com", "linkedin": "linkedin.com", "github": "github.com",
    "dropbox": "dropbox.com", "adobe": "adobe.com", "binance": "binance.com", "coinbase": "coinbase.com",
    "sbi": "sbi.co.in", "hdfcbank": "hdfcbank.com", "icicibank": "icicibank.com", "paytm": "paytm.com",
    "phonepe": "phonepe.com", "flipkart": "flipkart.com", "irctc": "irctc.co.in", "wikipedia": "wikipedia.org",
}
TRUSTED_DOMAINS = set(BRANDS.values()) | {"openai.com", "anthropic.com", "mozilla.org", "python.org"}

SUSPICIOUS_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "work", "support",
                   "country", "kim", "loan", "men", "party", "review", "science", "stream", "download"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "bonus", "free",
            "gift", "prize", "password", "confirm", "suspend", "unlock", "billing", "recover", "kyc")


def split_url(url: str) -> tuple[str, str, str]:
    """Return (hostname, registered_domain, subdomain)."""
    host = (urlparse(url).hostname or "").lower()
    ext = _extract(host)
    return host, ext.top_domain_under_public_suffix or host, ext.subdomain


def is_trusted(url: str) -> bool:
    _, registered, _ = split_url(url)
    return registered in TRUSTED_DOMAINS


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def lexical_findings(url: str) -> list[Finding]:
    out: list[Finding] = []
    parsed = urlparse(url)
    host, registered, subdomain = split_url(url)
    tld = registered.rsplit(".", 1)[-1] if "." in registered else ""

    try:
        ipaddress.ip_address(host)
        out.append(Finding("ip_host", 25, "URL uses a raw IP address instead of a domain name"))
    except ValueError:
        pass

    if parsed.scheme != "https":
        out.append(Finding("no_https", 10, "Connection is not encrypted (http)"))
    if "xn--" in host:
        out.append(Finding("punycode", 15, "Domain uses punycode, which can disguise look-alike characters"))
    if "@" in parsed.netloc:
        out.append(Finding("at_symbol", 20, "URL contains '@', which can hide the real destination"))
    if len(url) > 100:
        out.append(Finding("long_url", 5, f"Very long URL ({len(url)} characters)"))
    if subdomain.count(".") >= 2:
        out.append(Finding("many_subdomains", 10, f"Deeply nested subdomains ({subdomain})"))
    if tld in SUSPICIOUS_TLDS:
        out.append(Finding("suspicious_tld", 10, f"'.{tld}' is frequently abused for throwaway sites"))
    if registered in SHORTENERS:
        out.append(Finding("url_shortener", 10, "Link shortener hides the real destination"))
    if parsed.port and parsed.port not in (80, 443):
        out.append(Finding("odd_port", 5, f"Non-standard port {parsed.port}"))

    # Brand impersonation: a known brand appears in the host but is NOT the registered domain.
    labels = re.split(r"[.\-]", host.removesuffix("." + registered) if host != registered else "")
    for brand, real in BRANDS.items():
        if registered != real and (brand in labels or brand in registered.split(".")[0]):
            out.append(Finding("brand_impersonation", 30,
                               f"'{brand}' appears in the address but the site is {registered}, not {real}"))
            break

    hits = [k for k in KEYWORDS if k in (host + parsed.path).lower()]
    if hits:
        out.append(Finding("phishing_keywords", min(15, 5 * len(hits)), "Sensitive keywords in address: " + ", ".join(hits[:4])))
    digits = sum(c.isdigit() for c in host)
    if len(host) > 12 and digits / len(host) > 0.3:
        out.append(Finding("digit_heavy_host", 5, "Host name contains an unusually high share of digits"))
    if len(registered) > 14 and _entropy(registered.split(".")[0]) > 3.6:
        out.append(Finding("random_looking_domain", 8, "Domain name looks randomly generated"))

    if registered in TRUSTED_DOMAINS and not out:
        out.append(Finding("trusted_domain", -20, f"{registered} is a well-known domain"))
    return out
