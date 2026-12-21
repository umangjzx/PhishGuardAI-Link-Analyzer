"""Deterministic analysis engine: runs the checks and turns evidence into a verdict."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from . import features, intel
from .models import Finding, Verdict, verdict_from_score
from .net import UnsafeTarget, assert_public_url

# Hard verdict overrides: confirmed-bad evidence always means "dangerous".
CONFIRMED_BAD = {"openphish_listed", "safe_browsing_flagged", "urlhaus_listed"}


def normalize_url(raw: str) -> str:
    """Accept 'example.com/path' as well as full URLs; reject anything that is not http(s)."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("URL is empty or too long")
    if "://" not in raw:
        # 'javascript:...', 'data:...', 'mailto:...' are schemes, not hosts; 'example.com:8080' is a host.
        if re.match(r"^[a-z][a-z0-9+.\-]*:(?!\d+(/|$))", raw, re.I):
            raise ValueError("only http and https URLs can be analyzed")
        raw = "http://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("only http and https URLs can be analyzed")
    return raw


# Tools the investigator (rules or LLM) can call. Each takes a URL and returns Findings.
def tool_lexical(url: str) -> list[Finding]:
    return features.lexical_findings(url)


def tool_reputation(url: str) -> list[Finding]:
    _, registered, _ = features.split_url(url)
    return intel.openphish(url) + intel.google_safe_browsing(url) + intel.urlhaus(url) + intel.virustotal(registered)


def tool_domain_age(url: str) -> list[Finding]:
    return intel.domain_age(features.split_url(url)[1])


def tool_page(url: str) -> list[Finding]:
    return intel.inspect_page(url)


TOOLS = {"lexical_analysis": tool_lexical, "check_reputation": tool_reputation,
         "domain_age": tool_domain_age, "inspect_page": tool_page}


def score(findings: list[Finding]) -> Verdict:
    total = max(0, min(100, sum(f.score for f in findings)))
    if any(f.check in CONFIRMED_BAD for f in findings):
        total = max(total, 90)
    return Verdict(url="", verdict=verdict_from_score(total), risk_score=total, findings=findings)


def summarize(v: Verdict) -> str:
    risky = [f for f in sorted(v.findings, key=lambda f: -f.score) if f.score > 0][:3]
    if not risky:
        return "No warning signs found."
    return "; ".join(f.detail for f in risky) + "."


def analyze(raw_url: str, *, fetch_page: bool = True) -> Verdict:
    """Run every check and score the evidence (no LLM). Skips the page fetch for obviously safe/bad cases."""
    url = normalize_url(raw_url)
    findings = tool_lexical(url) + tool_reputation(url)
    interim = score(findings)
    confirmed = interim.risk_score >= 90
    if not confirmed:
        findings += tool_domain_age(url)
        trusted = any(f.check == "trusted_domain" for f in findings)
        if fetch_page and not trusted:
            try:
                assert_public_url(url)
                findings += tool_page(url)
            except UnsafeTarget as exc:
                findings.append(Finding("blocked_target", 0, f"Not fetched: {exc}"))
    verdict = score(findings)
    verdict.url = url
    verdict.summary = summarize(verdict)
    return verdict
