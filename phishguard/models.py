from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    """One piece of evidence. Positive scores raise risk, negative scores lower it."""

    check: str
    score: int
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Verdict:
    url: str
    verdict: str  # safe | suspicious | dangerous
    risk_score: int  # 0-100
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    mode: str = "rules"

    @property
    def safe(self) -> bool:
        """The browser extension only blocks 'dangerous'; 'suspicious' warns."""
        return self.verdict != "dangerous"

    def to_dict(self) -> dict:
        return {"url": self.url, "safe": self.safe, "verdict": self.verdict, "risk_score": self.risk_score,
                "summary": self.summary, "mode": self.mode, "findings": [f.to_dict() for f in self.findings]}


def verdict_from_score(score: int) -> str:
    return "dangerous" if score >= 60 else "suspicious" if score >= 25 else "safe"
