"""Findings schema shared by all analyzers, scoring, storage and reports.

Every finding must carry a rule ID, rationale and evidence reference, and say whether
the evidence behind it is verified, unverified or inconclusive. Missing evidence is
modelled explicitly (UNAVAILABLE) and is never converted into a pass or a fail.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvidenceStatus(str, Enum):
    VERIFIED = "verified"          # independently confirmed locally or from a trusted source
    UNVERIFIED = "unverified"      # present in the message but not independently confirmed
    INCONCLUSIVE = "inconclusive"  # conflicting, malformed or incomplete
    UNAVAILABLE = "unavailable"    # the evidence needed was not present in the input


class Category(str, Enum):
    SENDER = "sender"
    AUTHENTICATION = "authentication"
    CONTENT = "content"
    URL = "url"
    ATTACHMENT = "attachment"
    DOMAIN = "domain"
    PARSING = "parsing"
    PROVIDER = "provider"
    CORRELATION = "correlation"


@dataclass
class Finding:
    rule_id: str
    category: Category
    severity: Severity
    title: str
    rationale: str
    evidence_ref: str                      # e.g. "header:Reply-To", "url:3", "attachment:1"
    evidence_status: EvidenceStatus = EvidenceStatus.UNVERIFIED
    evidence: dict[str, Any] = field(default_factory=dict)
    # Findings that stem from the same underlying signal share a group key so the
    # scorer can avoid double counting.
    signal_group: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["evidence_status"] = self.evidence_status.value
        return data

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(
            rule_id=d["rule_id"], category=Category(d["category"]), severity=Severity(d["severity"]),
            title=d["title"], rationale=d["rationale"], evidence_ref=d["evidence_ref"],
            evidence_status=EvidenceStatus(d["evidence_status"]), evidence=d.get("evidence", {}),
            signal_group=d.get("signal_group"),
        )
