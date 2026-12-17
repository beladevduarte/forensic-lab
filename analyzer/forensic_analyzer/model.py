from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(slots=True)
class Event:
    ref: str  # arquivo:linha, aponta a prova original
    timestamp: datetime
    source: str
    kind: str
    message: str
    host: str = ""
    user: str = ""
    ip: str = ""
    raw: str = ""
    fields: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ref": self.ref,
            "timestamp": iso(self.timestamp),
            "source": self.source,
            "kind": self.kind,
            "host": self.host,
            "user": self.user,
            "ip": self.ip,
            "message": self.message,
            "raw": self.raw,
        }


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    technique: str
    summary: str
    events: list[Event]

    @property
    def first_seen(self) -> datetime:
        return min(e.timestamp for e in self.events)

    @property
    def last_seen(self) -> datetime:
        return max(e.timestamp for e in self.events)

    def to_dict(self) -> dict:
        return {
            "ruleId": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "technique": self.technique,
            "summary": self.summary,
            "firstSeen": iso(self.first_seen),
            "lastSeen": iso(self.last_seen),
            "eventRefs": [e.ref for e in self.events],
        }


def iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")
