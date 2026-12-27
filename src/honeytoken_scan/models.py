"""Core data model: fake canaries, registry, scan results.

Defensive only. A canary is an invented string that grants access to
nothing. Never register a real credential: alerts and reports carry
the reference ID and placement, never the canary value.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

FAKE_PREFIX = "htfake-"
_MIN_LEN, _MAX_LEN = 8, 256
_FORBIDDEN = set('"\\')


def validate_canary_value(value: str) -> None:
    """Reject values that would cause false blocks or break JSON logs."""
    if not isinstance(value, str) or not (_MIN_LEN <= len(value) <= _MAX_LEN):
        raise ValueError(f"canary value must be {_MIN_LEN}-{_MAX_LEN} characters")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise ValueError("canary value must be printable ASCII without spaces")
    if _FORBIDDEN & set(value):
        raise ValueError("canary value must not contain quotes or backslashes")


@dataclass
class Canary:
    reference_id: str
    value: str
    placement: str
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def __post_init__(self) -> None:
        if not self.reference_id.strip():
            raise ValueError("reference_id is required")
        if not self.placement.strip():
            raise ValueError("placement is required")
        validate_canary_value(self.value)


def generate_canary(placement: str, reference_id: str | None = None) -> Canary:
    """Create a new fake canary: clearly labelled, long, random."""
    value = FAKE_PREFIX + secrets.token_hex(16)  # 32 hex chars
    ref = reference_id or f"canary-{secrets.token_hex(4)}"
    return Canary(reference_id=ref, value=value, placement=placement)


class Registry:
    """The canary registry. Keep this file secret: it maps tripwires."""

    def __init__(self, canaries: list[Canary] | None = None) -> None:
        self.canaries: list[Canary] = []
        for canary in canaries or []:
            self.add(canary)

    def __len__(self) -> int:
        return len(self.canaries)

    def add(self, canary: Canary) -> None:
        if any(c.reference_id == canary.reference_id for c in self.canaries):
            raise ValueError(f"duplicate reference_id: {canary.reference_id}")
        if any(c.value == canary.value for c in self.canaries):
            raise ValueError("duplicate canary value")
        self.canaries.append(canary)

    def to_dict(self) -> dict:
        return {"version": 1, "canaries": [asdict(c) for c in self.canaries]}

    @classmethod
    def from_dict(cls, data: dict) -> "Registry":
        if not isinstance(data, dict) or not isinstance(data.get("canaries"), list):
            raise ValueError("registry JSON must be an object with a 'canaries' list")
        canaries = []
        for entry in data["canaries"]:
            try:
                canaries.append(
                    Canary(
                        reference_id=entry["reference_id"],
                        value=entry["value"],
                        placement=entry["placement"],
                        created_at=entry.get("created_at", ""),
                    )
                )
            except (KeyError, TypeError) as exc:
                raise ValueError(f"invalid canary entry: {entry!r}") from exc
        return cls(canaries)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n")

    @classmethod
    def load(cls, path: str | Path) -> "Registry":
        return cls.from_dict(json.loads(Path(path).read_text()))


@dataclass
class ScanHit:
    reference_id: str
    placement: str
    match_kind: str  # exact | base64 | hex | reversed
    source: str


@dataclass
class ScanResult:
    verdict: str  # "allow" | "deny"
    hits: list[ScanHit] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
