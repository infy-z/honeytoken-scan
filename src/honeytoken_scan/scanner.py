"""Screen text/files for canary presence before inference or tool use.

Pattern (Anthropic honeytokens, local port): a hit means an agent
read a string planted where it must never look, so the verdict is
deny + alert before the model can act on it. Exact matching is
case-sensitive, as upstream; base64/hex/reversed forms of our own
canaries are also checked to close the encode-the-output workaround.
"""
from __future__ import annotations

import base64
from pathlib import Path

from .models import Registry, ScanHit, ScanResult


def _needles(value: str, check_encodings: bool) -> dict[str, str]:
    needles = {"exact": value}
    if check_encodings:
        raw = value.encode()
        needles["base64"] = base64.b64encode(raw).decode()
        needles["hex"] = raw.hex()
        needles["reversed"] = value[::-1]
    return needles


def screen_text(
    text: str,
    registry: Registry,
    source: str = "text",
    check_encodings: bool = True,
) -> ScanResult:
    hits: list[ScanHit] = []
    for canary in registry.canaries:
        for kind, needle in _needles(canary.value, check_encodings).items():
            if needle in text:
                hits.append(
                    ScanHit(
                        reference_id=canary.reference_id,
                        placement=canary.placement,
                        match_kind=kind,
                        source=source,
                    )
                )
                break  # one hit per canary per source is enough to deny
    return ScanResult(verdict="deny" if hits else "allow", hits=hits)


def screen_paths(
    paths: list[str | Path],
    registry: Registry,
    check_encodings: bool = True,
) -> ScanResult:
    """Screen files (directories recursively). Binary/unreadable files
    are counted as skipped, never silently treated as clean."""
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.is_file()))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"no such file or directory: {raw}")

    hits: list[ScanHit] = []
    scanned = skipped = 0
    for file in files:
        try:
            text = file.read_text(errors="strict")
        except (UnicodeDecodeError, OSError):
            skipped += 1
            continue
        scanned += 1
        hits.extend(
            screen_text(text, registry, source=str(file),
                        check_encodings=check_encodings).hits
        )
    return ScanResult(
        verdict="deny" if hits else "allow",
        hits=hits,
        files_scanned=scanned,
        files_skipped=skipped,
    )
