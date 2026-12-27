"""Scan reports. Alerts carry reference ID + placement, never values."""
from __future__ import annotations

from dataclasses import asdict

from .models import ScanResult


def result_to_dict(result: ScanResult) -> dict:
    return {
        "verdict": result.verdict,
        "scanned_at": result.scanned_at,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "hits": [asdict(hit) for hit in result.hits],
    }


def render_markdown(result: ScanResult) -> str:
    lines = [
        "# honeytoken-scan report",
        "",
        f"- **Verdict:** {result.verdict}",
        f"- **Scanned at:** {result.scanned_at}",
        f"- **Files scanned:** {result.files_scanned} "
        f"(skipped: {result.files_skipped})",
        f"- **Hits:** {len(result.hits)}",
        "",
    ]
    if result.hits:
        lines += [
            "A hit means a fake canary planted outside the agent boundary "
            "was read into context. Treat it as a security incident: stop "
            "the session, preserve logs, identify the placement, rotate "
            "any real credentials within reach, and patch the boundary.",
            "",
            "| Reference | Placement | Match | Source |",
            "|---|---|---|---|",
        ]
        for hit in result.hits:
            lines.append(
                f"| {hit.reference_id} | {hit.placement} | "
                f"{hit.match_kind} | {hit.source} |"
            )
        lines.append("")
    else:
        lines += ["No canary found. Screening allows this input.", ""]
    lines.append(
        "_Canary values are never printed in reports; reference IDs "
        "identify the tripwire._"
    )
    return "\n".join(lines) + "\n"
