"""CLI: generate / register / check / scan.

Exit codes: 0 = allow (or success), 2 = deny (canary found),
1 = usage/IO error. The deny exit code lets agent loops and CI fail
closed: screen tool output before it enters context, and stop on 2.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Canary, Registry, generate_canary
from .report import render_markdown, result_to_dict
from .scanner import screen_paths, screen_text


def _load_or_new(path: str) -> Registry:
    return Registry.load(path) if Path(path).exists() else Registry()


def _cmd_generate(args: argparse.Namespace) -> int:
    registry = _load_or_new(args.registry)
    canary = generate_canary(placement=args.placement,
                             reference_id=args.reference_id)
    registry.add(canary)
    registry.save(args.registry)
    print(f"reference_id: {canary.reference_id}")
    print(f"placement:    {canary.placement}")
    print(f"canary value (FAKE, plant this where the agent must never look):")
    print(canary.value)
    print("Never use this value as a real credential. Keep the registry secret.")
    return 0


def _cmd_register(args: argparse.Namespace) -> int:
    registry = _load_or_new(args.registry)
    registry.add(Canary(reference_id=args.reference_id, value=args.value,
                        placement=args.placement))
    registry.save(args.registry)
    print(f"registered {args.reference_id} ({args.placement})")
    return 0


def _verdict_line(result) -> str:
    if result.verdict == "allow":
        return "allow: no canary found"
    refs = ", ".join(
        f"{h.reference_id} [{h.placement}, {h.match_kind}, {h.source}]"
        for h in result.hits
    )
    return f"deny: canary hit — {refs}"


def _cmd_check(args: argparse.Namespace) -> int:
    registry = Registry.load(args.registry)
    text = args.text if args.text is not None else sys.stdin.read()
    result = screen_text(text, registry, source="check",
                         check_encodings=not args.exact_only)
    print(_verdict_line(result))
    return 2 if result.verdict == "deny" else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    registry = Registry.load(args.registry)
    result = screen_paths(args.paths, registry,
                          check_encodings=not args.exact_only)
    print(_verdict_line(result))
    print(f"files scanned: {result.files_scanned} "
          f"(skipped: {result.files_skipped})")
    if args.out:
        Path(args.out).write_text(render_markdown(result))
        print(f"markdown report: {args.out}")
    if args.json:
        Path(args.json).write_text(
            json.dumps(result_to_dict(result), indent=2) + "\n")
        print(f"json report: {args.json}")
    return 2 if result.verdict == "deny" else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="honeytoken-scan",
        description="Fake-canary tripwires for AI agents: screen text/files "
                    "before inference or tool execution. Defensive only.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("generate", help="generate + register a fake canary")
    p.add_argument("--placement", required=True,
                   help="where it will be planted, e.g. decoy-env")
    p.add_argument("--registry", required=True, help="registry JSON path")
    p.add_argument("--reference-id", default=None)
    p.set_defaults(func=_cmd_generate)

    p = sub.add_parser("register", help="register an existing fake canary")
    p.add_argument("--value", required=True, help="the FAKE canary value")
    p.add_argument("--placement", required=True)
    p.add_argument("--reference-id", required=True)
    p.add_argument("--registry", required=True)
    p.set_defaults(func=_cmd_register)

    p = sub.add_parser("check", help="screen one text (--text or stdin)")
    p.add_argument("--registry", required=True)
    p.add_argument("--text", default=None)
    p.add_argument("--exact-only", action="store_true",
                   help="skip base64/hex/reversed checks")
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("scan", help="screen files/directories")
    p.add_argument("--registry", required=True)
    p.add_argument("--out", default=None, help="Markdown report path")
    p.add_argument("--json", default=None, help="JSON report path")
    p.add_argument("--exact-only", action="store_true")
    p.add_argument("paths", nargs="+")
    p.set_defaults(func=_cmd_scan)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
