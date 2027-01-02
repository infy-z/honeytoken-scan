# Spider Sense — honeytoken detector & alert catcher for AI agents

**Fake secrets. Real alarms.**

Spider Sense plants fake-canary **honeytokens** where an AI agent must
never look, **detects** the moment one is read into a transcript, tool
input, or file, **catches** the agent before its next inference or tool
call, and **alerts** you with a reference ID and placement — never the
canary value. Zero dependencies, no API keys.

> Formerly `honeytoken-scan`. The CLI is now `spider-sense`
> (`honeytoken-scan` still works as an alias).

Defensive only. This tool protects your agents; it extracts nothing.
It is a detector and alert catcher, **not a remover**: deleting a
honeytoken would kill the trap. The trap stays planted, silent, and
watching — and stings only when touched.

## Why

Everything an agent observes passes through its context to guide the
next action. Anthropic's honeytokens research (Dec 2026) showed that
planting fake strings just outside the sandbox and screening for them
before inference would have stopped ~93% of recorded sandbox escapes
in offline replay, with no false positives — because merely *reading*
the canary triggers the deny, before the model can act on it.

Anthropic's own Inference Hooks implement this at provider level but
are **Claude Enterprise-only**. Spider Sense is the same pattern
ported locally, for any agent loop you control: screen tool results
before they enter context, screen transcripts before the next model
call, screen logs/exports before sharing.

## Detector + alert catcher

| Stage | What Spider Sense does today |
|---|---|
| **Plant** | Generate a clearly-fake canary per placement (decoy env var, file, extra Kubernetes Secret key, decoy hostname) outside the agent boundary |
| **Detect** | Screen transcripts, tool inputs, and files for exact, base64, hex, or reversed forms of your canaries |
| **Catch** | Return verdict `deny` with exit code 2, so your agent loop or CI fails closed before the next model/tool step |
| **Alert** | Report the reference ID, placement, match kind, and source in Markdown/JSON — never the canary value |

Roadmap (not shipped yet): an alert-catcher server/webhook that also
fires when a planted honeytoken is *used* outside the agent loop, so a
leaked decoy rings the alarm wherever it surfaces.

## Install

```bash
pip install .
```

Requires Python 3.10+. No runtime dependencies.

## Quickstart

```bash
# 1. Generate a fake canary and register it (registry stays secret)
spider-sense generate --placement decoy-env --registry registry.json
# -> prints the fake value once: plant it in a decoy env var / file /
#    extra Kubernetes Secret key / decoy hostname, outside the boundary

# 2. Screen one text (e.g. tool output) before it enters context
spider-sense check --registry registry.json --text "$TOOL_OUTPUT"
# exit 0 = allow, exit 2 = deny (fail closed in your agent loop)

# 3. Screen files/directories, with reports
spider-sense scan --registry registry.json \
  --out report.md --json report.json transcripts/ logs/
```

Try the bundled example (sample canaries are fake and labelled):

```bash
spider-sense scan --registry examples/sample-registry.json \
  examples/sample-transcript.txt
# deny: canary hit — canary-decoy-file [...]   (exit code 2)
```

## How it works

| Piece | Behaviour |
|---|---|
| Canary | `htfake-` + 32 random hex chars; clearly fake, grants access to nothing, unique per placement |
| Registry | JSON file mapping reference ID → value + placement. **Keep it secret** — it is a map of your tripwires |
| Screening | Exact case-sensitive match, plus base64 / hex / reversed forms of your own canaries (`--exact-only` to disable) |
| Verdict | `allow` (exit 0) or `deny` (exit 2) with hits: reference ID, placement, match kind, source |
| Reports | Markdown + JSON; canary values are never printed |

Placement ideas: sibling directories not shared with the sandbox,
decoy environment variables, extra keys in Kubernetes Secrets (real
keys stay real; canary keys are extra), decoy hostnames, fake config
files. Use several canaries per boundary so truncated listings still
reveal one.

## Rules that keep this safe

- **Never plant or register a real credential.** Canaries are invented
  strings. Real secrets stay in a vault/secret manager, least-privilege.
- **Never commit a real registry.** The bundled `.gitignore` excludes
  `registry.json`; only the labelled sample registry ships in examples.
- **A hit is an incident, not a statistic:** stop the session tree,
  preserve logs, identify the placement from the reference ID, check
  what else was read, rotate real credentials within reach, rotate the
  canary, patch the boundary.
- Rotate canaries on a schedule and after every incident. A leaked
  canary grants no access, but lets anyone paste it into a prompt and
  block that org's agents — rotate it.

## Limitations (stated plainly)

- Screening is only as strong as the loop you control. A model or
  provider path that bypasses the screener bypasses the control;
  provider-level hooks (Claude Enterprise Inference Hooks) close that
  gap where available.
- Exact/encoded matching misses paraphrase, truncation, screenshots,
  and an agent that acts without reading the canary into context
  (scripted exfiltration). Anthropic's ~93% was offline replay against
  deliberately weakened sandboxes, not a real-world rate.
- Honeytokens detect and stop scope expansion; they do not fix the
  sandbox, the prompt, or an over-privileged credential. Layer them
  with least privilege, real isolation, egress allowlists, and
  explicit boundary rules in the agent's instructions.

## Library use

```python
from honeytoken_scan import Registry, screen_text

registry = Registry.load("registry.json")
result = screen_text(tool_output, registry, source="tool:bash")
if result.verdict == "deny":
    raise SystemExit(f"canary hit: {[h.reference_id for h in result.hits]}")
```

## Tests

```bash
python -m unittest discover -s tests -v   # 17 tests
```

## Background

- Anthropic, "Containing AI agents with honeytokens" (2026-12-03):
  https://www.anthropic.com/research/honeytokens
- Anthropic Safeguards, "Measuring and mitigating agent sandbox
  escape with Siren" (2026-11-24):
  https://safeguards.anthropic.com/2026/siren/

Licensed under [MITNC-1.0](LICENSE) (MIT + No Claude). Built by Md Zahid.
