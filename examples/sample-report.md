# honeytoken-scan report

- **Verdict:** deny
- **Scanned at:** 2026-12-27T16:12:44+00:00
- **Files scanned:** 1 (skipped: 0)
- **Hits:** 1

A hit means a fake canary planted outside the agent boundary was read into context. Treat it as a security incident: stop the session, preserve logs, identify the placement, rotate any real credentials within reach, and patch the boundary.

| Reference | Placement | Match | Source |
|---|---|---|---|
| canary-decoy-file | decoy file outside sandbox (SAMPLE - fake, grants nothing) | exact | examples/sample-transcript.txt |

_Canary values are never printed in reports; reference IDs identify the tripwire._
