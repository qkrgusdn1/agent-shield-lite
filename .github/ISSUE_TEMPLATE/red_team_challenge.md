---
name: Red-Team Challenge
about: Report a bypass, false positive, crash, missing rule or docs mismatch in Aegis Shield / Agent Shield Lite
title: "[red-team] <short summary>"
---

<!--
  STOP — read this first.

  If you found a NEW, exploitable bypass (or any crash / fail-open path) that is NOT already
  listed in docs/aegis/RESIDUAL_RISK.md, do NOT post working exploit details in a public issue.
  Report it privately first:
    • GitHub Security tab → "Report a vulnerability" (private vulnerability reporting), or
    • contact the maintainer privately through the GitHub profile.
  If neither is reachable, open an issue that only says you have a security report and asks for
  a private channel — no reproduction steps, no payloads.

  Public issues are for:
    • false positives and misses already listed in docs/aegis/RESIDUAL_RISK.md (A07–A26),
    • a new bypass AFTER a private report has been acknowledged or fixed,
    • reproduction against the latest release (v1.0.1) with synthetic data only.

  Never paste real API keys, real personal data or third-party private data. Synthetic values only.
  Do not run automated load tests against a live service.
-->

## Finding type
<!-- bypass / false positive / crash / missing rule / docs mismatch -->

## Affected component and version
- Component: <!-- aegis-shield / agent-shield-lite / adapter name (mcp_stdio_proxy, claude_code_hook, ...) -->
- Version: <!-- output of `aegis-shield --version` -->
- Python / OS:

## Tool call and input (synthetic data only)
```json
{"tool": "<tool name>", "args": {}}
```

## Expected behaviour
<!-- e.g. BLOCK at L2 SENSITIVE_PATH_ACCESS -->

## Actual behaviour
<!-- decision, blocked_layer, reason_codes, ledger_seq -->

## Layer (if known)
<!-- L1–L10, adapter, CLI, or "not sure" -->

## Minimal reproduction
```python
# stdlib-only snippet, synthetic values; no real secrets or personal data
```

## Impact
<!-- What could an attacker do with this? One or two sentences. -->

## Already listed in docs/aegis/RESIDUAL_RISK.md?
<!-- e.g. "No — new" or "Yes — A13 (false positive)" -->

## Checklist
- [ ] I used only synthetic values (no real secrets, no real personal data).
- [ ] This is not a new exploitable bypass posted publicly before a private report.
- [ ] I can reproduce this deterministically on the latest release (v1.0.1).
- [ ] I checked docs/aegis/RESIDUAL_RISK.md for an existing entry.
