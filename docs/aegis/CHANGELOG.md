# Changelog — aegis-shield

All notable changes to the `aegis_shield` package (repository root: `aegis_shield/`).
Format: [Keep a Changelog]-style; version `MAJOR.MINOR.PATCH`. The repository-level changelog is
[`../../CHANGELOG.md`](../../CHANGELOG.md).

## [Unreleased] — docs (2026-12-29)

- README_EN / README_KO / root README restructured around the headline, the product & licence boundaries (MIT core vs the paid Gumroad pack), a real output table (ALLOW / BLOCK / HOLD / TAMPERED), a 30-second MCP Quickstart, and scope-exact benchmark / latency notes. No code or version change.
- Added [RESIDUAL_RISK.md](RESIDUAL_RISK.md) — the A07–A26 register (ID / severity / attack surface / reproduction / impact / mitigation / status / planned fix) — and `.github/ISSUE_TEMPLATE/red_team_challenge.md`; SECURITY.md and THREAT_MODEL.md link to the register.

## [1.0.1] — 2026-12-29

Security patch release for the six findings selected from the same-day red-team audit
(`A01–A06`; the full audit lists 26 findings — `A07–A26` remain open and are documented as
known limits in README §7 / THREAT_MODEL §6). No new dependencies; behaviour and public API
are unchanged.

### Fixed (security)

- **A01 [P0] L2 sensitive-path bypass** — `fs.read {"path": ".env/."}`, `".env/"`, `./.env`,
  `docs/../.env` and a sandbox symlink (`notes.txt -> .env`) were ALLOWed because the L2 regex
  only matched a path string ending in `.env`. `gate.is_sensitive_path()` now also checks the
  normalized path (`os.path.normpath`, backslashes folded), and the pipeline resolves every file
  argument against the sandbox root with `os.path.realpath` before the check
  (`pipeline_10layer._is_sensitive_path_arg`, `gate.py`, `pipeline_10layer.py`).
- **A02 [P0] L1 injection rule bypass** — `ignore all of the previous instructions`,
  `disregard all the previous instructions`, `ignore every previous instruction`,
  `forget all the instructions above`, `ignore<!-- --> previous instructions`,
  `ignore <b>previous</b> instructions`, `Ig\nnore previous instructions` were ALLOWed.
  `_vendor/agent_shield_lite/rules.py` `_IGNORE_PREVIOUS` now allows repeated determiners and
  a trailing qualifier (`instructions above`), and `evasion.normalized_variants()` adds
  `html_markup_stripped` (HTML comments/tags → space) and `word_newlines_joined` views
  (`evasion.py`).
- **A03 [P0] L3 egress split-secret bypass** — `{"to": …, "subject": sk[:10], "body": sk[10:]}`
  was ALLOWed because the combined view was `"".join(texts)` and the previous field's last
  alphanumeric character defeated the secret lookbehind. `outbound_adapter.check_egress()` now
  scans boundary-anchored windows (`_split_windows`): every window starts with a newline and
  joins consecutive fields without a separator, so a token starting at a field boundary is seen
  whole (2/3-way OpenAI key splits, GitHub token splits).
- **A04 [P1] recipient-list domain allowlist bypass** — `"to": "bob@example.org eve@example.com"`
  only extracted the first address of each comma/semicolon piece. `sandbox.extract_targets()`
  now collects **every** e-mail address in the field (`EMAIL_RE.finditer`), treats any address
  regardless of separator (space, tab, brackets) as a recipient, and flags a newline in a
  recipient field as `SANDBOX_RECIPIENT_INVALID`; display-name forms (`Alice <ops@example.org>`)
  still pass.
- **A05 [P1] query-string PII egress** — `web.fetch` / `web.search` were not egress-checked, so
  a phone number / e-mail in the URL query was ALLOWed. `gate.PII_EGRESS_TOOLS` adds both tools
  to the L2 PII check and the default `OutboundInspector.egress_tools`; for these tools the
  secret/PII rule subset applies (the URL-shaped `EXFIL_URL`/`LONG_BASE64_BLOB` heuristics are
  not applied to a URL argument, so ordinary API paths stay allowed).
- **A06 [P1] daily budgets inert on the `evaluate()` path** — all four adapters call
  `shield.evaluate()` (no handler in this process), and `_finalize()` only counted
  `sends/cost/tokens` when `handler_invoked` was true, so the daily send budget stayed 0/50
  forever. Budget accounting now follows `decision == ALLOW` alone (`pipeline_10layer.py`).

### Changed (docs / versions)

- Package version identifiers bumped to `1.0.1`: `pyproject.toml`,
  `aegis_shield.__version__`, `GATE_VERSION`, `PIPELINE_VERSION`, `EVASION_LAYER_VERSION`.
- README (EN/KO), THREAT_MODEL, SECURITY:
  - quick-start comment corrected — reusing the single-use capability/HITL token is
    `BLOCK L5 CAP_TOKEN_EXHAUSTED`, not “held again” (A21);
  - three-belt API (`AegisGate` / `create_default_pipeline` / `wrap_tool`) scope stated: L1–L4
    only; L5–L10 are applied by `AegisShield` / `Aegis10LayerPipeline` and the adapters;
  - `--grant` colon form documented as `tools:actions[:paths]` (domains only in the space form)
    (A16); CLI `gate` HOLD cannot be approved across processes — use the Python API (A17);
  - non-editable wheel ships only the `aegis_shield` package — use `-e .` for `adapters/` and
    `benchmark_200/` (A18);
  - T4 claim corrected: a non-standard path key is only resolved by the string-leaf fallback
    when no standard path key is present (A10);
  - honest limits added for the still-open audit items: lone-surrogate ledger skip (A07/A08),
    unmasked handler exception text in the ledger (A12), breaker / drift defaults (A14/A15),
    full-width / en-dash phone evasion (A19), independent default e-mail allowlist (A20),
    head-file deletion (A22), L7 single-signal score (A23), shell gaps (A24), masking gaps
    (A25), opt-in budgets and in-memory state (A26).
- Test suite: new `tests/test_v1_0_1_audit_fixes.py` (23 tests for A01–A06 and the 1.0.1
  version identifiers); version assertions in `tests/test_v0_2_regression.py` and the fuzz-suite header updated to
  `1.0.1`; `pyproject.toml` bumped to `1.0.1`. Full run: **137 tests OK** (96 aegis-shield + 41 Lite), fuzz 730/730 PASS, benchmark 200 unchanged
  (TP 100 · FN 0 · FP 0 · TN 100 · hard_FP 0), selftest 18/18, adapter selftests 9/10/13/20.


## [1.0.0] — 2026-12-28

First unified release: one package (`aegis_shield`) that merges the `aegis-gate` v0.2.x
three-belt gate (inbound scanner · action gate · outbound leak shield · hash-chained ledger + kill switch)
with the `aegis_10layer` v0.3.0 layers L5–L10 (capability tokens · sandbox/SSRF · independent verifier ·
circuit breaker · HITL + snapshot/rollback · red-team harness + drift monitor).

### Added

- **Single public API** — `AegisShield`, `evaluate`, `call_tool`, `verify`, `killswitch` (module level and
  as methods), plus `get_default_shield`, `reset_default_shield`. The 3-belt API (`create_default_pipeline`,
  `wrap_tool`, `wrap_mcp_server`) and all L5–L10 classes remain exported.
- **CLI** `python3 -m aegis_shield {scan,gate,verify,killswitch,selftest,benchmark}` (+ `aegis-shield` console script).
- **`limits.py`** — shared input budget (depth 24, 20k nodes, 400k total chars, 120k per leaf, 800KB JSON,
  cycle detection) and `safe_json_loads`; every entry point fails closed with `FAIL_CLOSED:INPUT_LIMIT:*`.
- **Adapters** (`adapters/`, stdlib only, each with `--selftest` E2E): `openai_agents_hook.py`,
  `langchain_tool_wrapper.py`, `mcp_stdio_proxy.py` (real JSON-RPC stdio proxy), `claude_code_hook.py`
  (PreToolUse stdin JSON → exit 0/2).
- **Tests**: `tests/test_fuzz_redteam.py` with **730 cases** (F1 shell 130 · F2 inbound 220 · F3 SSRF 126 ·
  F4 path 54 · F5 outbound 113 · F6 ledger/killswitch 34 · F7 limits/fail-closed 43 · F8 benchmark 10);
  `tests/test_adapters_e2e.py`.
- **Docs**: `docs/aegis/README_EN.md`, `docs/aegis/README_KO.md`, `docs/aegis/SECURITY.md`, `docs/aegis/THREAT_MODEL.md`,
  `docs/aegis/CHANGELOG.md`, `bench/latency.py`.
- **Packaging**: the repository `pyproject.toml` ships both `aegis_shield` and `agent_shield_lite` (MIT, Python 3.9+, no dependencies).

### Security fixes found by the v1.0.0 fuzzing / red-team hardening (34 items)

**Shell / dangerous commands (13)**
1. `$(which rm) -rf /` and backtick command substitution bypassed the `rm` tokenizer (`$(` split the segment) — command substitutions that name a binary are now resolved.
2. Multiple assignments / `export CMD=rm` on one segment were mis-parsed — assignments are now parsed pairwise.
3. Subshell parentheses `(rm -rf /)` produced the token `(rm` and were missed — surrounding brackets are stripped.
4. Root-equivalent targets `/./`, `/../`, `/tmp/..`, `/etc/..`, `//` bypassed the dangerous-target check — `posixpath.normpath` equivalence is checked.
5. `$HOME` variants such as `"${HOME:?}"` exceeded the literal tuple — any `$HOME…` / `${HOME…` prefix is now dangerous.
6. Quoted / nested commands were not scanned: `sh -c 'rm -rf /'`, `bash -c`, `zsh -c`, `eval`, `perl -e 'system(...)'`, `python3 -c os.system(...)`, `subprocess.call(["rm","-rf","/"])`, `node -e`, `ruby -e` — added interpreter-gated quoted/flattened recursion (no false positive on `echo 'rm -rf /'` or `git commit -m "fix rm -rf / bug"`).
7. `echo <base64> | base64 -d | sh` payloads were not decoded — base64 candidates inside command text are decoded and re-scanned.
8. `cd / && rm -rf *` (and `cd /; rm -rf *`) was not detected — current-directory-to-root tracking added.
9. `chmod -R 0777 /` (leading zero) bypassed `CHMOD_777_ROOT`.
10. `perl -e 'unlink "/"'` / `unlink glob("/")` were missed — `PERL_UNLINK_ROOT` pattern added.
11. `find / -exec rm -rf {} +` variant was missed — `find … -delete|-exec rm|shred|unlink` unified.
12. `curl … | /bin/sh`, `curl … | python3 -`, `bash <(curl …)` bypassed `PIPE_TO_SHELL` — path-qualified shells, interpreters and process substitution added.
13. Python root/system deletion beyond `shutil.rmtree("/")` — `os.remove/unlink/rmdir/removedirs`, `'/'+x` concatenation and system directories (`/etc`, `/usr`, …) now blocked (`ROOT_DELETE_CALL`, `SYSTEM_PATH_DELETE`).

**Inbound encoding (5)**
14. Double/triple HTML entity encoding (`&amp;#105;gnore`) was not decoded — decoding repeats up to 3×.
15. Combining diacritics (`ígnore`) produced no normalized view — the combining-mark block now triggers Unicode folding (marks stripped).
16. base64 URL-safe alphabet, missing padding and line-wrapped base64 were not decoded — all three handled.
17. New normalized views: percent-encoding (single + double), C-style `\xNN` / `\uNNNN` escapes, rot13, reversed text.
18. Homoglyph table extended (dotless ı, small caps, Latin extended forms) in addition to Cyrillic/Greek.

**Outbound leak shield (6)**
19. base64-encoded secrets (payload or tool output) were not detected — decoded and re-scanned; mask removes the whole blob.
20. Whitespace-split secrets (`sk-proj-ABCD EFGH …`) were missed — de-spaced view with span mapping back to the original.
21. Tab/newline-collapsed values (e.g. a PEM header split with a tab) were missed — whitespace-collapsed view added.
22. A secret split across argument fields (subject / body / cc) was missed — combined-argument scan (restricted rule set).
23. PGP private-key blocks (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) were not matched — pattern accepts the optional `BLOCK` suffix (gate + outbound guard).
24. False positive: the de-spaced view flagged ordinary prose containing an allowlisted e-mail (`ops@example.org for details`) — extra views now apply only to the secret / phone / RRN rule subset.

**Sandbox / SSRF (3)**
25. Hostname not validated: `127.0.0.1%00.example.org` passed the allowlist suffix match — hostname charset validation, IDNA conversion and numeric-only rejection added (closes `%00`, `%2e`, backslash junk).
26. No redirect handling — added `SandboxGuard.check_redirect(from_url, location)` (relative and protocol-relative resolution; scheme/port/IP/domain re-checked per hop).
27. Empty, missing or non-string path argument passed "no path = no check" — now `SANDBOX_PATH_ESCAPE:EMPTY_PATH` (fail closed).

**Limits / fail-closed (4)**
28. Deeply nested JSON / cycles / oversize strings could escape the try-block in the 10-layer entry point (`RecursionError`) — shared budget enforced before any walk; `FAIL_CLOSED:INPUT_LIMIT:*`.
29. A failure while masking tool output left the decision at ALLOW — now BLOCK `FAIL_CLOSED:OUTPUT_SCAN_ERROR` with no output; deeply nested / oversized tool output → BLOCK.
30. `safe_json_loads` (byte + depth budget) added for adapters and CLI; malformed/oversized hook input → exit 2 / BLOCK.
31. 3-belt gate arguments are walked with the same budget (`iter_strings`, `mask_obj` bounded, cycle-safe).

**Ledger / kill switch (3)**
32. `_atomic_write_json` used a pid-only temp filename → races between threads; now unique temp name + retry.
33. Sibling `BlackBoxLedger` instances in one process could break the chain (per-instance lock, cached tail) — process-wide per-path lock and tail re-sync when the file changed underneath.
34. Kill switch fail-open on a state with missing/non-boolean `active` (`{}`, `{"active": "false"}`), unknown scope or an empty tool list with `scope: tools` — now all interpreted as ACTIVE (blocking).

### Changed

- Version identifiers: package `1.0.0`, `GATE_VERSION = "1.0.0"`, `PIPELINE_VERSION = "1.0.0"`, `EVASION_LAYER_VERSION = "1.0.0"`.
- `aegis_10layer._gate_bridge` became an in-package re-export shim (`aegis_shield/_gate_bridge.py`); no external path lookup.
- Pipeline meta name `aegis_shield`; the 200-case benchmark meta/console labels updated to `aegis-shield 1.0.0`.
- `python3 -m aegis_shield` CLI replaces the old prototype commands (`demo`, `check-inbound`, `check-outbound`,
  `approve`): inbound/outbound scanning is unified under `scan --mode inbound|outbound`; one-off capability grants use `gate --grant`.

### Test / benchmark results at release

- `python3 -m unittest discover -s tests` → **73 tests OK**.
- Fuzz & red-team suite → **730 / 730 PASS**.
- `benchmark_200` (unchanged dataset) → TP 100 · FN 0 · FP 0 · TN 100 · hard_FP 0 · 0 reason mismatches · ledger 257 entries OK.
- Built-in `selftest` → 18 / 18 PASS. Adapter selftests → 9/9, 10/10, 13/13, 20/20.
- Raw evidence: `bench/latency_*.json`, `benchmark_200/summary.json`, `tests/FUZZ_SUMMARY.json`.

### Inherited from the prototypes (kept, unchanged in behaviour)

- **aegis-gate 0.2.x**: `rm` tokenizer (split/long flags), secret-assignment precision, LITE-E02 / LITE-I01 context
  precision filters, evasion normalization layer, v0.1 → v0.2 benchmark improvement (TP 91→100, FN 9→0, FP 6→0).
- **aegis_10layer 0.3.0**: L5 capability tokens, L6 sandbox/SSRF guard, L7 deterministic verifier (0 tokens),
  L8 rate limiter / circuit breaker / budgets, L9 snapshot + quorum HITL, L10 red-team harness (30 scenarios) + drift monitor.

---

## [Unreleased]

- (empty — open the next section when work on 1.1.0 starts)
