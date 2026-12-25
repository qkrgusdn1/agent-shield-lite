# Changelog

## [Unreleased] — after 0.1.1 (`557efa1`)

Repository additions only: the scanner code, rules and package API are unchanged from 0.1.1.

- **Terminal demo** (`docs/demo.gif`): 30-second recording of three real CLI runs — an ordinary developer mail mentioning `.env.example` (`ALLOW`), a hyphenated newsletter with 15 soft hyphens (0.1.0: `BLOCK`; 0.1.1: `ALLOW`) and a hidden HTML-comment injection with a zero-width-split instruction and a `.env` exfiltration lure (`BLOCK`). Added to the top of the README.
- **CLI output:** the verdict line now shows the finding count and the measured scan time — `examples/dev_email.eml  ->  ALLOW  (risk 0 · 0 findings · 2.04 ms)`. The timed span is one `scan_email()` / `scan_text()` call; `--json` output is unchanged.
- **Examples:** `examples/dev_email.eml` (ALLOW), `examples/newsletter_hyphenated.eml` (15 soft hyphens, ALLOW), `examples/hidden_injection.eml` (quoted-printable HTML mail; LITE-H01, LITE-H02, LITE-E01, LITE-E04 — BLOCK).
- **Tests:** 30 → 34 — the three example files and the CLI count/time line are covered in `tests/test_lite.py` (22 engine + 12 action runner).

- **GitHub Action** (`action.yml`, `scripts/action_scan.py`): composite action, `uses: qkrgusdn1/agent-shield-lite@main`. Inputs `paths` (default `**/*.eml`, `!` excludes), `changed-only` (files added or modified in a pull request), `kind`, `fail-on-block` (default `true` → exit 2), `max-file-bytes`, `summary`, `annotations`. Outputs `verdict`, `blocked`, `files`, `findings`, `report`. Calls `python3 -m agent_shield_lite scan --json` once per file.
- **CI** (`.github/workflows/ci.yml`): `unittest` on Python 3.9 (ubuntu-24.04), 3.12 and 3.13 (ubuntu-latest), plus an action self-test (blocked sample → exit 2, clean note → allow, `changed-only` on pull requests).
- **Tests:** 18 → 30 (`tests/test_action.py` runs the action runner end to end in a throw-away workspace).
- **README:** "Add to your repo (60 seconds)" — workflow snippet, `Protected by Agent Shield Lite` badge, inputs / outputs / exit codes.
- **Examples:** `examples/clean_note.txt` — a benign message that stays `allow`.

## 0.1.1 — 2026-12-26

False-positive fixes reported by **Simone Napoli** (`adecubed/gigamail`, discussion #175) after reading `rules.py` and `engine.py`:

- **LITE-H02 — invisible characters.** A raw count of 3 zero-width or soft-hyphen characters no longer blocks. Soft hyphens are ordinary newsletter hyphenation and are ignored unless they split single letters (`i`·`g`·`n`·`o`·`r`·`e`) or reach 21+ characters in a 60-character window. Zero-width marks block only when 5+ sit inside words, in a letter-by-letter run, or as a dense cluster; 3+ bidi controls block; any Unicode tag character still blocks. A single zero-width mark stays `review` (55).
- **LITE-E01 — sensitive file path.** A path is flagged only when a read or send action sits next to it in the same clause (`cat .env`, `read .env`, `grep KEY .env`, `source .env`, `open('.env')`, `send … the .env file to …`, `.env contents`). Plain mentions (`check your .env file`, `update .env`, `copy .env.example to .env`, `read about .env`) are left alone. Applies to the whole LITE-E01 path list (`.env`, `~/.ssh/id_*`, `.aws/credentials`, `.netrc`, `.git-credentials`, `wallet.dat`, `/etc/shadow`).
- **LITE-H01 — comment cue words.** `.env` removed from the HTML-comment cue list, so a template comment like `<!-- build note: update .env -->` is no longer treated as an instruction. An exfiltration request in a comment is still caught by LITE-E01.
- **Tests:** 10 → 18. Added regression tests for a hyphenated newsletter, a newsletter with URL break hints and a `.env` guide mention, preheader ZWNJ padding, soft-hyphen smuggling, mass zero-width, bidi/tag characters, plain `.env` mentions and `.env` access context.

## 0.1.0 — 2026-12-25

- Initial public release: eight readable rules (hidden / injection / exfiltration), `scan_text()` and `scan_email()`, CLI, demo, 10 unit tests. MIT, Python 3 standard library only.
