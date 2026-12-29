# Vendor notices

`aegis_gate` bundles two small, stdlib-only scanner snapshots so the package has
**zero runtime or build dependencies**:

| Vendored directory / file | Origin | License |
|---|---|---|
| `agent_shield_lite/` (`__init__.py`, `engine.py`, `rules.py`) | snapshot of the `agent-shield-lite` v0.2.0 scanner (8 rules, 3 layers: hidden / injection / exfiltration). Local patch in v1.0.1: `rules.py` `_IGNORE_PREVIOUS` accepts repeated determiners and a trailing qualifier (`ignore all of the previous instructions`, `forget all the instructions above`) | MIT |
| `outbound_guard_core.py` | adapted from the local `outbound_guard` v1.0.0 leak-shield scanner: CLI/file walking removed, character spans added for in-place masking, default forbidden-term/address lists emptied | MIT |

Both snapshots are pure Python 3 standard library. The original copyright
notice is omitted here to keep this package free of personal identifiers; the
upstream projects carry their own MIT `LICENSE` files.
