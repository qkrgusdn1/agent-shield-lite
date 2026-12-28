# Vendor notices

`aegis_gate` bundles two small, stdlib-only scanner snapshots so the package has
**zero runtime or build dependencies**:

| Vendored directory / file | Origin | License |
|---|---|---|
| `agent_shield_lite/` (`__init__.py`, `engine.py`, `rules.py`) | snapshot of the `agent-shield-lite` v0.2.0 scanner (8 rules, 3 layers: hidden / injection / exfiltration) | MIT |
| `outbound_guard_core.py` | adapted from the local `outbound_guard` v1.0.0 leak-shield scanner: CLI/file walking removed, character spans added for in-place masking, default forbidden-term/address lists emptied | MIT |

Both snapshots are pure Python 3 standard library. The original copyright
notice is omitted here to keep this package free of personal identifiers; the
upstream projects carry their own MIT `LICENSE` files.
