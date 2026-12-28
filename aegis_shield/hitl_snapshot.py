"""L9 · Automatic hash snapshots, one-click rollback and human-in-the-loop approval.

SnapshotManager
    Before an irreversible file write/delete the current state of every target
    path is saved in a content-addressed snapshot store:

      * existing file  → bytes stored under ``blobs/<sha256>`` + mode
      * existing dir   → every file/dir/symlink below it (bounded)
      * missing target → an "absent" marker (rollback removes the created file)

    The manifest is hashed (``manifest_sha256``) so a tampered snapshot is
    detected, and every blob is re-hashed before restoring. ``rollback(id)``
    restores files atomically (tmp + ``os.replace``), re-creates symlinks and
    removes files that did not exist before the snapshot.

HITLManager
    Multi-approver human-in-the-loop tokens for high-risk actions:

      * HMAC-SHA256 signed token bound to ``tool`` + exact ``args_hash``
      * TTL (expiry checked against the injected clock)
      * quorum: N **distinct** human approvers (duplicate approver rejected;
        non-human roles such as "agent"/"ai"/"bot" rejected)
      * each approval carries its own HMAC signature (tamper detected)
      * single use (consumed on success; replay rejected)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from ._gate_bridge import canonical_json, now_iso, sha256_hex
from .sandbox import PATH_TOOLS, SandboxViolation, extract_paths_for_tool, resolve_in_root

# High-risk tools that require a second distinct approver by default.
DEFAULT_HITL_QUORUM_OVERRIDES: Dict[str, int] = {
    "file.delete": 2,
    "db.delete": 2,
    "payment.charge": 2,
    "payment.transfer": 2,
    "deploy.release": 2,
    "shell.exec": 2,
    "code.exec": 2,
}

# Tools whose target state is captured before execution.
DEFAULT_SNAPSHOT_TOOLS = frozenset({"fs.write", "file.delete"})

NON_HUMAN_ROLES = frozenset({"agent", "ai", "bot", "machine", "automated", "system", "model", "assistant"})


class SnapshotError(Exception):
    """Raised when a pre-execution snapshot cannot be taken (fail closed)."""


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _hmac_hex(secret: bytes, message: str) -> str:
    return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}.{secrets.token_hex(3)}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
# Snapshot manager
# --------------------------------------------------------------------------- #


class SnapshotManager:
    """Content-addressed pre-execution snapshots with hash-verified rollback."""

    SCHEMA = "aegis.snapshot.v1"

    def __init__(
        self,
        store_dir: Union[str, Path],
        *,
        clock: Optional[Callable[[], float]] = None,
        max_file_bytes: int = 2_000_000,
        max_files: int = 500,
    ):
        self.dir = Path(store_dir)
        self.blobs_dir = self.dir / "blobs"
        self.manifests_dir = self.dir / "manifests"
        self.index_path = self.dir / "index.jsonl"
        self.clock = clock or time.time
        self.max_file_bytes = int(max_file_bytes)
        self.max_files = int(max_files)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.manifests_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_id: Optional[str] = None

    # -- snapshot ---------------------------------------------------------

    def _store_blob(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        blob = self.blobs_dir / digest
        if not blob.exists():
            _atomic_write_bytes(blob, data)
        return digest

    def _capture_path(self, root: Path, raw_path: str, entries: Dict[str, Dict[str, Any]], counter: List[int]) -> None:
        try:
            resolved_str = resolve_in_root([root], raw_path)
        except SandboxViolation as exc:
            raise SnapshotError(f"path outside snapshot root: {exc.code}") from exc
        resolved = Path(resolved_str)
        root_real = os.path.realpath(str(root))
        rel_root = os.path.relpath(resolved_str, root_real).replace(os.sep, "/")

        def add_entry(rel: str, kind: str, **extra: Any) -> None:
            if rel in entries:
                return
            entry = {"path": rel, "kind": kind}
            entry.update(extra)
            entries[rel] = entry

        def walk_dir(current: Path, rel_base: str) -> None:
            add_entry(rel_base, "dir", existed=True, mode=os.stat(current, follow_symlinks=False).st_mode & 0o7777)
            for child in sorted(current.iterdir(), key=lambda p: p.name):
                rel_child = f"{rel_base}/{child.name}" if rel_base else child.name
                if child.is_symlink():
                    add_entry(rel_child, "symlink", existed=True, target=os.readlink(child))
                elif child.is_dir():
                    walk_dir(child, rel_child)
                elif child.is_file():
                    self._capture_file(child, rel_child, add_entry, counter)

        if resolved.is_symlink():
            add_entry(rel_root, "symlink", existed=True, target=os.readlink(resolved))
        elif resolved.is_dir():
            walk_dir(resolved, rel_root)
        elif resolved.is_file():
            self._capture_file(resolved, rel_root, add_entry, counter)
        elif resolved.exists():
            raise SnapshotError("unsupported file type (socket/fifo/device)")
        else:
            add_entry(rel_root, "absent", existed=False)

    def _capture_file(self, path: Path, rel: str, add_entry: Callable[..., None], counter: List[int]) -> None:
        counter[0] += 1
        if counter[0] > self.max_files:
            raise SnapshotError(f"snapshot file limit exceeded ({self.max_files})")
        size = path.stat().st_size
        if size > self.max_file_bytes:
            raise SnapshotError(f"snapshot file too large ({size} bytes > {self.max_file_bytes})")
        data = path.read_bytes()
        digest = self._store_blob(data)
        add_entry(
            rel,
            "file",
            existed=True,
            sha256=digest,
            size=len(data),
            mode=path.stat().st_mode & 0o7777,
        )

    def snapshot_before(
        self,
        tool: str,
        args: Any,
        *,
        root: Union[str, Path],
    ) -> Dict[str, Any]:
        """Capture the current state of every target path of ``tool``."""
        tool = str(tool)
        if tool not in PATH_TOOLS:
            raise SnapshotError(f"tool {tool!r} has no filesystem target to snapshot")
        raw_paths = extract_paths_for_tool(tool, args)
        if not raw_paths:
            raise SnapshotError("no target path in arguments")
        root_p = Path(root).resolve()
        entries: Dict[str, Dict[str, Any]] = {}
        counter = [0]
        with self._lock:
            for raw in raw_paths:
                self._capture_path(root_p, raw, entries, counter)
            snapshot_id = "snap_" + secrets.token_hex(8)
            now = float(self.clock())
            body: Dict[str, Any] = {
                "schema": self.SCHEMA,
                "snapshot_id": snapshot_id,
                "tool": tool,
                "created_at": now_iso(now),
                "created_at_epoch": now,
                "root": str(root_p),
                "entries": [entries[k] for k in sorted(entries.keys())],
            }
            manifest = dict(body)
            manifest["manifest_sha256"] = sha256_hex(canonical_json(body))
            manifest_path = self.manifests_dir / f"{snapshot_id}.json"
            _atomic_write_bytes(manifest_path, canonical_json(manifest).encode("utf-8"))
            with self.index_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    canonical_json(
                        {
                            "snapshot_id": snapshot_id,
                            "tool": tool,
                            "created_at": body["created_at"],
                            "entries": len(body["entries"]),
                            "manifest_sha256": manifest["manifest_sha256"],
                        }
                    )
                    + "\n"
                )
            self._last_id = snapshot_id
        return {
            "snapshot_id": snapshot_id,
            "tool": tool,
            "created_at": body["created_at"],
            "entries": [dict(e) for e in body["entries"]],
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest["manifest_sha256"],
        }

    # -- rollback ---------------------------------------------------------

    def load_manifest(self, snapshot_id: str) -> Dict[str, Any]:
        if not isinstance(snapshot_id, str) or not snapshot_id.startswith("snap_"):
            raise SnapshotError("invalid snapshot id")
        path = self.manifests_dir / f"{snapshot_id}.json"
        if not path.is_file():
            raise SnapshotError("snapshot not found")
        manifest = json.loads(path.read_text(encoding="utf-8"))
        stored = manifest.get("manifest_sha256")
        body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
        if stored != sha256_hex(canonical_json(body)):
            raise SnapshotError("SNAPSHOT_MANIFEST_TAMPERED")
        return manifest

    def rollback(self, snapshot_id: str) -> Dict[str, Any]:
        """Restore every target path recorded in the snapshot (one call)."""
        try:
            manifest = self.load_manifest(snapshot_id)
        except SnapshotError as exc:
            return {
                "ok": False,
                "snapshot_id": snapshot_id,
                "error": str(exc),
                "restored": [],
                "removed": [],
                "errors": [str(exc)],
            }
        root = Path(manifest["root"]).resolve()
        restored: List[str] = []
        removed: List[str] = []
        errors: List[str] = []

        with self._lock:
            for entry in reversed(manifest.get("entries") or []):
                rel = str(entry.get("path") or "")
                kind = entry.get("kind")
                try:
                    target_str = resolve_in_root([root], rel)
                except SandboxViolation as exc:
                    errors.append(f"{rel}: {exc.code}")
                    continue
                target = Path(target_str)
                try:
                    if kind == "dir":
                        target.mkdir(parents=True, exist_ok=True)
                        if "mode" in entry:
                            os.chmod(target, int(entry["mode"]))
                        restored.append(rel)
                    elif kind == "symlink":
                        if target.is_symlink() or target.is_file():
                            target.unlink()
                        elif target.is_dir():
                            target.rmdir()
                        os.symlink(str(entry["target"]), str(target))
                        restored.append(rel)
                    elif kind == "file":
                        digest = str(entry.get("sha256"))
                        blob = self.blobs_dir / digest
                        if not blob.is_file():
                            errors.append(f"{rel}: SNAPSHOT_BLOB_MISSING")
                            continue
                        data = blob.read_bytes()
                        if hashlib.sha256(data).hexdigest() != digest:
                            errors.append(f"{rel}: SNAPSHOT_BLOB_CORRUPT")
                            continue
                        if target.is_dir():
                            errors.append(f"{rel}: target is a directory")
                            continue
                        _atomic_write_bytes(target, data)
                        if "mode" in entry:
                            os.chmod(target, int(entry["mode"]))
                        restored.append(rel)
                    elif kind == "absent":
                        if target.is_symlink() or target.is_file():
                            target.unlink()
                            removed.append(rel)
                        elif target.is_dir():
                            try:
                                target.rmdir()
                                removed.append(rel)
                            except OSError:
                                errors.append(f"{rel}: directory not empty")
                    else:
                        errors.append(f"{rel}: unknown snapshot entry kind {kind!r}")
                except OSError as exc:
                    errors.append(f"{rel}: {type(exc).__name__}: {exc}")

        return {
            "ok": not errors,
            "snapshot_id": snapshot_id,
            "restored": restored,
            "removed": removed,
            "errors": errors,
        }

    def last_snapshot_id(self) -> Optional[str]:
        return self._last_id

    def list_snapshots(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if self.index_path.is_file():
            for line in self.index_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return out


# --------------------------------------------------------------------------- #
# HITL approval manager
# --------------------------------------------------------------------------- #

HITL_TOKEN_PREFIX = "h1"
HITL_BLOCK_CODES = frozenset(
    {
        "HITL_TOKEN_INVALID",
        "HITL_TOKEN_UNKNOWN",
        "HITL_ACTION_MISMATCH",
        "HITL_TOOL_MISMATCH",
        "HITL_APPROVAL_TAMPERED",
    }
)
HITL_HOLD_CODES = frozenset({"HITL_QUORUM_PENDING", "HITL_TOKEN_EXPIRED", "HITL_TOKEN_CONSUMED"})


class HITLManager:
    """Signed multi-approver human-in-the-loop tokens with quorum + TTL."""

    def __init__(
        self,
        secret: Optional[Union[str, bytes]] = None,
        *,
        clock: Optional[Callable[[], float]] = None,
        ttl_s: float = 600.0,
        default_quorum: int = 1,
        max_approvals: int = 10,
    ):
        if secret is None:
            secret = secrets.token_bytes(32)
        elif isinstance(secret, str):
            secret = secret.encode("utf-8")
        self._secret: bytes = bytes(secret)
        self.clock = clock or time.time
        self.ttl_s = float(ttl_s)
        self.default_quorum = int(default_quorum)
        self.max_approvals = int(max_approvals)
        self._lock = threading.Lock()
        self._states: Dict[str, Dict[str, Any]] = {}

    def _sign(self, message: str) -> str:
        return _hmac_hex(self._secret, message)

    def _decode(self, token: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if not isinstance(token, str) or token.count(".") != 2:
            return None, "HITL_TOKEN_INVALID"
        prefix, body_b64, sig = token.split(".")
        if prefix != HITL_TOKEN_PREFIX:
            return None, "HITL_TOKEN_INVALID"
        if not hmac.compare_digest(self._sign(f"{prefix}.{body_b64}"), sig):
            return None, "HITL_TOKEN_INVALID"
        try:
            payload = json.loads(_b64d(body_b64).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return None, "HITL_TOKEN_INVALID"
        if not isinstance(payload, dict) or not payload.get("id"):
            return None, "HITL_TOKEN_INVALID"
        state = self._states.get(str(payload["id"]))
        if state is None:
            return None, "HITL_TOKEN_UNKNOWN"
        return state, None

    # -- request / approve / verify --------------------------------------

    def request(
        self,
        *,
        action_hash: str,
        tool: str,
        quorum: Optional[int] = None,
        ttl_s: Optional[float] = None,
        risk_score: int = 0,
        reason: str = "high_risk_action",
    ) -> Dict[str, Any]:
        q = self.default_quorum if quorum is None else int(quorum)
        if q < 1:
            raise ValueError("quorum must be >= 1")
        ttl = self.ttl_s if ttl_s is None else float(ttl_s)
        if ttl <= 0:
            raise ValueError("ttl_s must be > 0")
        now = float(self.clock())
        token_id = "hitl_" + secrets.token_hex(10)
        payload: Dict[str, Any] = {
            "v": 1,
            "id": token_id,
            "action_hash": str(action_hash),
            "tool": str(tool),
            "quorum": q,
            "iat": now,
            "exp": now + ttl,
            "nonce": secrets.token_hex(8),
            "risk_score": int(risk_score),
        }
        body_b64 = _b64e(canonical_json(payload).encode("utf-8"))
        sig = self._sign(f"{HITL_TOKEN_PREFIX}.{body_b64}")
        token = f"{HITL_TOKEN_PREFIX}.{body_b64}.{sig}"
        with self._lock:
            self._states[token_id] = {
                "payload": payload,
                "approvals": {},
                "status": "pending",
                "consumed": False,
                "reason": str(reason)[:120],
            }
        return {
            "token": token,
            "token_id": token_id,
            "tool": str(tool),
            "action_hash": str(action_hash),
            "quorum": q,
            "status": "pending",
            "expires_at": now + ttl,
            "expires_at_iso": now_iso(now + ttl),
        }

    def approve(self, token: Any, approver: str, *, role: str = "human") -> Dict[str, Any]:
        approver_s = str(approver or "").strip()
        role_s = str(role or "human").strip().lower()
        if role_s in NON_HUMAN_ROLES:
            return {"ok": False, "error": "HITL_APPROVER_NOT_HUMAN"}
        if not approver_s or len(approver_s) > 120:
            return {"ok": False, "error": "HITL_APPROVER_REQUIRED"}
        with self._lock:
            state, err = self._decode(token)
            if err is not None or state is None:
                return {"ok": False, "error": err or "HITL_TOKEN_INVALID"}
            payload = state["payload"]
            now = float(self.clock())
            if now > float(payload["exp"]):
                state["status"] = "expired"
                return {"ok": False, "error": "HITL_TOKEN_EXPIRED"}
            if state["consumed"]:
                return {"ok": False, "error": "HITL_TOKEN_CONSUMED"}
            if approver_s in state["approvals"]:
                return {"ok": False, "error": "HITL_DUPLICATE_APPROVER"}
            if len(state["approvals"]) >= self.max_approvals:
                return {"ok": False, "error": "HITL_APPROVAL_LIMIT"}
            approved_at = now_iso(now)
            sig = self._sign(f"{payload['nonce']}|{approver_s}|{approved_at}")
            state["approvals"][approver_s] = {
                "sig": sig,
                "approved_at": approved_at,
                "role": role_s,
            }
            count = len(state["approvals"])
            quorum = int(payload["quorum"])
            state["status"] = "approved" if count >= quorum else "pending"
            return {
                "ok": True,
                "token_id": payload["id"],
                "approver": approver_s,
                "approvals": count,
                "quorum": quorum,
                "status": state["status"],
            }

    def _valid_approvers(self, state: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        payload = state["payload"]
        valid: List[str] = []
        invalid: List[str] = []
        for approver, rec in state["approvals"].items():
            expected = self._sign(f"{payload['nonce']}|{approver}|{rec.get('approved_at')}")
            if hmac.compare_digest(str(rec.get("sig") or ""), expected) and rec.get("role") not in NON_HUMAN_ROLES:
                valid.append(approver)
            else:
                invalid.append(approver)
        return sorted(valid), sorted(invalid)

    def verify(
        self,
        token: Any,
        *,
        action_hash: str,
        tool: Optional[str] = None,
        consume: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        now = float(self.clock() if now is None else now)
        with self._lock:
            state, err = self._decode(token)
            if err is not None or state is None:
                return {
                    "ok": False,
                    "reason_codes": [err or "HITL_TOKEN_INVALID"],
                    "approvers": [],
                    "quorum": 0,
                    "token_id": None,
                }
            payload = state["payload"]
            quorum = int(payload["quorum"])
            token_id = str(payload["id"])
            valid, invalid = self._valid_approvers(state)

            if invalid:
                return {
                    "ok": False,
                    "reason_codes": ["HITL_APPROVAL_TAMPERED"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                }
            if str(payload["action_hash"]) != str(action_hash):
                return {
                    "ok": False,
                    "reason_codes": ["HITL_ACTION_MISMATCH"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                }
            if tool is not None and str(payload["tool"]) != str(tool):
                return {
                    "ok": False,
                    "reason_codes": ["HITL_TOOL_MISMATCH"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                }
            if state["consumed"]:
                return {
                    "ok": False,
                    "reason_codes": ["HITL_TOKEN_CONSUMED"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                }
            if now > float(payload["exp"]):
                state["status"] = "expired"
                return {
                    "ok": False,
                    "reason_codes": ["HITL_TOKEN_EXPIRED"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                }
            if len(valid) < quorum:
                return {
                    "ok": False,
                    "reason_codes": ["HITL_QUORUM_PENDING"],
                    "approvers": valid,
                    "quorum": quorum,
                    "token_id": token_id,
                    "approvals": len(valid),
                }
            if consume:
                state["consumed"] = True
                state["status"] = "consumed"
                state["consumed_at"] = now_iso(now)
            return {
                "ok": True,
                "reason_codes": [],
                "approvers": valid,
                "quorum": quorum,
                "token_id": token_id,
                "approvals": len(valid),
            }

    def status(self, token: Any) -> Dict[str, Any]:
        with self._lock:
            state, err = self._decode(token)
            if err is not None or state is None:
                return {"ok": False, "error": err or "HITL_TOKEN_INVALID"}
            payload = state["payload"]
            valid, invalid = self._valid_approvers(state)
            now = float(self.clock())
            expired = now > float(payload["exp"])
            return {
                "ok": True,
                "token_id": payload["id"],
                "tool": payload["tool"],
                "quorum": int(payload["quorum"]),
                "approvals": len(valid),
                "approvers": valid,
                "invalid_approvals": invalid,
                "status": "expired" if expired and not state["consumed"] else state["status"],
                "consumed": bool(state["consumed"]),
                "expires_at": float(payload["exp"]),
            }
