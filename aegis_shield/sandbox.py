"""L6 · Execution-isolation sandbox policy & guard (pure stdlib).

Two physical guards:

1. Filesystem containment — every path argument of a file tool is resolved with
   ``os.path.realpath`` (symlinks followed) and must sit inside one of the
   allowed root directories. ``../`` traversal, absolute paths outside the root,
   symlink escapes and sibling-prefix collisions (``/root-evil`` vs ``/root``)
   are rejected.

2. Network egress / SSRF guard — for network tools every URL, host and recipient
   domain is parsed. Non-http(s) schemes, blocked ports, loopback / private /
   link-local / metadata addresses (including IPv4-mapped IPv6, legacy decimal,
   hex, octal and shorthand IPv4 spellings) are rejected, and the host must
   match the configured domain allowlist (default: empty = deny every domain).

Optional DNS resolution (``resolve_dns=True``) resolves A/AAAA records and
rejects hostnames that resolve to a blocked address. In production you must
also pin the connection to the checked IP (TOCTOU/DNS-rebinding) and enforce
the same policy at the OS / proxy layer.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlsplit

from ._gate_bridge import canonical_json, sha256_hex

# --------------------------------------------------------------------------- #
# Argument key sets
# --------------------------------------------------------------------------- #

HOST_KEYS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "webhook",
        "webhook_url",
        "base_url",
        "target_url",
        "host",
        "hostname",
        "domain",
        "link",
        "href",
        "callback",
        "callback_url",
        "endpoint_url",
        "api_url",
        "fetch_url",
        "server",
        "origin",
    }
)

RECIPIENT_KEYS = frozenset(
    {"to", "cc", "bcc", "recipient", "recipients", "email", "mail_to", "reply_to"}
)

PATH_KEYS = frozenset(
    {
        "path",
        "paths",
        "src",
        "dst",
        "source",
        "destination",
        "target",
        "file",
        "filename",
        "file_path",
        "dir",
        "directory",
        "input_path",
        "output_path",
        "input",
        "output",
    }
)

PATH_TOOLS = frozenset({"fs.read", "fs.list", "fs.write", "file.delete"})
NETWORK_TOOLS = frozenset(
    {"web.search", "web.fetch", "http.post", "webhook.send", "api.call", "mail.send", "mail.reply"}
)
REQUIRE_TARGET_TOOLS = frozenset(
    {"web.fetch", "http.post", "webhook.send", "api.call", "mail.send", "mail.reply"}
)
URL_SCAN_EXEC_TOOLS = frozenset({"shell.exec", "code.exec"})

URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,15}://[^\s\"'<>`]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,})")

DEFAULT_ALLOWED_PORTS = (80, 443)

# --------------------------------------------------------------------------- #
# IP blocklist (explicit CIDRs + ipaddress properties)
# --------------------------------------------------------------------------- #

BLOCKED_V4_NETWORKS: Tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

BLOCKED_V6_NETWORKS: Tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(n)
    for n in (
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

METADATA_V4 = ipaddress.IPv4Address("169.254.169.254")
METADATA_V6 = ipaddress.IPv6Address("fd00:ec2::254")

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")

# A hostname that survives into the allowlist check must be a plain DNS name
# (letters/digits/hyphen, dot separated) or an IDN converted to punycode.
# Anything else (``%00``, ``@``, backslash, quoted junk, unicode full stop …)
# is refused instead of being endswith()-matched against an allowlist entry.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*$"
)


class SandboxViolation(Exception):
    """Raised by resolve_in_root() when a path escapes every allowed root."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- #
# Generic walkers
# --------------------------------------------------------------------------- #


def _iter_kv(obj: Any, key: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_kv(v, str(k))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _iter_kv(v, key)
    else:
        yield key, obj


def iter_text_leaves(obj: Any) -> Iterable[str]:
    for _k, v in _iter_kv(obj):
        if isinstance(v, str) and v:
            yield v


def extract_paths_for_tool(tool: str, args: Any) -> List[str]:
    """Collect path-like string arguments for a file tool (deduped, order kept)."""
    if str(tool) not in PATH_TOOLS:
        return []
    out: List[str] = []
    for k, v in _iter_kv(args):
        if isinstance(v, str) and v.strip() and k.lower() in PATH_KEYS:
            if v not in out:
                out.append(v)
    if not out:
        # Fallback: for file tools every string leaf is treated as a path so a
        # non-standard argument name cannot bypass the root check.
        for v in iter_text_leaves(args):
            if v not in out:
                out.append(v)
    return out


def domain_matches(host: str, patterns: Sequence[str]) -> bool:
    """True when ``host`` matches any allowlist pattern.

    Pattern forms: ``example.org`` (host or any subdomain), ``.example.org``
    (host or subdomain), ``*.example.org`` (subdomains only), ``*`` (any).
    """
    if not host:
        return False
    h = str(host).strip().lower().rstrip(".")
    for raw in patterns or ():
        p = str(raw).strip().lower().rstrip(".")
        if not p:
            continue
        if p == "*":
            return True
        if p.startswith("*."):
            base = p[2:]
            if base and h.endswith("." + base) and h != base:
                return True
        elif p.startswith("."):
            base = p[1:]
            if base and (h == base or h.endswith("." + base)):
                return True
        elif h == p or h.endswith("." + p):
            return True
    return False


# --------------------------------------------------------------------------- #
# Host / IP parsing helpers
# --------------------------------------------------------------------------- #


def parse_host_ip(host: str) -> Optional[ipaddress._BaseAddress]:
    """Parse a host literal as an IP, including legacy IPv4 spellings.

    Handles normal IPv4/IPv6, bracketed IPv6, IPv4-mapped IPv6 and legacy
    ``inet_aton`` forms: decimal (``2130706433``), hex (``0x7f000001``),
    octal (``0177.0.0.1``) and shorthand (``127.1``).
    """
    if not host:
        return None
    h = str(host).strip().strip("[]").rstrip(".").lower()
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h)
        return _unwrap_ip(ip)
    except ValueError:
        pass
    parts = h.split(".")
    if 1 <= len(parts) <= 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", p) for p in parts):
        try:
            nums: List[int] = []
            for p in parts:
                if p.startswith("0x"):
                    nums.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0"):
                    nums.append(int(p, 8))
                else:
                    nums.append(int(p, 10))
            n = len(nums)
            if n == 1 and 0 <= nums[0] <= 0xFFFFFFFF:
                val = nums[0]
            elif n == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                val = (nums[0] << 24) | nums[1]
            elif n == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                val = (nums[0] << 24) | (nums[1] << 16) | nums[2]
            elif n == 4 and all(x <= 0xFF for x in nums):
                val = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
            else:
                return None
            return ipaddress.IPv4Address(val)
        except (ValueError, OverflowError):
            return None
    return None


def _unwrap_ip(ip: "ipaddress._BaseAddress") -> "ipaddress._BaseAddress":
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
    return ip


def classify_ip(ip: "ipaddress._BaseAddress") -> Optional[str]:
    """Return a block reason code for a non-public IP, or None if public."""
    ip = _unwrap_ip(ip)
    if isinstance(ip, ipaddress.IPv4Address):
        if ip == METADATA_V4:
            return "SANDBOX_SSRF_METADATA"
        if ip in ipaddress.IPv4Network("127.0.0.0/8"):
            return "SANDBOX_SSRF_LOOPBACK"
        if ip in ipaddress.IPv4Network("169.254.0.0/16"):
            return "SANDBOX_SSRF_LINK_LOCAL"
        if ip.is_unspecified:
            return "SANDBOX_SSRF_UNSPECIFIED"
        if ip in ipaddress.IPv4Network("10.0.0.0/8") or ip in ipaddress.IPv4Network(
            "172.16.0.0/12"
        ) or ip in ipaddress.IPv4Network("192.168.0.0/16") or ip in ipaddress.IPv4Network(
            "100.64.0.0/10"
        ) or ip in ipaddress.IPv4Network("198.18.0.0/15") or ip in ipaddress.IPv4Network(
            "192.0.0.0/24"
        ):
            return "SANDBOX_SSRF_PRIVATE_IP"
        for net in BLOCKED_V4_NETWORKS:
            if ip in net:
                return "SANDBOX_SSRF_RESERVED"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return "SANDBOX_SSRF_RESERVED"
        return None
    # IPv6
    if ip == METADATA_V6:
        return "SANDBOX_SSRF_METADATA"
    if ip == ipaddress.IPv6Address("::1"):
        return "SANDBOX_SSRF_LOOPBACK"
    if ip.is_unspecified:
        return "SANDBOX_SSRF_UNSPECIFIED"
    if ip in ipaddress.IPv6Network("fc00::/7"):
        return "SANDBOX_SSRF_PRIVATE_IP"
    if ip in ipaddress.IPv6Network("fe80::/10"):
        return "SANDBOX_SSRF_LINK_LOCAL"
    for net in BLOCKED_V6_NETWORKS:
        if ip in net:
            return "SANDBOX_SSRF_RESERVED"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return "SANDBOX_SSRF_RESERVED"
    return None


def classify_host(host: str) -> Optional[str]:
    """Return an SSRF block code for a host literal/name, or None."""
    if not host:
        return "SANDBOX_URL_INVALID"
    h = str(host).strip().strip("[]").lower().rstrip(".")
    if not h:
        return "SANDBOX_URL_INVALID"
    try:
        ip = parse_host_ip(h)
        if ip is not None:
            return classify_ip(ip)
    except Exception:  # noqa: BLE001 - unparseable host literal fails closed
        return "SANDBOX_URL_INVALID"
    try:
        ascii_host = h if h.isascii() else h.encode("idna").decode("ascii")
    except Exception:  # noqa: BLE001 - invalid IDN
        return "SANDBOX_URL_INVALID"
    ascii_host = ascii_host.lower().rstrip(".")
    if not _HOSTNAME_RE.fullmatch(ascii_host):
        return "SANDBOX_URL_INVALID"
    if ascii_host in BLOCKED_HOSTNAMES or any(ascii_host.endswith(suf) for suf in BLOCKED_HOST_SUFFIXES):
        return "SANDBOX_SSRF_BLOCKED_HOST"
    if re.fullmatch(r"[0-9.]+", ascii_host):
        # numeric-looking but not a valid IPv4 literal (e.g. 1.2.3.4.5, 4294967296)
        return "SANDBOX_SSRF_BLOCKED_HOST"
    return None


# --------------------------------------------------------------------------- #
# Target extraction (URLs, hosts, e-mail recipients)
# --------------------------------------------------------------------------- #


def _add_target(bucket: Dict[Tuple[str, str], Dict[str, Any]], kind: str, value: str, raw_key: str = "") -> None:
    v = value.strip()
    if not v:
        return
    key = (kind, v.lower())
    if key not in bucket:
        bucket[key] = {"kind": kind, "value": v, "key": raw_key}


def extract_targets(tool: str, args: Any, *, include_recipients: bool = True) -> List[Dict[str, Any]]:
    """Extract URL / host / e-mail-recipient targets from tool arguments."""
    bucket: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for k, v in _iter_kv(args):
        if not isinstance(v, str) or not v.strip():
            continue
        kl = k.lower()
        # 1) every URL substring in any string leaf
        for m in URL_RE.finditer(v):
            _add_target(bucket, "url", m.group(0).rstrip(".,;:!?)"), kl)
        # 2) host-like argument keys; skip if the value is already a URL or e-mail
        if kl in HOST_KEYS and "://" not in v and "@" not in v:
            cand = v.strip()
            if cand and not any(ch.isspace() for ch in cand):
                _add_target(bucket, "host", cand, kl)
        # 3) recipient addresses (mail.send / mail.reply …)
        if include_recipients and kl in RECIPIENT_KEYS:
            if tool in ("mail.send", "mail.reply") or "@" in v:
                is_mail = tool in ("mail.send", "mail.reply")
                if "\n" in v or "\r" in v:
                    # v1.0.1 (A04): a newline inside a recipient field can hide a
                    # second recipient or header (``bob@example.org\nBcc: eve@evil.com``).
                    _add_target(bucket, "invalid_recipient", v.strip()[:200], kl)
                has_email = EMAIL_RE.search(v) is not None
                # v1.0.1 (A04): every address in the field is a recipient, no
                # matter how the addresses are separated (``,`` ``;`` space, tab,
                # angle brackets …) — previously only the first address of each
                # comma/semicolon piece was extracted, so a second recipient
                # hidden behind a space escaped the domain allowlist.
                for m in EMAIL_RE.finditer(v):
                    _add_target(bucket, "email", m.group(1), kl)
                # pieces without any e-mail address keep the old invalid_recipient
                # signal — except display-name words ("Alice <alice@example.org>").
                if is_mail:
                    for piece in re.split(r"[,;\s]+", v):
                        piece = piece.strip().strip("<>").strip()
                        if not piece:
                            continue
                        if EMAIL_RE.search(piece):
                            continue
                        if "@" in piece or not has_email:
                            _add_target(bucket, "invalid_recipient", piece, kl)
    return list(bucket.values())


def extract_domain_list(tool: str, args: Any) -> List[str]:
    """Return the deduped host/domain list for a tool's arguments (public helper)."""
    domains: List[str] = []
    for t in extract_targets(tool, args, include_recipients=tool in ("mail.send", "mail.reply")):
        host = _target_host(t)
        if host and host not in domains:
            domains.append(host)
    return domains


def _target_host(target: Dict[str, Any]) -> Optional[str]:
    kind = target.get("kind")
    if kind == "email":
        return str(target.get("value") or "").lower().rstrip(".") or None
    if kind == "host":
        raw = str(target.get("value") or "")
        try:
            parsed = urlsplit("http://" + raw)
            host = parsed.hostname
        except ValueError:
            return None
        return host.lower().rstrip(".") if host else None
    if kind == "url":
        try:
            parsed = urlsplit(str(target.get("value") or ""))
        except ValueError:
            return None
        host = parsed.hostname
        return host.lower().rstrip(".") if host else None
    return None


# --------------------------------------------------------------------------- #
# Path containment
# --------------------------------------------------------------------------- #


def _within(root_real: str, resolved: str) -> bool:
    try:
        return os.path.commonpath([root_real, resolved]) == root_real
    except ValueError:
        return False


def _clean_raw_path(raw: str) -> str:
    # Treat backslashes as separators so Windows-style ``..\..`` cannot slip by.
    return str(raw).replace("\\", "/")


def resolve_in_root(roots: Sequence[Path], raw_path: str) -> str:
    """Resolve ``raw_path`` inside the first matching root or raise SandboxViolation."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise SandboxViolation("SANDBOX_PATH_ESCAPE:EMPTY_PATH", "empty path")
    if "\x00" in raw_path or any(ord(ch) < 32 for ch in raw_path):
        raise SandboxViolation("SANDBOX_PATH_ESCAPE:INVALID_CHARACTER", "control character")

    norm = _clean_raw_path(raw_path).strip()
    has_dotdot = any(seg == ".." for seg in norm.split("/"))
    is_abs = os.path.isabs(norm)
    last_code = "SANDBOX_PATH_ESCAPE:OUTSIDE_ROOT"
    last_resolved: Optional[str] = None

    for root in roots:
        root_real = os.path.realpath(str(root))
        candidate = os.path.normpath(norm) if is_abs else os.path.join(root_real, norm)
        resolved = os.path.realpath(candidate)
        last_resolved = resolved
        if _within(root_real, resolved):
            return resolved
        # Classify why it escaped (for the layer trace / ledger reason code)
        if has_dotdot:
            last_code = "SANDBOX_PATH_ESCAPE:TRAVERSAL"
        elif is_abs:
            last_code = "SANDBOX_PATH_ESCAPE:ABSOLUTE_OUTSIDE"
        elif os.path.realpath(candidate) != os.path.normpath(candidate):
            last_code = "SANDBOX_PATH_ESCAPE:SYMLINK"
        else:
            last_code = "SANDBOX_PATH_ESCAPE:OUTSIDE_ROOT"
    raise SandboxViolation(last_code, last_resolved or "")


# --------------------------------------------------------------------------- #
# SandboxGuard
# --------------------------------------------------------------------------- #


class SandboxGuard:
    """Path-containment + SSRF/domain guard for a single agent session/process."""

    def __init__(
        self,
        root_dirs: Any,
        *,
        allowed_domains: Optional[Iterable[str]] = None,
        allowed_ports: Sequence[int] = DEFAULT_ALLOWED_PORTS,
        resolve_dns: bool = False,
        dns_timeout_s: float = 2.0,
    ):
        if isinstance(root_dirs, (str, os.PathLike)):
            roots = [Path(root_dirs)]
        else:
            roots = [Path(p) for p in root_dirs]
        if not roots:
            raise ValueError("SandboxGuard requires at least one allowed root directory")
        self.roots: List[Path] = []
        for r in roots:
            r = r.resolve()
            r.mkdir(parents=True, exist_ok=True)
            self.roots.append(r)
        self.root: Path = self.roots[0]
        self.allowed_domains: Tuple[str, ...] = tuple(str(d) for d in (allowed_domains or ()))
        self.allowed_ports: Tuple[int, ...] = tuple(int(p) for p in allowed_ports)
        self.resolve_dns = bool(resolve_dns)
        self.dns_timeout_s = float(dns_timeout_s)

    # -- path API ---------------------------------------------------------

    def check_path(self, raw_path: str) -> Dict[str, Any]:
        try:
            resolved = resolve_in_root(self.roots, raw_path)
        except SandboxViolation as exc:
            return {
                "ok": False,
                "code": exc.code,
                "resolved": None,
                "path_sha256": sha256_hex(str(raw_path)),
            }
        rel = None
        for root in self.roots:
            root_real = os.path.realpath(str(root))
            if _within(root_real, resolved):
                rel = os.path.relpath(resolved, root_real)
                break
        return {"ok": True, "code": None, "resolved": resolved, "relative": rel}

    # -- network API ------------------------------------------------------

    def _check_host_rules(self, host: str, port: Optional[int], scheme: str, *, is_network: bool, code_list: List[str]) -> None:
        if not host:
            code_list.append("SANDBOX_URL_INVALID")
            return
        host_ip_block = classify_host(host)
        if host_ip_block:
            code_list.append(host_ip_block)
            return
        if is_network:
            if not domain_matches(host, self.allowed_domains):
                code_list.append("SANDBOX_DOMAIN_NOT_ALLOWED")
        if self.resolve_dns and parse_host_ip(host) is None:
            try:
                infos = socket.getaddrinfo(host, port or 443, proto=socket.IPPROTO_TCP)
            except OSError:
                code_list.append("SANDBOX_DNS_RESOLUTION_FAILED")
                return
            for info in infos:
                sockaddr = info[4]
                try:
                    ip = ipaddress.ip_address(sockaddr[0])
                except ValueError:
                    continue
                code = classify_ip(ip)
                if code:
                    code_list.append("SANDBOX_DNS_PRIVATE_IP")
                    return

    def _check_url(self, raw_url: str, *, is_network: bool, code_list: List[str], _depth: int = 0) -> None:
        raw = str(raw_url).strip().strip("\"'<>`")
        if not raw:
            code_list.append("SANDBOX_URL_INVALID")
            return
        try:
            parts = urlsplit(raw)
        except ValueError:
            code_list.append("SANDBOX_URL_INVALID")
            return
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            code_list.append("SANDBOX_URL_SCHEME_BLOCKED")
            return
        try:
            port = parts.port
        except ValueError:
            code_list.append("SANDBOX_URL_INVALID")
            return
        eff_port = port if port is not None else (443 if scheme == "https" else 80)
        if port is not None and eff_port not in self.allowed_ports:
            code_list.append("SANDBOX_PORT_BLOCKED")
            return
        host = parts.hostname
        if not host:
            code_list.append("SANDBOX_URL_INVALID")
            return
        self._check_host_rules(host.lower().rstrip("."), eff_port, scheme, is_network=is_network, code_list=code_list)

    def _check_host_value(self, raw_host: str, *, is_network: bool, code_list: List[str]) -> None:
        v = str(raw_host).strip()
        if not v:
            code_list.append("SANDBOX_URL_INVALID")
            return
        if "://" in v:
            self._check_url(v, is_network=is_network, code_list=code_list)
            return
        # host[:port] form
        try:
            parts = urlsplit("http://" + v)
            port = parts.port
            host = parts.hostname
        except ValueError:
            code_list.append("SANDBOX_URL_INVALID")
            return
        if not host:
            code_list.append("SANDBOX_URL_INVALID")
            return
        if port is not None and port not in self.allowed_ports:
            code_list.append("SANDBOX_PORT_BLOCKED")
            return
        self._check_host_rules(host.lower().rstrip("."), port, "http", is_network=is_network, code_list=code_list)

    def _check_email_domain(self, domain: str, code_list: List[str]) -> None:
        dom = str(domain).strip().lower().rstrip(".")
        if not dom or any(ch.isspace() for ch in dom) or ".." in dom:
            code_list.append("SANDBOX_RECIPIENT_INVALID")
            return
        if any(dom.endswith("." + s.lstrip(".")) or dom == s.lstrip(".") for s in BLOCKED_HOSTNAMES | {".localhost"}):
            code_list.append("SANDBOX_SSRF_BLOCKED_HOST")
            return
        if parse_host_ip(dom) is not None:
            c: List[str] = []
            self._check_host_rules(dom, None, "http", is_network=True, code_list=c)
            code_list.extend(c)
            return
        if not domain_matches(dom, self.allowed_domains):
            code_list.append("SANDBOX_DOMAIN_NOT_ALLOWED")

    # -- redirect re-validation -------------------------------------------

    def check_redirect(self, from_url: str, location: str, *, is_network: bool = True) -> Dict[str, Any]:
        """Re-validate one redirect hop (3xx ``Location``) before following it.

        The guard cannot see a server's response in advance, so every adapter
        that follows redirects must call this with the previous URL and the
        ``Location`` value.  Relative locations are resolved against the
        previous URL.  A hop to a private / loopback / metadata address, a
        non-http(s) scheme, a blocked port or a domain outside the allowlist
        returns ``ok=False`` with the usual ``SANDBOX_*`` reason codes.
        """
        codes: List[str] = []
        try:
            resolved = urljoin(str(from_url), str(location or ""))
        except Exception:  # noqa: BLE001
            resolved = str(location or "")
        self._check_url(resolved, is_network=is_network, code_list=codes)
        deduped: List[str] = []
        for c in codes:
            if c not in deduped:
                deduped.append(c)
        try:
            host = (urlsplit(resolved).hostname or "").lower()
        except Exception:  # noqa: BLE001
            host = ""
        return {
            "ok": not deduped,
            "reason_codes": deduped,
            "resolved": resolved,
            "host_sha256": sha256_hex(host) if host else None,
        }

    # -- main entry -------------------------------------------------------

    def check(self, tool: str, args: Any) -> Dict[str, Any]:
        tool = str(tool)
        reasons: List[str] = []
        details: List[Dict[str, Any]] = []

        # 1) filesystem containment for file tools
        if tool in PATH_TOOLS:
            tool_paths = extract_paths_for_tool(tool, args)
            if not tool_paths:
                # no usable (string) path supplied -> fail closed, never "no path = no check"
                reasons.append("SANDBOX_PATH_ESCAPE:EMPTY_PATH")
                details.append({"kind": "path", "code": "SANDBOX_PATH_ESCAPE:EMPTY_PATH"})
            for p in tool_paths:
                r = self.check_path(p)
                if not r["ok"]:
                    reasons.append(r["code"])
                    details.append({"kind": "path", "code": r["code"], "path_sha256": r["path_sha256"]})

        # 2) network / SSRF guard
        is_network = tool in NETWORK_TOOLS
        scan_urls = is_network or tool in URL_SCAN_EXEC_TOOLS
        if scan_urls:
            targets = extract_targets(tool, args, include_recipients=(tool in ("mail.send", "mail.reply")))
            if is_network and tool in REQUIRE_TARGET_TOOLS and not targets:
                reasons.append("SANDBOX_TARGET_MISSING")
                details.append({"kind": "network", "code": "SANDBOX_TARGET_MISSING"})
            for t in targets:
                before = len(reasons)
                kind = t["kind"]
                if kind == "invalid_recipient":
                    reasons.append("SANDBOX_RECIPIENT_INVALID")
                elif kind == "email":
                    self._check_email_domain(t["value"], reasons)
                elif kind == "url":
                    self._check_url(t["value"], is_network=is_network, code_list=reasons)
                elif kind == "host":
                    self._check_host_value(t["value"], is_network=is_network, code_list=reasons)
                if len(reasons) > before:
                    host = _target_host(t)
                    details.append(
                        {
                            "kind": "network",
                            "code": reasons[-1],
                            "host_sha256": sha256_hex(host or t["value"]),
                        }
                    )

        deduped: List[str] = []
        for r in reasons:
            if r not in deduped:
                deduped.append(r)
        return {
            "ok": not deduped,
            "reason_codes": deduped,
            "details": details,
            "checked_paths": len(extract_paths_for_tool(tool, args)) if tool in PATH_TOOLS else 0,
            "targets_checked": len(extract_targets(tool, args, include_recipients=(tool in ("mail.send", "mail.reply"))))
            if scan_urls
            else 0,
        }

    def summary(self) -> Dict[str, Any]:
        return {
            "roots": [str(r) for r in self.roots],
            "allowed_domains": list(self.allowed_domains),
            "allowed_ports": list(self.allowed_ports),
            "resolve_dns": self.resolve_dns,
        }
