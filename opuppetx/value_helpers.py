from __future__ import annotations

from typing import Any, Dict, List, Optional
import ipaddress
import re

from .config import CONFIG
from .knowledge_base import _LEGACY_TLS_RE, _TOKEN_PATTERNS, _URL_CRED_RE, _URL_TOKEN_RE, _WEAK_CIPHER_RE
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Value helpers
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if "{{" in h:
        return "template"
    if h.startswith("unix:"):
        return "unix"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<)", s)) or s.lower() in ("", "anonymous")

def unquote(s: str) -> str:
    s = (s or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s

def is_ip_literal(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip().strip("[]"))
        return True
    except ValueError:
        return False

_DUR_UNITS: Dict[str, float] = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}

def duration_seconds(v: Any) -> Optional[float]:
    """Puppet durations: 300, 30m, 12h, 5y, 15d ..."""
    s = str(v or "").strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhdwy]?)", s)
    if not m:
        return None
    return float(m.group(1)) * _DUR_UNITS.get(m.group(2) or "s", 1)

def fmt_duration(sec: float) -> str:
    for unit, n in (("y", 31536000), ("d", 86400), ("h", 3600), ("m", 60)):
        if sec >= n:
            return str(round(sec / n, 1)).rstrip("0").rstrip(".") + unit
    return str(int(sec)) + "s"

def tls_list(v: Any) -> List[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v]
    return [x.strip() for x in re.split(r"[\s,]+", str(v or "").strip("[] ")) if x.strip()]

def legacy_tls(v: Any) -> List[str]:
    return [x for x in tls_list(v) if _LEGACY_TLS_RE.match(unquote(x))]

def weak_ciphers(v: Any) -> List[str]:
    return [x for x in tls_list(v) if _WEAK_CIPHER_RE.search(unquote(x))]

def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1

def scan_tokens(text: str, disp: str) -> List[Dict[str, Any]]:
    """Cloud keys, API tokens and credential-bearing URLs anywhere in a text file."""
    out: List[Dict[str, Any]] = []
    for rid, label, rx in _TOKEN_PATTERNS:
        for m in rx.finditer(text):
            out.append(finding(rid, file=disp, line=line_of(text, m.start()), evidence=label + " " + mask_secret(m.group(0))))
    for m in _URL_CRED_RE.finditer(text):
        if m.group(3).startswith("$") or m.group(3).startswith("%{"):
            continue
        out.append(finding("OPX-101", file=disp, line=line_of(text, m.start()),
                           evidence=m.group(1) + m.group(2) + ":" + mask_secret(m.group(3)) + "@…"))
    for m in _URL_TOKEN_RE.finditer(text):
        out.append(finding("OPX-101", file=disp, line=line_of(text, m.start()), evidence="token in URL " + mask_secret(m.group(1))))
    return out
