from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import os
import re

from .config import CONFIG
from .knowledge_base import _SCAN_BASES, _SKIP_DIRS
from .path_helpers import read_text

# ═══════════════════════════════════════════════════════════════
# Discovery & classification
# ═══════════════════════════════════════════════════════════════


_KIND_ORDER: List[str] = ["puppetconf", "autosign", "autosign_exec", "serverconf", "authconf", "puppetdb",
                          "hiera", "hieradata", "r10k", "puppetfile", "manifest", "ssldir"]

def _head(p: Path, n: int = 8192) -> str:
    txt, _e = read_text(p, n)
    return txt or ""

def _has_hiera_ancestor(p: Path, depth: int = 5) -> bool:
    cur = p.parent
    for _ in range(depth):
        if path_is_file(cur / "hiera.yaml"):
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False

_NAME_KINDS: Dict[str, str] = {"puppet.conf": "puppetconf", "autosign.conf": "autosign", "hiera.yaml": "hiera",
                               "r10k.yaml": "r10k", "puppetfile": "puppetfile"}
# file name → (kind, content guard applied when the path does not mention puppet)
_GUARDED_KINDS: Dict[str, Tuple[str, str]] = {"auth.conf": ("authconf", r"match-request|^\s*path\s+/puppet"),
    "puppetserver.conf": ("serverconf", r"certificate-authority|jruby-puppet|webserver|puppet-admin"),
    "webserver.conf": ("serverconf", r"webserver"), "ca.conf": ("serverconf", r"certificate-authority"),}

def classify_path(p: Path) -> Optional[str]:
    low = p.name.lower()
    parts = [x.lower() for x in p.parts]
    if path_is_dir(p):
        if low == "ssl" and (path_is_dir(p / "private_keys") or path_is_dir(p / "certs")):
            return "ssldir"
        return "ssldir" if low == "ca" and path_exists(p / "ca_key.pem") and p.parent.name != "ssl" else None
    if not path_is_file(p):
        return None
    if low in _NAME_KINDS and (low != "puppetfile" or p.name == "Puppetfile"):
        return _NAME_KINDS[low]
    if low in _GUARDED_KINDS:
        kind, rx = _GUARDED_KINDS[low]
        return kind if any("puppet" in x for x in parts) or re.search(rx, _head(p), re.M) else None
    if low in ("jetty.ini", "database.ini", "read-database.ini") or (low.endswith(".ini") and "puppetdb" in parts):
        return "puppetdb" if re.search(r"^\s*\[(jetty|database|read-database|puppetdb)\]", _head(p), re.M | re.I) else None
    if low.endswith(".pp"):
        return "manifest" if CONFIG.get("scan_manifests", True) else None
    if low.endswith((".yaml", ".yml", ".eyaml")) and CONFIG.get("scan_hieradata", True) and "ssl" not in parts and \
            low not in ("csr_attributes.yaml", "metadata.yaml") and \
            ("hieradata" in parts or ("data" in parts and _has_hiera_ancestor(p))):
        return "hieradata"
    return None

def discover(base: Path, limit: Optional[int] = None) -> List[Tuple[str, Path]]:
    limit = limit or int(CONFIG.get("max_files", 2000))
    max_depth = int(CONFIG.get("max_depth", 10))
    found: List[Tuple[str, Path]] = []
    seen: Set[str] = set()
    bases = [base]
    if str(base) == "/":
        bases = [Path(b) for b in _SCAN_BASES if path_exists(Path(b))]
    def add(kind: str, p: Path) -> None:
        k = str(p.resolve()) if path_exists(p) else str(p)
        if k not in seen:
            seen.add(k)
            found.append((kind, p))

    for b in bases:
        k = classify_path(b)
        if k:
            add(k, b)
        if path_is_file(b):
            continue
        b_depth = len(b.parts)
        for dp, dns, fns in os.walk(b, followlinks=False):
            dpp = Path(dp)
            if len(dpp.parts) - b_depth >= max_depth:
                dns[:] = []
            dns[:] = sorted(x for x in dns if x not in _SKIP_DIRS)
            for dn in list(dns):
                sub = dpp / dn
                kk = classify_path(sub)
                if kk:
                    add(kk, sub)
                    if kk == "ssldir":
                        dns.remove(dn)
            for fn in sorted(fns):
                fp = dpp / fn
                kk = classify_path(fp)
                if kk:
                    add(kk, fp)
                if len(found) >= limit:
                    return found
    return found

def expand_dir(p: Path, kind: str) -> List[Tuple[str, Path]]:
    """--manifests DIR / --hieradata DIR / --puppetdb DIR expand to their files."""
    pats = {"manifest": ("*.pp",), "hieradata": ("*.yaml", "*.yml", "*.eyaml"), "puppetdb": ("*.ini",), "serverconf": ("*.conf",)}.get(kind)
    if not pats:
        return [(kind, p)]
    out: List[Tuple[str, Path]] = []
    for pat in pats:
        for f in sorted(p.rglob(pat)):
            if not any(x in _SKIP_DIRS for x in f.parts) and path_is_file(f):
                if kind == "serverconf" and classify_path(f) not in ("serverconf", "authconf"):
                    continue
                out.append((classify_path(f) if kind == "serverconf" else kind, f))  # type: ignore[arg-type]
    return out
