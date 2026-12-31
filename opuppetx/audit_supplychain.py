from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .audit_hiera import _plain_secret_value
from .audit_target import Target, _begin, _note_errors, perm_findings
from .config import CONFIG
from .knowledge_base import _URL_CRED_RE
from .path_helpers import is_group_readable, is_world_readable, mode_str
from .puppetfile_parser import parse_puppetfile
from .value_helpers import mask_secret, scan_tokens
from .yaml_parser import YamlDoc

# ═══════════════════════════════════════════════════════════════
# Code supply chain (r10k / Puppetfile)
# ═══════════════════════════════════════════════════════════════


def _remote_issue(url: str) -> Optional[str]:
    u = url.strip().lower()
    if u.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", u):
        return "http://"
    if u.startswith("git://"):
        return "git://"
    return None

def audit_r10k(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    text = t.text or ""
    y = YamlDoc(text)
    _note_errors(add, y.errors, 3)
    data = y.data if isinstance(y.data, dict) else {}
    data = {str(k).lstrip(":"): v for k, v in data.items()}
    n_src = 0
    for path, key, v, ln in y.leaves:
        k = key.lstrip(":")
        if not isinstance(v, str):
            continue
        if k == "remote":
            n_src += 1
            iss = _remote_issue(v)
            if iss:
                add("OPX-100", line=ln, evidence=path.replace(":", "") + ": " + _URL_CRED_RE.sub(lambda mm: mm.group(1) + mm.group(2) + ":***@", v))
        if k == "baseurl" and v.lower().startswith("http://"):
            add("OPX-105", line=ln, evidence="forge.baseurl: " + v)
        if k == "private_key":
            kp = Path(v) if not t.ctx.root else t.ctx.real(v)
            if path_is_file(kp) and CONFIG.get("check_perms", True) and (is_world_readable(kp) or is_group_readable(kp)):
                add("OPX-106", line=ln, evidence=t.disp(kp) + " mode " + mode_str(kp))
        if k in ("password", "token") and _plain_secret_value(v):
            add("OPX-101", line=ln, evidence=k + ": " + mask_secret(v))
    ff.extend(scan_tokens(text, d))
    ff.extend(perm_findings(t, t.path, any(f["rule"] == "OPX-101" for f in ff)))
    add("OPX-125", evidence="r10k.yaml, " + str(n_src) + " remote(s)")
    return ff, {"role": "r10k.yaml", "remotes": n_src}

def audit_puppetfile(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    text = t.text or ""
    mods, forges, errs = parse_puppetfile(text)
    _note_errors(add, errs, 3)
    for url, ln in forges:
        if url.lower().startswith("http://"):
            add("OPX-105", line=ln, evidence="forge " + url)
    pinned = 0
    for m in mods:
        o = m["opts"]
        name, ln = m["name"], m["line"]
        if "git" in o or "svn" in o:
            url = o.get("git") or o.get("svn") or ""
            iss = _remote_issue(url)
            if iss:
                add("OPX-102", line=ln, evidence=name + " :git " + _URL_CRED_RE.sub(lambda mm: mm.group(1) + mm.group(2) + ":***@", url))
            if any(k in o for k in ("tag", "commit")) or (o.get("ref") and re.fullmatch(r"[0-9a-f]{40}|v?\d+(\.\d+)+.*", o["ref"])):
                pinned += 1
            elif "branch" in o or "ref" in o or "default_branch" in o:
                add("OPX-108", line=ln, evidence=name + " " + ", ".join(k + "=" + o[k] for k in ("branch", "ref", "default_branch") if k in o))
            else:
                add("OPX-103", line=ln, evidence=name + " (no ref/tag/commit)")
        elif "local" in o or "install_path" in o and not m["version"]:
            continue
        else:
            if not m["version"] or m["version"] == "latest":
                add("OPX-104", line=ln, evidence=name + (" :latest" if m["version"] else " (no version)"))
            else:
                pinned += 1
    ff.extend(scan_tokens(text, d))
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence="Puppetfile, " + str(len(mods)) + " modules, " + str(pinned) + " pinned")
    return ff, {"role": "Puppetfile", "modules": len(mods), "pinned": pinned, "forge": forges[0][0] if forges else "default"}
