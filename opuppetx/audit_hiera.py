from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import re

from .audit_target import Target, _begin, _note_errors, perm_findings
from .config import CONFIG
from .knowledge_base import _CRYPT_HASH_RE, _NOT_SECRET_KEY_RE, _PRIVKEY_RE, _SECRET_KEY_RE
from .path_helpers import group_name, is_group_readable, is_other_accessible, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding
from .value_helpers import line_of, mask_secret, scan_tokens
from .yaml_parser import YamlDoc, ywalk_keys

# ═══════════════════════════════════════════════════════════════
# Hiera / eyaml checks
# ═══════════════════════════════════════════════════════════════


def _key_perm_findings(t: Target, kp: Path, src: str, ln: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not path_is_file(kp):
        return out
    if is_world_readable(kp) or (is_group_readable(kp) and group_name(kp) not in ("puppet", "pe-puppet", "root")):
        out.append(finding("OPX-071", file=src, line=ln, evidence=t.disp(kp) + " mode " + mode_str(kp) + " group " + group_name(kp)))
    if is_other_accessible(kp.parent):
        out.append(finding("OPX-076", file=src, line=ln, evidence=t.disp(kp.parent) + " mode " + mode_str(kp.parent)))
    return out

def audit_hiera(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    y = YamlDoc(t.text or "")
    _note_errors(add, y.errors, 5)
    data = y.data if isinstance(y.data, dict) else {}
    base = t.path.parent
    version = data.get("version")
    legacy = version in (None, 3) and any(str(k).startswith(":") for k in data)
    summ: Dict[str, Any] = {"role": "hiera.yaml v" + (str(version) if version else ("3" if legacy else "?"))}
    if legacy:
        add("OPX-070", line=1, evidence=":backends / :hierarchy (Hiera 3)")
    levels = data.get("hierarchy") if isinstance(data.get("hierarchy"), list) else []
    datadirs: List[Tuple[str, int]] = []
    dd = (data.get("defaults") or {}).get("datadir") if isinstance(data.get("defaults"), dict) else None
    if dd:
        datadirs.append((str(dd), y.lines.get("defaults.datadir", 0)))
    eyaml_levels = 0
    for i, lv in enumerate(levels):
        if not isinstance(lv, dict):
            continue
        p = "hierarchy[" + str(i) + "]"
        if lv.get("datadir"):
            datadirs.append((str(lv["datadir"]), y.lines.get(p + ".datadir", 0)))
        if str(lv.get("lookup_key", "")) == "eyaml_lookup_key":
            eyaml_levels += 1
    # every pkcs7_private_key anywhere (v5 options, v3 :eyaml: block)
    keys_seen: Set[str] = set()
    for k, v in ywalk_keys(data):
        if k == "pkcs7_private_key" and isinstance(v, str) and v not in keys_seen:
            keys_seen.add(v)
            ln = next((n for pp, kk, vv, n in y.leaves if kk.lstrip(":") == k and vv == v), 0)
            kp = Path(v) if Path(v).is_absolute() else base / v
            if t.ctx.root and Path(v).is_absolute():
                kp = t.ctx.real(v)
            inside = False
            try:
                kp.resolve().relative_to(base.resolve())
                inside = True
            except (ValueError, OSError):
                inside = bool(re.search(r"/code/environments/|/control-repo/|/hieradata/", v))
            if inside or not Path(v).is_absolute():
                add("OPX-072", line=ln, evidence="pkcs7_private_key: " + v)
            ff.extend(_key_perm_findings(t, kp, d, ln))
            summ["eyaml_key"] = v
        if k == "datadir" and legacy and isinstance(v, str):
            datadirs.append((v, 0))
    for dv, ln in datadirs:
        dp = base / dv if not Path(dv).is_absolute() else (t.ctx.real(dv) if t.ctx.root else Path(dv))
        if path_is_dir(dp) and CONFIG.get("check_perms", True) and is_world_writable(dp):
            add("OPX-077", line=ln, evidence=t.disp(dp) + " mode " + mode_str(dp))
        summ["datadir"] = dv
    summ["levels"] = len(levels)
    summ["eyaml_levels"] = eyaml_levels
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence=summ["role"] + ", " + str(len(levels)) + " levels, " + str(eyaml_levels) + " eyaml")
    return ff, summ

def _is_secret_key(k: str) -> bool:
    last = re.split(r"::|\.", k)[-1]
    return bool(_SECRET_KEY_RE.search(last)) and not _NOT_SECRET_KEY_RE.search(last)

def _plain_secret_value(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    s = v.strip()
    if not s or len(s) < 4:
        return False
    if s.startswith(("ENC[", "%{", "$", "<%", "{{", "/", "file:", "vault:", "puppet:///")):
        return False
    if _CRYPT_HASH_RE.match(s):
        return False
    if s.lower() in ("undef", "none", "changeme_in_eyaml", "absent", "present", "true", "false"):
        return False
    return True

def audit_hieradata(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    text = t.text or ""
    y = YamlDoc(text)
    _note_errors(add, y.errors, 3)
    n_enc = text.count("ENC[")
    n_secret = 0
    for path, key, v, ln in y.leaves:
        name = key or path.rsplit(".", 1)[-1]
        if isinstance(v, str) and _PRIVKEY_RE.search(v):
            add("OPX-074", line=ln, evidence=path + ": " + mask_secret(v))
            n_secret += 1
            continue
        if _is_secret_key(re.sub(r"\[\d+\]$", "", name)) and _plain_secret_value(v):
            add("OPX-073", line=ln, evidence=path + ": " + mask_secret(v))
            n_secret += 1
    if _PRIVKEY_RE.search(text) and not any(f["rule"] == "OPX-074" for f in ff):
        m = _PRIVKEY_RE.search(text)
        add("OPX-074", line=line_of(text, m.start() if m else 0), evidence="PEM private key block")
    if n_enc:
        add("OPX-078", evidence=str(n_enc) + " ENC[...] value(s)")
    ff.extend(scan_tokens(text, d))
    if n_secret or any(f["rule"] in ("OPX-075", "OPX-128") for f in ff):
        t.facts.setdefault("secret_files", set()).add(str(t.path))
    ff.extend(perm_findings(t, t.path, n_secret > 0))
    add("OPX-125", evidence="hieradata, " + str(len(y.leaves)) + " values, " + str(n_enc) + " encrypted, " + str(n_secret) + " plaintext secret(s)")
    return ff, {"role": "hieradata", "values": len(y.leaves), "encrypted": n_enc, "plaintext_secrets": n_secret}
