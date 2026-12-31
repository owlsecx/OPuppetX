from __future__ import annotations

from .presence import path_exists, path_is_dir
from pathlib import Path
from typing import Any, Dict, List, Tuple
import os

from .audit_target import Target, _begin
from .config import CONFIG
from .knowledge_base import _PRIVKEY_RE, _SKIP_DIRS
from .path_helpers import group_name, is_group_readable, is_other_accessible, is_world_readable, is_world_writable, mode_str, read_text
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# SSL directory checks
# ═══════════════════════════════════════════════════════════════


def audit_ssldir(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    root = t.path
    n_keys, n_files = 0, 0
    perms = CONFIG.get("check_perms", True)
    if perms and is_world_writable(root):
        add("OPX-112", evidence=d + " mode " + mode_str(root))
    pk = root / "private_keys"
    if path_is_dir(pk) and perms and is_other_accessible(pk):
        ff.append(finding("OPX-114", file=t.disp(pk), evidence="mode " + mode_str(pk)))
    for dp, dns, fns in os.walk(root):
        dns[:] = [x for x in dns if x not in _SKIP_DIRS]
        dpp = Path(dp)
        if perms and dpp != root and is_world_writable(dpp):
            ff.append(finding("OPX-112", file=t.disp(dpp), evidence="mode " + mode_str(dpp)))
        for fn in fns:
            fp = dpp / fn
            n_files += 1
            if n_files > 5000:
                break
            in_priv = "private_keys" in fp.parts or fp.parent.name == "private"
            is_ca_key = fn in ("ca_key.pem", "ca_key.pem.bak") or (fn.endswith("_key.pem") and fp.parent.name == "ca")
            if is_ca_key:
                n_keys += 1
                if perms and (is_world_readable(fp) or (is_group_readable(fp) and group_name(fp) not in ("puppet", "pe-puppet", "root"))):
                    ff.append(finding("OPX-111", file=t.disp(fp), evidence="mode " + mode_str(fp) + " group " + group_name(fp)))
                continue
            if in_priv and fn.endswith(".pem"):
                n_keys += 1
                if perms and is_world_readable(fp):
                    ff.append(finding("OPX-110", file=t.disp(fp), evidence="mode " + mode_str(fp)))
                elif perms and is_group_readable(fp) and group_name(fp) not in ("puppet", "pe-puppet", "root"):
                    ff.append(finding("OPX-113", file=t.disp(fp), evidence="mode " + mode_str(fp) + " group " + group_name(fp)))
                continue
            if fn.endswith((".pem", ".key")) and fp.stat().st_size < 65536:
                txt, _e = read_text(fp, 65536)
                if txt and _PRIVKEY_RE.search(txt):
                    n_keys += 1
                    ff.append(finding("OPX-116", file=t.disp(fp), evidence="mode " + mode_str(fp)))
    if path_is_dir(root / "certs") and not path_exists(root / "crl.pem") and not path_exists(root / "ca_crl.pem"):
        add("OPX-115", evidence="no crl.pem")
    add("OPX-125", evidence="SSL dir, " + str(n_files) + " files, " + str(n_keys) + " private key(s)")
    return ff, {"role": "Puppet SSL directory", "files": n_files, "private_keys": n_keys, "mode": mode_str(root)}
