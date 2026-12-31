from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .audit_target import Target, _begin
from .config import CONFIG
from .path_helpers import is_group_writable, is_world_writable, mode_str
from .value_helpers import scan_tokens

# ═══════════════════════════════════════════════════════════════
# autosign checks
# ═══════════════════════════════════════════════════════════════


def audit_autosign(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    entries = []
    for n, raw in enumerate((t.text or "").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        entries.append(s)
        if s == "*":
            add("OPX-030", line=n, evidence="*")
            t.facts["broad_autosign"] = d + ":" + str(n) + " *"
        elif "*" in s:
            add("OPX-031", line=n, evidence=s)
            t.facts.setdefault("broad_autosign", d + ":" + str(n) + " " + s)
    if CONFIG.get("check_perms", True) and (is_world_writable(t.path) or is_group_writable(t.path)):
        add("OPX-032", evidence="mode " + mode_str(t.path))
    add("OPX-125", evidence="autosign.conf, " + str(len(entries)) + " entries")
    return ff, {"role": "autosign.conf", "entries": len(entries)}

_TRIVIAL_LINES = {"exit 0", "true", "return 0", ":", "exit", "sys.exit(0)", "exit(0)", "exit!(0)",
                  "exit true", "/bin/true", "/usr/bin/true", "os.exit(0)", "puts 'ok'", "echo ok"}

def audit_autosign_exec(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    if CONFIG.get("check_perms", True):
        if is_world_writable(t.path) or is_group_writable(t.path) or is_world_writable(t.path.parent):
            add("OPX-019", evidence="mode " + mode_str(t.path) + ", dir " + mode_str(t.path.parent))
    if t.text is None:
        add("OPX-125", evidence="binary policy executable — content not analysed")
        return ff, {"role": "autosign policy (binary)"}
    body = [ln.strip() for ln in t.text.splitlines() if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("//")]
    body = [b for b in body if not re.match(r"^(set -[euxo]+|set -o \w+|use strict;?|use warnings;?|"
                                            r"import \w+|require ['\"]?\w+['\"]?|begin|end|fi|done)$", b)]
    if not body or all(b.rstrip(";") in _TRIVIAL_LINES for b in body):
        add("OPX-020", evidence="policy body: " + (" ; ".join(body)[:60] or "<empty>"))
        t.facts["broad_autosign"] = d + " (accept-all policy)"
    elif not re.search(r"challengePassword|1\.2\.840\.113549\.1\.9\.7|pp_preshared_key|pp_auth|"
                       r"1\.3\.6\.1\.4\.1\.34380|extension|custom_attributes|extension_requests|"
                       r"openssl\s+req|OpenSSL::X509::Request|x509", t.text, re.I):
        add("OPX-021", evidence=str(len(body)) + " lines, no CSR attribute checks")
        t.facts.setdefault("broad_autosign", d + " (certname-only policy)")
    ff.extend(scan_tokens(t.text, d))
    add("OPX-125", evidence="autosign policy executable, " + str(len(body)) + " lines")
    return ff, {"role": "autosign policy executable", "lines": len(body)}
