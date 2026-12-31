from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .audit_target import Target, _begin, _note_errors, perm_findings
from .config import CONFIG
from .ini_parser import IniDoc
from .path_helpers import is_world_readable, mode_str
from .value_helpers import host_scope, is_reference, legacy_tls, mask_secret, scan_tokens, weak_ciphers

# ═══════════════════════════════════════════════════════════════
# PuppetDB checks
# ═══════════════════════════════════════════════════════════════


def audit_puppetdb(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    ini = IniDoc(t.text or "", default_section="global")
    _note_errors(add, ini.errors, 5)
    summ: Dict[str, Any] = {"role": "PuppetDB " + ",".join("[" + s + "]" for s in ini.order)}
    holds_secret = False
    j = ini.sections.get("jetty")
    if j is not None:
        host = j.get("host", ("localhost", 0))[0]
        port = j.get("port")
        if port and port[0].strip():
            if host_scope(host) not in ("loopback",):
                add("OPX-060", line=port[1], evidence="host = " + host + ", port = " + port[0] + " (plaintext)")
        summ["http"] = (host + ":" + port[0]) if port and port[0].strip() else "disabled"
        sslp = j.get("ssl-port")
        if not sslp or not sslp[0].strip():
            add("OPX-061", evidence="[jetty] has no ssl-port")
        else:
            summ["https"] = j.get("ssl-host", ("0.0.0.0", 0))[0] + ":" + sslp[0]
            allow = None
            for sec in ("jetty", "puppetdb"):
                for k in ("certificate-allowlist", "certificate-whitelist"):
                    if k in ini.sections.get(sec, {}):
                        allow = ini.sections[sec][k][0]
            if not allow:
                add("OPX-063", line=sslp[1], evidence="ssl-port " + sslp[0] + " without certificate-allowlist")
        if "ssl-protocols" in j and legacy_tls(j["ssl-protocols"][0]):
            add("OPX-062", line=j["ssl-protocols"][1], evidence="ssl-protocols = " + j["ssl-protocols"][0])
        if "cipher-suites" in j and weak_ciphers(j["cipher-suites"][0]):
            add("OPX-053", line=j["cipher-suites"][1], evidence=",".join(weak_ciphers(j["cipher-suites"][0]))[:80])
        if j.get("client-auth", ("need", 0))[0].lower() == "none":
            add("OPX-064", line=j["client-auth"][1], evidence="client-auth = none")
    for sec in ("database", "read-database"):
        db = ini.sections.get(sec)
        if db is None:
            continue
        pw = db.get("password")
        if pw and pw[0] and not is_reference(pw[0]):
            holds_secret = True
            add("OPX-065", line=pw[1], evidence="[" + sec + "] password = " + mask_secret(pw[0]))
            if CONFIG.get("check_perms", True) and is_world_readable(t.path):
                add("OPX-068", evidence="mode " + mode_str(t.path))
        sub = db.get("subname")
        if sub:
            m = re.match(r"//([^/:?]+)", sub[0])
            host = m.group(1) if m else "localhost"
            if host_scope(host) != "loopback" and not re.search(r"ssl=true|sslmode=(require|verify-ca|verify-full)", sub[0], re.I):
                add("OPX-066", line=sub[1], evidence="[" + sec + "] subname = " + sub[0])
            summ[sec] = sub[0][:60]
        user = db.get("username") or db.get("user")
        if user and user[0].strip().lower() == "postgres":
            add("OPX-067", line=user[1], evidence="[" + sec + "] username = postgres")
    ff.extend(scan_tokens(t.text or "", d))
    ff.extend(perm_findings(t, t.path, holds_secret and "OPX-068" not in {f["rule"] for f in ff}))
    add("OPX-125", evidence=summ["role"] + ", " + str(ini.keycount()) + " settings")
    return ff, summ
