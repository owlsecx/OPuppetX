from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
from typing import Any, Dict, List, Optional, Tuple

from .audit_target import Target, _begin, _note_errors, perm_findings, resolve_setting_path
from .config import CONFIG
from .ini_parser import IniDoc
from .path_helpers import is_executable, is_group_writable, is_world_writable, mode_str
from .value_helpers import duration_seconds, fmt_duration, is_ip_literal, is_reference, mask_secret, tb, tls_list

# ═══════════════════════════════════════════════════════════════
# puppet.conf checks
# ═══════════════════════════════════════════════════════════════


_SRV = ("server", "master", "main")
_AGT = ("agent", "main", "user")
_WEAK_DIGEST = ("md5", "sha1", "md5lite", "sha1lite")

# (rule, setting, sections or None = any, predicate) — single-setting checks
_PCONF_SIMPLE: List[Tuple[str, str, Optional[Tuple[str, ...]], Any]] = [("OPX-011", "allow_duplicate_certs", None, lambda v: tb(v) is True),
    ("OPX-012", "keylength", None, lambda v: v.isdigit() and int(v) < int(CONFIG.get("min_keylength", 2048))),
    ("OPX-013", "digest_algorithm", None, lambda v: any(x.lower() in _WEAK_DIGEST for x in tls_list(v))),
    ("OPX-013", "supported_checksum_types", None, lambda v: any(x.lower() in _WEAK_DIGEST for x in tls_list(v))),
    ("OPX-008", "dns_alt_names", None, lambda v: "*" in v), ("OPX-005", "strict_variables", None, lambda v: tb(v) is False),
    ("OPX-006", "strict", None, lambda v: v.lower() == "off"),]

def audit_puppetconf(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    ini = IniDoc(t.text or "")
    confdir = t.path.parent
    _note_errors(add, ini.errors, 5)
    role = "puppet.conf (server)" if any(s in ini.sections for s in ("server", "master")) else \
        "puppet.conf (agent)" if "agent" in ini.sections else "puppet.conf"
    summ: Dict[str, Any] = {"role": role, "sections": ",".join(ini.order) or "main"}
    # ── autosign ───────────────────────────────────────────────
    av, al, _s = ini.get("autosign", _SRV)
    summ["autosign"] = av if av is not None else "default ($confdir/autosign.conf)"
    low = (av or "").strip().lower()
    if low == "true":
        add("OPX-001", line=al, evidence="autosign = true")
        t.facts["broad_autosign"] = d + ":" + str(al) + " autosign = true"
    elif low == "false":
        add("OPX-034", line=al, evidence="autosign = false")
    else:
        ap = resolve_setting_path(t, av, confdir) if av else confdir / "autosign.conf"
        if path_is_file(ap):
            t.extra.append(("autosign_exec" if is_executable(ap) else "autosign", ap))
    # ── CRL / CA / simple settings ─────────────────────────────
    cv, cl, _s = ini.any("certificate_revocation")
    crl_off = (cv or "").lower() in ("false", "none", "0", "no")
    if crl_off:
        add("OPX-002", line=cl, evidence="certificate_revocation = " + str(cv))
    elif (cv or "").lower() in ("chain", "leaf", "true"):
        add("OPX-126", line=cl, evidence="certificate_revocation = " + str(cv))
    summ["crl"] = cv if cv is not None else "chain (default)"
    for rid, key, secs, pred in _PCONF_SIMPLE:
        v, ln, _s = ini.get(key, secs) if secs else ini.any(key)
        if v is not None and pred(v):
            add(rid, line=ln, evidence=key + " = " + v)
    for rid, key, secs, lim in (("OPX-003", "ca_ttl", _SRV, float(CONFIG.get("max_ca_ttl_days", 1825)) * 86400),
                                ("OPX-004", "runinterval", _AGT, float(CONFIG.get("max_runinterval_h", 24)) * 3600)):
        v, ln, _s = ini.get(key, secs)
        sec = duration_seconds(v) if v is not None else None
        if sec is not None and sec > lim:
            add(rid, line=ln, evidence=key + " = " + str(v) + " (" + fmt_duration(sec) + " > " + fmt_duration(lim) + ")")
        if v is not None:
            summ[key] = v
    # ── agent → server connection ──────────────────────────────
    alt = ini.any("dns_alt_names")[0]
    for key in ("server", "server_list", "ca_server", "report_server"):
        v, ln, _s = ini.get(key, _AGT)
        if not v:
            continue
        if key in ("server", "server_list"):
            summ["server"] = v
        hosts = [h.rsplit(":", 1)[0] if h.count(":") == 1 else h for h in tls_list(v)]
        if any(is_ip_literal(h) for h in hosts) and not alt:
            add("OPX-007", line=ln, evidence=key + " = " + v + " (no dns_alt_names)")
    rep, url, (_u, urll, _s) = ini.any("reports")[0], ini.any("reporturl")[0], ini.any("reporturl")
    if url and url.lower().startswith("http://") and (rep is None or "http" in tls_list(rep)):
        add("OPX-009", line=urll, evidence="reporturl = " + url + (" / reports = " + rep if rep else ""))
    if rep:
        summ["reports"] = rep
    v, ln, _s = ini.any("http_proxy_password")
    if v and not is_reference(v):
        add("OPX-010", line=ln, evidence="http_proxy_password = " + mask_secret(v))
    nt = ini.get("node_terminus", _SRV)[0]
    ev, evl, _s = ini.get("external_nodes", _SRV)
    if nt and nt.lower() == "exec" and ev:
        ep = resolve_setting_path(t, ev.split()[0], confdir)
        if path_exists(ep) and (is_world_writable(ep) or is_group_writable(ep) or is_world_writable(ep.parent)):
            add("OPX-015", line=evl, evidence=t.disp(ep) + " mode " + mode_str(ep))
        summ["enc"] = ev
    sd = ini.any("ssldir")[0]
    sp = resolve_setting_path(t, sd, confdir) if sd else confdir / "ssl"
    if path_is_dir(sp):
        t.extra.append(("ssldir", sp))
    summ["ssldir"] = t.disp(sp)
    ff.extend(perm_findings(t, t.path, bool(ini.any("http_proxy_password")[0])))
    add("OPX-125", evidence=role + ", " + str(ini.keycount()) + " settings")
    return ff, summ
