from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .audit_target import Target, _begin, _note_errors, perm_findings
from .hocon_parser import HObj, hget, hline, parse_hocon
from .value_helpers import host_scope, legacy_tls, scan_tokens, tb, weak_ciphers

# ═══════════════════════════════════════════════════════════════
# auth.conf / puppetserver / ca / webserver checks
# ═══════════════════════════════════════════════════════════════


_AUTH_CRIT_CATALOG = re.compile(r"/puppet/v[34]/catalog")
_AUTH_CERT_STATUS = re.compile(r"/puppet-ca/v1/certificate_status(es)?\b|/puppet-ca/v1/clean|" r"/puppet-ca/v1/(sign|generate)")
_AUTH_SENSITIVE = re.compile(r"/puppet/v3/(node|facts|report|environment_classes|environment_modules)|"
                             r"/puppet-admin-api|/puppet/v4/catalog|/pdb/|/puppet/v3/file_(content|metadata)s?/"
                             r"(?!modules|plugins|pluginfacts|locales|tasks)|/v1/environment_cache")
_AUTH_PUBLIC_OK = re.compile(r"/puppet-ca/v1/(certificate|certificate_request|certificate_revocation_list)(/|$|\b)|" r"/status/v1/simple")

def _allow_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(_allow_list(x))
        return out
    if isinstance(v, dict):
        return ["{" + ",".join(sorted(str(k) for k in v)) + "}"]
    return [str(v).strip()]

def _norm_path(p: str) -> str:
    return p.replace("\\/", "/")

def audit_authconf(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    text = t.text or ""
    if "authorization" not in text and re.search(r"^\s*path\s+\S", text, re.M):
        return _legacy_auth(t)
    ff, d, add = _begin(t)
    doc, errs = parse_hocon(text)
    _note_errors(add, errs, 5)
    rules = hget(doc, "authorization.rules", [])
    if not isinstance(rules, list):
        rules = []
    has_deny_all = False
    catalog_ok = False
    for r in rules:
        if not isinstance(r, dict):
            continue
        name = str(r.get("name", "?"))
        mr = r.get("match-request") if isinstance(r.get("match-request"), dict) else {}
        path = _norm_path(str(mr.get("path", "")))
        ptype = str(mr.get("type", "path"))
        ln = getattr(r, "line", 0) or hline(r, "allow")
        allow = _allow_list(r.get("allow"))
        deny = _allow_list(r.get("deny"))
        unauth = tb(r.get("allow-unauthenticated")) is True
        star = "*" in allow
        ev = name + " → " + path + " (" + ptype + ")"
        catch_all = path in ("/", "^/", ".*", "^.*", "^/.*", "^/.*$") or (ptype == "regex" and path in ("", "^"))
        if catch_all and "*" in deny:
            has_deny_all = True
        if catch_all and (star or unauth):
            add("OPX-044", line=ln, evidence=ev + (" allow-unauthenticated" if unauth else " allow *"))
            continue
        if unauth:
            if _AUTH_CRIT_CATALOG.search(path) or _AUTH_CERT_STATUS.search(path) or _AUTH_SENSITIVE.search(path):
                add("OPX-042", line=ln, evidence=ev + " allow-unauthenticated: true")
            continue
        if _AUTH_CRIT_CATALOG.search(path):
            if star:
                add("OPX-040", line=ln, evidence=ev + " allow: \"*\"")
            elif "$1" in allow:
                catalog_ok = True
            continue
        if _AUTH_CERT_STATUS.search(path):
            if star:
                add("OPX-041", line=ln, evidence=ev + " allow: \"*\"")
            continue
        if star and _AUTH_SENSITIVE.search(path) and not _AUTH_PUBLIC_OK.search(path):
            add("OPX-043", line=ln, evidence=ev + " allow: \"*\"")
    if catalog_ok and not any(f["rule"] in ("OPX-040", "OPX-042") for f in ff):
        add("OPX-049", evidence="catalog rule allow: \"$1\"")
    if rules and not has_deny_all:
        add("OPX-045", evidence=str(len(rules)) + " rules, no final deny \"*\"")
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence="auth.conf (HOCON), " + str(len(rules)) + " rules")
    return ff, {"role": "auth.conf (HOCON)", "rules": len(rules), "default_deny": has_deny_all}


def _legacy_auth(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Puppet 3 style auth.conf: path / auth / allow stanzas."""
    ff, _d, add = _begin(t)
    cur, mode = "", "yes"
    for n, raw in enumerate((t.text or "").splitlines(), 1):
        m = re.match(r"\s*(path|auth(?:enticated)?|allow)\s+(?:~\s+)?(.*?)\s*$", raw)
        if not m:
            continue
        if m.group(1) == "path":
            cur, mode = m.group(2), "yes"
        elif m.group(1).startswith("auth"):
            mode = m.group(2).lower()
        elif "*" in [x.strip() for x in m.group(2).split(",")]:
            add("OPX-046", line=n, evidence="path " + cur + " auth " + mode + " allow *",
                severity="critical" if mode in ("any", "no", "off") else None)
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence="legacy auth.conf")
    return ff, {"role": "auth.conf (legacy)"}

def audit_serverconf(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    doc, errs = parse_hocon(t.text or "")
    _note_errors(add, errs, 5)
    summ: Dict[str, Any] = {"role": t.path.name}
    ca = hget(doc, "certificate-authority")
    if isinstance(ca, dict):
        for key, fact in (("allow-subject-alt-names", "allow_san"), ("allow-authorization-extensions", "allow_authz")):
            if tb(ca.get(key)):
                ln = ca.lines.get(key, 0) if isinstance(ca, HObj) else 0
                add("OPX-037", line=ln, evidence="certificate-authority." + key + ": true")
                t.facts.setdefault(fact, []).append((d, ln))
                summ[key] = True
    pa = hget(doc, "puppet-admin")
    if isinstance(pa, dict):
        if tb(pa.get("authorization-required")) is False:
            add("OPX-047", line=hline(doc, "puppet-admin.authorization-required"), evidence="puppet-admin.authorization-required: false")
        wl = _allow_list(pa.get("client-whitelist"))
        if "*" in wl:
            add("OPX-047", line=hline(doc, "puppet-admin.client-whitelist"), evidence="puppet-admin.client-whitelist: [\"*\"]")
    if tb(hget(doc, "authorization-required")) is False:
        add("OPX-047", line=hline(doc, "authorization-required"), evidence="authorization-required: false")
    for hp in ("http-client.ssl-protocols",):
        v = hget(doc, hp)
        if v is not None and legacy_tls(v):
            add("OPX-051", line=hline(doc, hp), evidence=hp + ": " + ",".join(legacy_tls(v)))
    ws = hget(doc, "webserver")
    servers: List[Tuple[str, Any]] = []
    if isinstance(ws, dict):
        if any(k in ws for k in ("ssl-port", "port", "ssl-host", "host", "client-auth")):
            servers.append(("webserver", ws))
        for k, v in ws.items():
            if isinstance(v, dict) and any(x in v for x in ("ssl-port", "port", "ssl-host", "host")):
                servers.append(("webserver." + k, v))
    for name, s in servers:
        lines = getattr(s, "lines", {})
        if "port" in s:
            host = str(s.get("host", "0.0.0.0"))
            if host_scope(host) != "loopback":
                add("OPX-050", line=lines.get("port", 0), evidence=name + " host " + host + " port " + str(s.get("port")))
        if "ssl-protocols" in s and legacy_tls(s["ssl-protocols"]):
            add("OPX-051", line=lines.get("ssl-protocols", 0), evidence=name + ".ssl-protocols " + ",".join(legacy_tls(s["ssl-protocols"])))
        if "cipher-suites" in s and weak_ciphers(s["cipher-suites"]):
            add("OPX-053", line=lines.get("cipher-suites", 0), evidence=",".join(weak_ciphers(s["cipher-suites"]))[:80])
        ca_ = str(s.get("client-auth", "want")).lower()
        if ca_ == "none":
            add("OPX-052", line=lines.get("client-auth", 0), evidence=name + ".client-auth: none")
        summ[name] = "ssl-port " + str(s.get("ssl-port", "-")) + (" port " + str(s["port"]) if "port" in s else "")
    text = t.text or ""
    ff.extend(scan_tokens(text, d))
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence=t.path.name + " (HOCON), " + str(len(doc)) + " top-level keys")
    return ff, summ
