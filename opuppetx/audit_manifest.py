from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .audit_hiera import _is_secret_key, _plain_secret_value
from .audit_target import Target, _adder, _begin, perm_findings
from .knowledge_base import _PRIVKEY_RE
from .puppet_dsl import Resource, mode_bits, pp_interpolates, pp_literal, pp_resources, pp_strip_comments
from .value_helpers import line_of, mask_secret, scan_tokens, tb, unquote

# ═══════════════════════════════════════════════════════════════
# Manifest (.pp) checks
# ═══════════════════════════════════════════════════════════════


_SEC_SERVICES = {"firewalld", "ufw", "iptables", "ip6tables", "auditd", "apparmor", "nftables", "fail2ban"}
_CURL_SH_RE = re.compile(r"\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(-?\w+\s+)*(ba|z|da|k)?sh\b")
_PASSWORD_ATTR_RE = re.compile(r"^(password|passwd|.*_password|.*_passwd|.*secret|.*_token|api_key|.*_api_key|bind_pw)$")

def _check_exec(r: Resource, d: str, ff: List[Dict[str, Any]]) -> None:
    add = _adder(ff, d)
    cmd = r.get("command") or (r.title if not r.attrs.get("command") else "")
    if r.get("command") is None:
        cmd_raw = '"' + r.title + '"' if "$" in r.title else "'" + r.title + "'"
        cmd_line = r.line
    else:
        cmd_raw = r.get("command") or ""
        cmd_line = r.aline("command")
    provider = unquote(r.get("provider") or "").lower()
    shown = re.sub(r"\s+", " ", unquote(cmd_raw))[:90]
    if _CURL_SH_RE.search(cmd_raw):
        add("OPX-082", line=cmd_line, evidence="exec " + shown)
    interp = [k for k in ("command", "onlyif", "unless", "creates") if pp_interpolates(r.get(k) or "")]
    if r.get("command") is None and "$" in r.title:
        interp.append("title")
    safe = re.search(r"shell_?escape|shellquote", cmd_raw or "")
    if interp and not safe:
        if provider == "shell":
            add("OPX-081", line=cmd_line, evidence="provider shell: " + shown)
        else:
            add("OPX-080", line=cmd_line, evidence=",".join(interp) + ": " + shown)
    if tb(unquote(r.get("logoutput") or "")) and re.search(r"pass(word)?|secret|token", cmd_raw or "", re.I):
        add("OPX-091", line=r.aline("logoutput"), evidence="logoutput => true on " + shown[:50])
    _ = cmd

def audit_manifest(t: Target) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff, d, add = _begin(t)
    text = t.text or ""
    clean = pp_strip_comments(text)
    res = pp_resources(clean)
    for r in res:
        rt = r.type
        if rt == "exec":
            _check_exec(r, d, ff)
        mode = r.get("mode")
        if mode is not None and rt in ("file", "concat", "concat::fragment", "archive"):
            mb = mode_bits(mode)
            if mb is not None and mb & 0o002:
                add("OPX-083", line=r.aline("mode"), evidence=rt + " " + r.title + " mode " + unquote(mode))
            if mb is not None and mb & 0o6000:
                add("OPX-088", line=r.aline("mode"), evidence=rt + " " + r.title + " mode " + unquote(mode))
        for attr in ("source", "source_url", "url", "baseurl", "location", "repo_url"):
            v = r.get(attr)
            if v and re.search(r"(?<![\w])['\"]?http://", v) and not re.search(r"http://(localhost|127\.0\.0\.1)", v):
                add("OPX-085", line=r.aline(attr), evidence=rt + " " + r.title + " " + attr + " => " + unquote(v)[:70])
        for attr, (val, ln) in r.attrs.items():
            if _PASSWORD_ATTR_RE.match(attr) and not attr.endswith("_hash"):
                lit = pp_literal(val)
                if lit is not None and _plain_secret_value(lit):
                    add("OPX-084", line=ln, evidence=rt + " " + r.title + " " + attr + " => " + mask_secret(lit))
        if rt in ("yumrepo", "zypprepo"):
            for attr in ("gpgcheck", "repo_gpgcheck"):
                v = unquote(r.get(attr) or "")
                if v.lower() in ("0", "false", "no"):
                    add("OPX-086", line=r.aline(attr), evidence=rt + " " + r.title + " " + attr + " => " + v)
        if rt in ("apt::source", "apt::ppa"):
            if tb(unquote(r.get("allow_unsigned") or "")):
                add("OPX-086", line=r.aline("allow_unsigned"), evidence=rt + " " + r.title + " allow_unsigned")
            tr = r.get("trusted") or ""
            if tb(unquote(tr)) or "trusted' => 'yes" in tr or "trusted => yes" in tr:
                add("OPX-086", line=r.aline("trusted"), evidence=rt + " " + r.title + " trusted")
        if rt == "service" and r.title.lower() in _SEC_SERVICES:
            e = unquote(r.get("ensure") or "").lower()
            en = unquote(r.get("enable") or "").lower()
            if e in ("stopped", "false") or en == "false":
                add("OPX-092", line=r.aline("ensure"), evidence="service " + r.title + " ensure " + (e or en))
        if rt == "notify" and re.search(r"\$\{?[a-z_:]*(password|secret|token)", r.title, re.I):
            add("OPX-091", line=r.line, evidence="notify " + r.title[:60])
    for m in re.finditer(r"(?m)^\s*\$([a-z_][a-z0-9_]*)\s*=\s*(['\"])(.*?)(?<!\\)\2", clean):
        if _is_secret_key(m.group(1)) and _plain_secret_value(m.group(3)) and \
                not (m.group(2) == '"' and "$" in m.group(3)):
            add("OPX-087", line=line_of(clean, m.start(1)), evidence="$" + m.group(1) + " = " + mask_secret(m.group(3)))
    for m in re.finditer(r"\bgenerate\s*\(([^)]*)\)", clean):
        if re.search(r"(?<!\\)\$", m.group(1)):
            add("OPX-090", line=line_of(clean, m.start()), evidence=re.sub(r"\s+", " ", m.group(0))[:80])
    for m in re.finditer(r"\b(warning|notice|info|err|alert|crit|emerg|debug)\s*\(\s*\"[^\"]*\$\{?[a-z_:]*(password|secret|token)", clean, re.I):
        add("OPX-091", line=line_of(clean, m.start()), evidence=m.group(0)[:60])
    for rx, label in ((r"SELINUX\s*=\s*disabled", "SELINUX=disabled"), (r"\bmode\s*=>\s*['\"](disabled|permissive)['\"]", "selinux mode"),
                      (r"PermitRootLogin['\"]?\s*(=>|,|\s)\s*['\"]?yes", "PermitRootLogin yes"), (r"setenforce\s+0", "setenforce 0")):
        for m in re.finditer(rx, clean):
            if label == "selinux mode" and "selinux" not in clean[max(0, m.start() - 200):m.start()].lower():
                continue
            add("OPX-092", line=line_of(clean, m.start()), evidence=label)
    if _PRIVKEY_RE.search(text):
        m = _PRIVKEY_RE.search(text)
        add("OPX-074", line=line_of(text, m.start() if m else 0), evidence="PEM private key in manifest")
    ff.extend(scan_tokens(text, d))
    ff.extend(perm_findings(t, t.path, False))
    add("OPX-125", evidence="manifest, " + str(len(res)) + " resources")
    return ff, {"role": "Puppet manifest", "resources": len(res),
                "exec": sum(1 for r in res if r.type == "exec"), "file": sum(1 for r in res if r.type == "file")}
