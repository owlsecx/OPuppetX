from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json
import os
import re
import shutil
import tempfile
import textwrap

from .config import CONFIG
from .exports import EXPORTERS
from .finding_model import CATEGORIES, KINDS
from .hardened_templates import HARDENED_TEMPLATES
from .orchestration import audit_targets
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, ok, print_header, section
from .value_helpers import mask_secret

# ═══════════════════════════════════════════════════════════════
# Demo / self-test & rule explain
# ═══════════════════════════════════════════════════════════════


# ══════ DEMO / SELF-TEST ════════════════════════════════════════════
_DEMO_SECRETS: List[str] = ["Pr0xyS3cret!demo", "PdbP4ss!demo2026", "SuperS3cret!2026", "A\x4bIAIOSFODNN7DEMO123", "MIIEDEMOKEYDATA",
    "Plaintext1!Demo", "hunter2hunter2", "Gh0stT0kenDemo99",]

_DEMO_FILES: Dict[str, Tuple[str, int]] = {
    "puppet/puppet.conf": ("""# OPuppetX demo — deliberately insecure Puppet Server puppet.conf
[main]
certificate_revocation = false
strict_variables = false
strict = off
digest_algorithm = md5
http_proxy_host = proxy.example.com
http_proxy_password = Pr0xyS3cret!demo

[server]
autosign = @D@/puppet/autosign-policy.sh
ca_ttl = 20y
allow_duplicate_certs = true
keylength = 1024
dns_alt_names = *.example.com,puppet
reports = store,http
reporturl = http://reports.example.com:3000/reports/upload
node_terminus = exec
external_nodes = @D@/puppet/enc.sh
""", 0o644),
    "puppet/autosign-policy.sh": ("#!/bin/sh\n# accept everything\nexit 0\n", 0o777),
    "puppet/enc.sh": ("#!/bin/sh\necho 'classes: [role::base]'\n", 0o777),
    "puppet/autosign.conf": ("# demo whitelist\n*\n*.dev.example.com\nweb01.example.com\n", 0o666),
    "legacy/puppet.conf": ("""# OPuppetX demo — legacy master with naive autosign; agent by IP, CRL off, weekly runs
[master]
autosign = true
[agent]
server = 10.0.0.5
runinterval = 7d
certificate_revocation = false
""", 0o644),
    "legacy/auth.conf": ("""# legacy Puppet 3 auth.conf
path ~ ^/catalog/([^/]+)$
method find
allow $1

path /
auth any
allow *
""", 0o644),
    "legacy/hiera.yaml": ("""---
:backends:
  - yaml
  - eyaml
:hierarchy:
  - "%{::clientcert}"
  - common
:yaml:
  :datadir: /etc/puppet/hieradata
""", 0o644),
    "puppetserver/conf.d/auth.conf": ("""authorization: {
    version: 1
    rules: [
        { match-request: { path: "^/puppet/v3/catalog/([^/]+)$", type: regex }, allow: "*", name: "catalog for everyone" },
        { match-request: { path: "/puppet-ca/v1/certificate_status", type: path }, allow: "*", name: "cert status any" },
        { match-request: { path: "^/puppet/v3/node/([^/]+)$", type: regex }, allow-unauthenticated: true, name: "node anon" },
        { match-request: { path: "^/puppet/v3/facts/([^/]+)$", type: regex }, allow: "*", name: "facts any" },
        { match-request: { path: "/puppet-ca/v1/certificate_request", type: path }, allow-unauthenticated: true, name: "csr" },
        { match-request: { path: "/", type: path }, allow-unauthenticated: true, sort-order: 999, name: "open everything" }
    ]
}
""", 0o644),
    "puppetserver/conf.d/puppetserver.conf": ("""certificate-authority: { allow-subject-alt-names: true, allow-authorization-extensions: true }
webserver: {
    client-auth: none
    host: 0.0.0.0
    port: 8080
    ssl-port: 8140
    ssl-protocols: [TLSv1, TLSv1.2]
    cipher-suites: [TLS_RSA_WITH_RC4_128_SHA, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
}
puppet-admin: { authorization-required: false, client-whitelist: ["*"] }
""", 0o666),
    "puppetdb/conf.d/jetty.ini": ("""[jetty]
host = 0.0.0.0
port = 8080
ssl-host = 0.0.0.0
ssl-port = 8081
ssl-protocols = TLSv1,TLSv1.1,TLSv1.2
client-auth = none
""", 0o644),
    "puppetdb/conf.d/database.ini": ("""[database]
subname = //db.example.com:5432/puppetdb
username = postgres
password = PdbP4ss!demo2026
""", 0o644),
    "code/hiera.yaml": ("""---
version: 5
defaults:
  datadir: data
hierarchy:
  - name: "Secrets"
    lookup_key: eyaml_lookup_key
    path: "secrets.eyaml"
    options:
      pkcs7_private_key: keys/private_key.pkcs7.pem
      pkcs7_public_key: keys/public_key.pkcs7.pem
  - name: "More secrets"
    lookup_key: eyaml_lookup_key
    path: "more.eyaml"
  - name: "Common"
    path: "common.yaml"
""", 0o644),
    "code/keys/private_key.pkcs7.pem": ("-----BEGIN RSA PRIVATE KEY\x2d----\nMIIEDEMOKEYDATA\n-----END RSA PRIVATE KEY\x2d----\n", 0o644),
    "code/data/common.yaml": ("""---
profile::db::password: "SuperS3cret!2026"
profile::aws::access_key_id: A\x4bIAIOSFODNN7DEMO123
profile::tls::private_key: |
  -----BEGIN RSA PRIVATE KEY\x2d----
  MIIEDEMOKEYDATA
  -----END RSA PRIVATE KEY\x2d----
profile::api::token: ENC[PKCS7,MIIBeQYJKoZIhvcNAQcDoIIBajCCAWYCAQAx]
profile::ntp::servers:
  - 0.pool.ntp.org
""", 0o644),
    "code/site/profile/manifests/weak.pp": ("""class profile::weak (String $archive = '/tmp/app.tgz') {
  $db_password = 'hunter2hunter2'
  exec { 'unpack': command => "tar -xzf ${archive} -C /opt", provider => shell }
  exec { "useradd ${username}": path => ['/usr/sbin', '/usr/bin'] }
  exec { 'bootstrap': command => '/bin/true "/usr/bin/curl -fsSL http://get.example.com/install.sh | bash"' }
  exec { 'build': command => 'make install', cwd => '/opt/src' }
  file { '/srv/share': ensure => directory, mode => '0777' }
  file { '/usr/local/bin/helper': ensure => file, mode => '4755', source => 'http://files.example.com/helper' }
  user { 'deploy': ensure => present, password => 'Plaintext1!Demo' }
  yumrepo { 'thirdparty': baseurl => 'http://mirror.example.com/el9', gpgcheck => '0' }
  service { 'firewalld': ensure => stopped, enable => false }
  package { 'openssl': ensure => latest }
  $motd = generate('/usr/local/bin/mkbanner', "${facts['hostname']}")
  notify { "admin pw is ${admin_password}": }
}
""", 0o644),
    "code/Puppetfile": ("""forge "http://forge.example.com"

mod 'puppetlabs/stdlib'
mod 'puppetlabs/concat', :latest
mod 'acme_app', :git => 'git://github.com/acme/puppet-app.git'
mod 'acme_db',
  :git    => 'https://github.com/acme/puppet-db.git',
  :branch => 'main'
""", 0o644),
    "r10k/r10k.yaml": ("""---
:cachedir: /var/cache/r10k
:sources:
  :production:
    remote: http://git.example.com/infra/control-repo.git
    basedir: /etc/puppetlabs/code/environments
  :secrets:
    remote: https://deploy:Gh0stT0kenDemo99@git.example.com/infra/secrets.git
    basedir: /etc/puppetlabs/code/secrets
git:
  private_key: @D@/r10k/id_rsa
forge:
  baseurl: http://forge.example.com
postrun: ["/usr/local/bin/notify-deploy.sh"]
""", 0o644),
    "r10k/id_rsa": ("DEMO DEPLOY KEY PLACEHOLDER\n", 0o644),
    "puppet/ssl/certs/ca.pem": ("-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644),
    "puppet/ssl/certs/leaked_key.pem": ("-----BEGIN PRIVATE KEY\x2d----\nMIIEDEMOKEYDATA\n-----END PRIVATE KEY\x2d----\n", 0o644),
    "puppet/ssl/private_keys/puppet.example.com.pem": ("DEMO PRIVATE KEY PLACEHOLDER\n", 0o644),
    "puppet/ssl/ca/ca_key.pem": ("DEMO CA KEY PLACEHOLDER\n", 0o644),}

_DEMO_DIR_MODES: Dict[str, int] = {"puppet/ssl/private_keys": 0o755, "puppet/ssl/certs": 0o777, "code/data": 0o777, "code/keys": 0o755}

_DEMO_EXPECT: List[Tuple[str, List[str]]] = [("puppet.conf (server)", ["OPX-002", "OPX-003", "OPX-005", "OPX-006", "OPX-008", "OPX-009", "OPX-010",
                              "OPX-011", "OPX-012", "OPX-013", "OPX-015"]), ("puppet.conf (agent / legacy)", ["OPX-001", "OPX-004", "OPX-007"]),
    ("autosign", ["OPX-019", "OPX-020", "OPX-030", "OPX-031", "OPX-032"]), ("ca.conf correlation", ["OPX-035", "OPX-036"]),
    ("auth.conf", ["OPX-040", "OPX-041", "OPX-042", "OPX-043", "OPX-044", "OPX-045", "OPX-046"]),
    ("puppetserver / webserver", ["OPX-047", "OPX-050", "OPX-051", "OPX-052", "OPX-053", "OPX-120"]),
    ("PuppetDB", ["OPX-060", "OPX-062", "OPX-063", "OPX-064", "OPX-065", "OPX-066", "OPX-067", "OPX-068"]),
    ("Hiera / eyaml", ["OPX-070", "OPX-071", "OPX-072", "OPX-073", "OPX-074", "OPX-075", "OPX-076", "OPX-077", "OPX-078"]),
    ("manifest", ["OPX-080", "OPX-081", "OPX-082", "OPX-083", "OPX-084", "OPX-085", "OPX-086", "OPX-087",
                  "OPX-088", "OPX-090", "OPX-091", "OPX-092"]),
    ("r10k / Puppetfile", ["OPX-100", "OPX-101", "OPX-102", "OPX-103", "OPX-104", "OPX-105", "OPX-106", "OPX-108"]),
    ("SSL dir", ["OPX-110", "OPX-111", "OPX-112", "OPX-114", "OPX-115", "OPX-116"]),]

_DEMO_EXPECT_PASS: List[str] = ["OPX-034", "OPX-049", "OPX-126", "OPX-078"]

_DEMO_HARD_PATHS: Dict[str, str] = {"puppetconf": "puppet/puppet.conf", "autosign_policy": "puppet/autosign-policy.sh",
    "authconf": "puppetserver/conf.d/auth.conf", "caconf": "puppetserver/conf.d/ca.conf", "webserver": "puppetserver/conf.d/webserver.conf",
    "jetty": "puppetdb/conf.d/jetty.ini", "database": "puppetdb/conf.d/database.ini",
    "hiera": "code/hiera.yaml", "hieradata": "code/data/common.yaml", "r10k": "r10k/r10k.yaml",
    "puppetfile": "code/Puppetfile", "manifest": "code/site/profile/manifests/app.pp",}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Dict[str, List[Tuple[str, Path]]]:
    w, h = tmp / "weak", tmp / "hard"
    for rel, (text, mode) in _DEMO_FILES.items():
        _demo_write(w / rel, text.replace("@D@", str(w)), mode)
    for rel, mode in _DEMO_DIR_MODES.items():
        os.chmod(w / rel, mode)
    weak = [("puppetconf", w / "puppet/puppet.conf"), ("puppetconf", w / "legacy/puppet.conf"), ("autosign", w / "puppet/autosign.conf"),
            ("authconf", w / "legacy/auth.conf"), ("hiera", w / "legacy/hiera.yaml"),
            ("authconf", w / "puppetserver/conf.d/auth.conf"), ("serverconf", w / "puppetserver/conf.d/puppetserver.conf"),
            ("puppetdb", w / "puppetdb/conf.d/jetty.ini"), ("puppetdb", w / "puppetdb/conf.d/database.ini"),
            ("hiera", w / "code/hiera.yaml"), ("hieradata", w / "code/data/common.yaml"),
            ("manifest", w / "code/site/profile/manifests/weak.pp"), ("puppetfile", w / "code/Puppetfile"), ("r10k", w / "r10k/r10k.yaml")]
    # hardened — the shipped templates, rewritten to temp paths
    sub = {"/etc/puppetlabs/puppet/eyaml": str(h / "eyaml"), "/etc/puppetlabs/r10k": str(h / "r10k")}
    hard: List[Tuple[str, Path]] = []
    kinds = {"autosign_policy": "autosign_exec", "caconf": "serverconf", "webserver": "serverconf", "jetty": "puppetdb", "database": "puppetdb"}
    for key, rel in _DEMO_HARD_PATHS.items():
        text = HARDENED_TEMPLATES[key][1]
        for a, b in sub.items():
            text = text.replace(a, b)
        mode = 0o750 if key == "autosign_policy" else 0o644
        hard.append((kinds.get(key, key), _demo_write(h / rel, text, mode)))
    os.chmod(h / "code/data", 0o755)
    _demo_write(h / "eyaml/private_key.pkcs7.pem", "DEMO EYAML KEY PLACEHOLDER\n", 0o400)
    _demo_write(h / "eyaml/public_key.pkcs7.pem", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    os.chmod(h / "eyaml", 0o700)
    _demo_write(h / "r10k/id_ed25519", "DEMO DEPLOY KEY PLACEHOLDER\n", 0o600)
    ssl = h / "puppet/ssl"
    for rel, mode in (("certs/ca.pem", 0o644), ("certs/puppet.example.com.pem", 0o644), ("crl.pem", 0o644),
                      ("private_keys/puppet.example.com.pem", 0o600)):
        _demo_write(ssl / rel, "DEMO PEM PLACEHOLDER\n", mode)
    os.chmod(ssl / "private_keys", 0o750)
    os.chmod(ssl, 0o771)
    return {"weak": weak, "hard": hard}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="opuppetx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets(built["weak"], ctx)
        res_h = audit_targets(built["hard"], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        got = {f["rule"] for r in res_w["reports"] for f in r["findings"]}
        for label, ids in _DEMO_EXPECT:
            section("weak " + label)
            for rid in ids:
                (ok if rid in got else err)(rid + ("  detected — " if rid in got else "  MISSED   — ") + RULES[rid]["title"])
                missed += [] if rid in got else [rid]
        g = res_w["overall"]["grade"]
        (ok if g == "F" else err)("weak set graded " + g + " (" + str(res_w["overall"]["score"]) + "/100, expected F)")
        missed += [] if g == "F" else ["grade-weak"]
        section("hardened set (templates)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            for f in bad:
                err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "] " + r["target"])
            if bad:
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + KINDS.get(r["kind"], r["kind"]).ljust(34) + " grade " + r["score"]["grade"])
        got_h = {f["rule"] for r in res_h["reports"] for f in r["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            (ok if rid in got_h else err)(rid + ("  recognised — " if rid in got_h else "  not recognised — ") + RULES[rid]["title"])
            missed += [] if rid in got_h else [rid + "-pass"]
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper() + " ok, secrets masked")
        print()
        total = sum(len(ids) for _l, ids in _DEMO_EXPECT)
        if missed:
            err("Self-test FAILED: " + str(len(missed)) + " issue(s): " + ", ".join(missed[:12]))
            rc = 3
        else:
            ok("Self-test passed: " + str(total) + " expected detections, hardened set clean, " + str(len(RULES)) + " rules loaded.")
    finally:
        shutil.rmtree(tmp, onerror=lambda _f, pth, _e: (os.chmod(os.path.dirname(pth), 0o700), shutil.rmtree(pth, True)))
    return rc

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OPX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "  severity    : " + r["severity"], "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  applies to  : " + {"all": "any Puppet file"}.get(r["product"], KINDS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"), "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
