from __future__ import annotations

from typing import List, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# Knowledge base
# ═══════════════════════════════════════════════════════════════


_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK)", re.I)

_LEGACY_TLS_RE = re.compile(r"^(sslv[23]|tlsv1(\.[01])?|tls1(\.[01])?|tlsv1_[01])$", re.I)

_SECRET_KEY_RE = re.compile(r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|"
    r"access[_-]?key|client[_-]?secret|bind[_-]?pw|psk|shared[_-]?key)", re.I)

_NOT_SECRET_KEY_RE = re.compile(r"(_|-)(file|path|dir|age|length|len|min|max|policy|enabled|enable|expire|expiry|days|type|algorithm|"
    r"user|username|name|url|uri|hash|encrypted|crypted|mode|owner|group|source|ttl|rounds|warn|complexity|"
    r"retries|history|lookup|backend|env|var|header|required)$", re.I)

_CRYPT_HASH_RE = re.compile(r"^(\$(1|2[abxy]?|5|6|y|7|argon2(id|i)?|sha1)\$|\{SSHA\}|\{CRYPT\}|\*$|!)")

_TOKEN_PATTERNS: List[Tuple[str, str, "re.Pattern[str]"]] = [("OPX-075", "AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("OPX-075", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("OPX-128", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("OPX-128", "GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("OPX-128", "Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),]

_PRIVKEY_RE = re.compile(r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")

_URL_CRED_RE = re.compile(r"\b([a-z][a-z0-9+.\-]*://)([^/@\s:'\"]+):([^/@\s'\"]+)@", re.I)
_URL_TOKEN_RE = re.compile(r"\bhttps?://(gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_\-]{10,}|x-access-token:[^@\s]+|oauth2:[^@\s]+)@", re.I)

_SKIP_DIRS: Set[str] = {".git", ".svn", ".hg", "node_modules", "__pycache__", ".bundle", "vendor", ".tox", "proc", "sys", "dev", "run", ".cache"}

_SCAN_BASES: Tuple[str, ...] = ("/etc/puppetlabs", "/etc/puppet", "/opt/puppetlabs/server/data/puppetserver",
                                "/var/lib/puppet", "/etc/r10k.yaml", "/srv", "/opt/puppet", "/root/.eyaml", "/etc/eyaml")
