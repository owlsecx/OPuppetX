from __future__ import annotations

from typing import Dict, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# Hardened templates
# ═══════════════════════════════════════════════════════════════


# ══════ HARDENED TEMPLATES ══════════════════════════════════════════
HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "puppetconf": ("puppet.conf", """# OPuppetX hardened puppet.conf — /etc/puppetlabs/puppet/puppet.conf
[main]
certname = puppet.example.com
server = puppet.example.com
certificate_revocation = chain
strict_variables = true
strict = error
digest_algorithm = sha256
supported_checksum_types = sha256,sha384,sha512
log_level = notice
[server]
autosign = false
ca_ttl = 5y
allow_duplicate_certs = false
keylength = 4096
dns_alt_names = puppet,puppet.example.com
reports = puppetdb
storeconfigs = true
storeconfigs_backend = puppetdb
environment_timeout = 5m
[agent]
runinterval = 30m
usecacheonfailure = true
"""),
    "autosign_policy": ("autosign-policy.sh", """#!/bin/sh
# OPuppetX hardened autosign policy — validates a pre-shared challengePassword.
# Enable with:  autosign = /etc/puppetlabs/puppet/autosign-policy.sh   (chmod 0750, owner root:puppet)
# Puppet passes the certname as $1 and the PEM CSR on stdin.
set -eu
CERTNAME="$1"
PSK_FILE=/etc/puppetlabs/puppet/autosign_psk
CSR=$(cat)
EXPECTED=$(cat "$PSK_FILE")
GOT=$(printf '%s' "$CSR" | /usr/bin/openssl req -noout -text | sed -n 's/^ *challengePassword *: *//p' | tr -d '\\r')
case "$CERTNAME" in
  *.prod.example.com) ;;
  *) exit 1 ;;
esac
[ -n "$GOT" ] && [ "$GOT" = "$EXPECTED" ] && exit 0
exit 1
"""),
    "authconf": ("auth.conf", """# OPuppetX hardened auth.conf — /etc/puppetlabs/puppetserver/conf.d/auth.conf
authorization: {
    version: 1
    rules: [
        { match-request: { path: "^/puppet/v3/catalog/([^/]+)$", type: regex, method: [get, post] }
          allow: "$1", sort-order: 500, name: "puppetlabs v3 catalog from agents" },
        { match-request: { path: "^/puppet/v3/node/([^/]+)$", type: regex, method: get }
          allow: "$1", sort-order: 500, name: "puppetlabs node" },
        { match-request: { path: "^/puppet/v3/report/([^/]+)$", type: regex, method: put }
          allow: "$1", sort-order: 500, name: "puppetlabs report" },
        { match-request: { path: "/puppet/v3/file", type: path }, allow: "*", sort-order: 500, name: "puppetlabs file" },
        { match-request: { path: "/puppet/v3/environments", type: path, method: get }
          allow: "*", sort-order: 500, name: "puppetlabs environments" },
        { match-request: { path: "/puppet-ca/v1/certificate_status", type: path, method: [get, put, delete] }
          allow: { extensions: { pp_cli_auth: "true" } }, sort-order: 500, name: "puppetlabs cert status" },
        { match-request: { path: "/puppet-ca/v1/certificate_revocation_list/ca", type: path, method: get }
          allow-unauthenticated: true, sort-order: 500, name: "puppetlabs crl" },
        { match-request: { path: "/puppet-ca/v1/certificate/", type: path, method: get }
          allow-unauthenticated: true, sort-order: 500, name: "puppetlabs certificate" },
        { match-request: { path: "/puppet-ca/v1/certificate_request", type: path, method: [get, put] }
          allow-unauthenticated: true, sort-order: 500, name: "puppetlabs csr" },
        { match-request: { path: "/status/v1/simple", type: path, method: get }
          allow-unauthenticated: true, sort-order: 500, name: "puppetlabs status simple" },
        { match-request: { path: "/", type: path }, deny: "*", sort-order: 999, name: "puppetlabs deny all" }
    ]
}
"""),
    "caconf": ("ca.conf", """# OPuppetX hardened ca.conf — /etc/puppetlabs/puppetserver/conf.d/ca.conf
certificate-authority: {
    # never let requesters choose SANs or authorization extensions
    allow-subject-alt-names: false
    allow-authorization-extensions: false
    enable-infra-crl: true
    allow-auto-renewal: true
    auto-renewal-cert-ttl: "90d"
}
"""),
    "webserver": ("webserver.conf", """# OPuppetX hardened webserver.conf — /etc/puppetlabs/puppetserver/conf.d/webserver.conf
webserver: {
    access-log-config: /etc/puppetlabs/puppetserver/request-logging.xml
    client-auth: want
    ssl-host: 0.0.0.0
    ssl-port: 8140
    ssl-protocols: [TLSv1.3, TLSv1.2]
    cipher-suites: [TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]
}
"""),
    "jetty": ("jetty.ini", """# OPuppetX hardened PuppetDB jetty.ini — /etc/puppetlabs/puppetdb/conf.d/jetty.ini
[jetty]
# cleartext listener only on loopback (local tooling / health checks)
host = 127.0.0.1
port = 8080
ssl-host = 0.0.0.0
ssl-port = 8081
ssl-key = /etc/puppetlabs/puppetdb/ssl/private.pem
ssl-cert = /etc/puppetlabs/puppetdb/ssl/public.pem
ssl-ca-cert = /etc/puppetlabs/puppetdb/ssl/ca.pem
ssl-crl-path = /etc/puppetlabs/puppetdb/ssl/crl.pem
ssl-protocols = TLSv1.3,TLSv1.2
client-auth = need

[puppetdb]
certificate-allowlist = /etc/puppetlabs/puppetdb/certificate-allowlist
"""),
    "database": ("database.ini", """# OPuppetX hardened PuppetDB database.ini — certificate auth, TLS verify-full, no password
[database]
subname = //pg.example.com:5432/puppetdb?ssl=true&sslmode=verify-full&sslrootcert=/etc/puppetlabs/puppetdb/ssl/ca.pem&sslcert=/etc/puppetlabs/puppetdb/ssl/pg-client.pem&sslkey=/etc/puppetlabs/puppetdb/ssl/pg-client.pk8
username = puppetdb
gc-interval = 60
node-ttl = 14d
node-purge-ttl = 14d
"""),
    "hiera": ("hiera.yaml", """---
# OPuppetX hardened hiera.yaml (environment layer) — eyaml keys live OUTSIDE the code tree
version: 5
defaults:
  datadir: data
  data_hash: yaml_data
hierarchy:
  - name: "Encrypted secrets"
    lookup_key: eyaml_lookup_key
    paths:
      - "secrets/nodes/%{trusted.certname}.eyaml"
      - "secrets/common.eyaml"
    options:
      pkcs7_private_key: /etc/puppetlabs/puppet/eyaml/private_key.pkcs7.pem
      pkcs7_public_key: /etc/puppetlabs/puppet/eyaml/public_key.pkcs7.pem
  - name: "Per-node data"
    path: "nodes/%{trusted.certname}.yaml"
  - name: "Common data"
    path: "common.yaml"
"""),
    "hieradata": ("common.yaml", """---
# OPuppetX hardened hieradata — secrets only as eyaml ENC blocks, exposed as Sensitive
profile::db::user: puppetdb_app
profile::db::password: >
    ENC[PKCS7,MIIBiQYJKoZIhvcNAQcDoIIBejCCAXYCAQAxggEhMIIBHQIBADAFMAACAQEwDQYJKoZIhvcNAQEBBQAEggEA]
lookup_options:
  '^profile::.*::password$':
    convert_to: Sensitive
profile::ntp::servers:
  - 0.pool.ntp.org
  - 1.pool.ntp.org
"""),
    "r10k": ("r10k.yaml", """---
# OPuppetX hardened r10k.yaml — SSH remotes, deploy key 0600, HTTPS forge
cachedir: /opt/puppetlabs/server/data/puppetserver/r10k
sources:
  production:
    remote: git@git.example.com:infra/control-repo.git
    basedir: /etc/puppetlabs/code/environments
git:
  private_key: /etc/puppetlabs/r10k/id_ed25519
forge:
  baseurl: https://forgeapi.puppet.com
"""),
    "puppetfile": ("Puppetfile", """# OPuppetX hardened Puppetfile — every module pinned, HTTPS / SSH sources only
forge 'https://forgeapi.puppet.com'

mod 'puppetlabs/stdlib', '9.6.0'
mod 'puppetlabs/concat', '9.0.2'
mod 'puppetlabs/puppetdb', '8.1.0'

mod 'internal_profile',
  git: 'https://git.example.com/infra/puppet-profile.git',
  tag: 'v2.3.1'
"""),
    "manifest": ("profile_app.pp", """# OPuppetX hardened manifest example
class profile::app (
  String $archive,
  Sensitive[String] $db_password = lookup('profile::app::db_password'),
) {
  file { '/etc/app/app.conf':
    ensure  => file, owner => 'root', group => 'app', mode => '0640',
    content => epp('profile/app.conf.epp', { 'db_password' => $db_password }),
  }
  exec { 'extract-app':
    command => ['/usr/bin/tar', '-xzf', $archive, '-C', '/opt/app'],
    creates => '/opt/app/bin/app',
    path    => ['/usr/bin', '/bin'],
  }
  file { '/opt/app/installer.sh':
    ensure         => file, mode => '0750', checksum => 'sha256',
    source         => 'https://artifacts.example.com/app/installer.sh',
    checksum_value => '3f0e1c9a2b7d4e6f8a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677',
  }
  yumrepo { 'app':
    baseurl => 'https://repo.example.com/el9/', gpgcheck => 1, gpgkey => 'https://repo.example.com/RPM-GPG-KEY-app',
  }
  user { 'app': ensure => present, password => Sensitive(lookup('profile::app::user_hash')) }
  package { 'app': ensure => '2.3.1' }
}
"""),
}

_TEMPLATE_ALIASES: Dict[str, str] = {"puppet.conf": "puppetconf", "auth.conf": "authconf", "ca.conf": "caconf",
                                     "autosign": "autosign_policy", "webserver.conf": "webserver",
                                     "jetty.ini": "jetty", "database.ini": "database", "hiera.yaml": "hiera",
                                     "r10k.yaml": "r10k", "pp": "manifest", "site.pp": "manifest"}

def template_text(which: str) -> Optional[str]:
    w = _TEMPLATE_ALIASES.get(which, which)
    if w in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[w][1]
    if w == "list":
        return "\n".join(k.ljust(16) + v[0] for k, v in HARDENED_TEMPLATES.items())
    if w == "all":
        return "\n".join("# ===== " + v[0] + " =====\n" + v[1] for v in HARDENED_TEMPLATES.values())
    return None
