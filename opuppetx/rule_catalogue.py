from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# Rule catalogue (CWE + MITRE ATT&CK)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str, desc: str, fix: str, kind: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title, "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": kind}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── puppet.conf: CA / autosign ─────────────────────────────
    _rule('OPX-001', 'autosign', 'critical', 'Naive autosigning enabled (autosign = true)', 'CWE-295', 'T1587.003',
          'autosign = true in the [server]/[master] section makes the CA sign every certificate request it receives.',
          'Set autosign = false, or point autosign at a policy executable that validates a pre-shared challengePassword / '
          'pp_preshared_key trusted extension before returning 0.', 'puppetconf'),
    _rule('OPX-002', 'ca', 'high', 'Certificate revocation checking disabled', 'CWE-299', 'T1550',
          'certificate_revocation = false (or "none") stops agents and the server from consulting the CRL. Revoked (decommissioned '
          'or compromised) node certificates keep working indefinitely.',
          'Set certificate_revocation = chain (Puppet 6+) or true and keep the CRL distributed.', 'puppetconf'),
    _rule('OPX-003', 'ca', 'medium', 'CA / certificate lifetime (ca_ttl) is very long', 'CWE-324', 'T1588.004',
          'ca_ttl controls the validity of certificates issued by the CA. Very long lifetimes (beyond the configured threshold, '
          'default 5 years) leave stolen node certificates usable for a long time.',
          'Reduce ca_ttl (e.g. 2y–5y) and use `puppetserver ca` auto-renewal for agent certificates.', 'puppetconf'),
    _rule('OPX-004', 'agent', 'low', 'Agent runinterval is very long', 'CWE-1188', 'T1562.001',
          'A very long runinterval means configuration drift and malicious manual changes are not reverted for a long time, and '
          'security fixes rolled out through Puppet take that long to reach nodes.',
          'Use the default 30m (or a value ≤ the configured threshold) and monitor last-run age.', 'puppetconf'),
    _rule('OPX-005', 'agent', 'info', 'strict_variables disabled', 'CWE-456', 'T1562.001',
          'strict_variables = false lets manifests silently reference undefined variables, which can turn a typo into an empty '
          'string in a file mode, an exec command or a firewall rule.', 'Set strict_variables = true in [server] once code is clean.', 'puppetconf') ,
    _rule('OPX-006', 'agent', 'info', 'strict mode set to off', 'CWE-1164', 'T1562.001',
          'strict = off suppresses language deprecation and error checks in the compiler.', 'Set strict = error (Puppet 8 default) or warning.',
          'puppetconf'), _rule('OPX-007', 'agent', 'medium', 'Agent connects to server by plain IP without dns_alt_names', 'CWE-297', 'T1557',
          'The agent `server` / `server_list` is a literal IP address and no dns_alt_names are configured.',
          'Use a DNS name for server and issue the server certificate with matching dns_alt_names.', 'puppetconf'),
    _rule('OPX-008', 'ca', 'medium', 'Wildcard or overly broad dns_alt_names', 'CWE-295', 'T1557',
          'dns_alt_names contains a wildcard entry. A certificate valid for *.domain allows its holder to impersonate any Puppet '
          'server or compile master in that domain.', 'List explicit server names only (puppet, puppet.example.com, compiler01.example.com).',
          'puppetconf'), _rule('OPX-009', 'agent', 'high', 'Report processor sends reports over plaintext HTTP', 'CWE-319', 'T1040',
          'reports includes "http" and reporturl is an http:// URL. Agent reports contain resource changes, facts and file diffs '
          '(which can include secrets) and are posted unencrypted.',
          'Use https:// for reporturl (with certificate validation) or ship reports to PuppetDB only.', 'puppetconf'),
    _rule('OPX-010', 'secrets', 'high', 'Plaintext proxy password in puppet.conf', 'CWE-256', 'T1552.001',
          'http_proxy_password is stored in clear text in puppet.conf, which is world-readable by default.',
          'Remove the password, use an authenticated-by-IP proxy or a root-only environment file.', 'puppetconf'),
    _rule('OPX-011', 'ca', 'high', 'allow_duplicate_certs enabled', 'CWE-295', 'T1036',
          'allow_duplicate_certs = true lets the CA issue a new certificate for a certname that already has one, enabling node '
          'impersonation together with any form of autosigning.', 'Set allow_duplicate_certs = false (default).', 'puppetconf'),
    _rule('OPX-012', 'ca', 'high', 'Short RSA keylength configured', 'CWE-326', 'T1600',
          'keylength is below the configured minimum (default 2048). Weak keys can be factored or brute-forced.',
          'Set keylength = 4096 (or at least 2048) and regenerate certificates.', 'puppetconf'),
    _rule('OPX-013', 'ca', 'medium', 'Weak digest algorithm configured', 'CWE-328', 'T1600',
          'digest_algorithm / supported_checksum_types include md5 or sha1, which are collision-prone and allow file content '
          'substitution attacks.', 'Use digest_algorithm = sha256 and supported_checksum_types = sha256,sha384,sha512,sha224.', 'puppetconf'),
    _rule('OPX-015', 'agent', 'high', 'External node classifier script is writable by others', 'CWE-732', 'T1543',
          'node_terminus = exec and the external_nodes script is group/world-writable. Anyone who can modify it controls '
          'classification of every node (arbitrary code as root fleet-wide).',
          'chown root:root and chmod 0755 the ENC script; keep it outside writable code directories.', 'puppetconf'),
    _rule('OPX-019', 'autosign', 'critical', 'Autosign policy executable is writable by non-root users', 'CWE-732', 'T1574',
          'The executable named by `autosign = /path` is group/world-writable or in a writable directory. Anyone able to modify it '
          'can make the CA sign arbitrary CSRs.', 'chown root:root (or puppet:puppet read-only) and chmod 0750 the policy executable.',
          'autosign_exec'), _rule('OPX-020', 'autosign', 'critical', 'Autosign policy executable accepts every CSR', 'CWE-287', 'T1587.003',
          'The autosign policy executable unconditionally exits 0 (e.g. `exit 0`, `true`, `return 0`) without inspecting the CSR '
          'from stdin. This is equivalent to autosign = true.',
          'Parse the CSR (openssl req -noout -text) and verify a pre-shared challengePassword or pp_preshared_key / pp_auth_role '
          'extension before exiting 0.', 'autosign_exec'),
    _rule('OPX-021', 'autosign', 'medium', 'Autosign policy does not validate CSR attributes', 'CWE-345', 'T1587.003',
          'The policy executable never references challengePassword, a trusted extension OID (1.3.6.1.4.1.34380) or pp_* '
          'attributes. It probably decides on certname alone, which the requester controls.',
          'Validate a secret embedded via csr_attributes.yaml, not the certname.', 'autosign_exec'),
    # ── autosign.conf ──────────────────────────────────────────
    _rule('OPX-030', 'autosign', 'critical', 'autosign.conf allows every certname (*)', 'CWE-287', 'T1587.003',
          'A line consisting of "*" in autosign.conf auto-signs any certificate request — naive autosigning.',
          'Delete the "*" line; use policy-based autosigning with a pre-shared key.', 'autosign'),
    _rule('OPX-031', 'autosign', 'medium', 'autosign.conf contains domain glob', 'CWE-287', 'T1587.003',
          'Glob entries such as *.example.com are matched against the certname, which the requester chooses. Any host that can '
          'reach the CA can claim a matching name.', 'Replace globs with policy-based autosigning that validates CSR attributes.', 'autosign'),
    _rule('OPX-032', 'autosign', 'critical', 'autosign.conf is writable by non-owners', 'CWE-732', 'T1222',
          'Anyone who can write autosign.conf can whitelist arbitrary certnames.', 'chmod 0644 (or 0640) and chown root/puppet.', 'autosign'),
    _rule('OPX-034', 'autosign', 'pass', 'Autosigning disabled', '', 'T1587.003',
          'autosign = false — every CSR requires an operator to run `puppetserver ca sign`.', '—', 'puppetconf'),
    _rule('OPX-035', 'ca', 'high', 'allow-subject-alt-names with broad autosigning', 'CWE-295', 'T1557',
          'certificate-authority.allow-subject-alt-names is true while autosigning is naive or glob based.',
          'Set allow-subject-alt-names: false and sign server certs manually (puppetserver ca generate).', 'serverconf'),
    _rule('OPX-036', 'ca', 'high', 'allow-authorization-extensions with broad autosigning', 'CWE-269', 'T1078',
          'certificate-authority.allow-authorization-extensions is true while autosigning is broad. Requesters can embed '
          'pp_cli_auth / authorization extensions granting access to CA and admin endpoints.',
          'Set allow-authorization-extensions: false or require manual signing.', 'serverconf'),
    _rule('OPX-037', 'ca', 'low', 'allow-subject-alt-names / authorization extensions enabled', 'CWE-295', 'T1557',
          'The CA accepts SANs or authorization extensions in CSRs. Safe only while every CSR is reviewed manually.',
          'Disable unless required and review CSRs with `puppetserver ca list`.', 'serverconf'),
    # ── auth.conf ──────────────────────────────────────────────
    _rule('OPX-040', 'auth', 'critical', 'auth.conf allows any client to fetch catalogs', 'CWE-639', 'T1552',
          'A rule matching /puppet/v3/catalog uses allow: "*" instead of "$1". Any authenticated node can compile and download the '
          'catalog of every other node, including secrets, keys and passwords it contains.',
          'Use match-request path "^/puppet/v3/catalog/([^/]+)$", type regex, allow: "$1".', 'authconf'),
    _rule('OPX-041', 'auth', 'critical', 'auth.conf allows any client on certificate_status', 'CWE-285', 'T1098',
          'certificate_status endpoints sign, revoke and delete certificates. allow: "*" (or unauthenticated) lets any node approve'
          ' rogue CSRs or revoke the server certificate.',
          'Restrict to the CA admin cert: allow: { extensions: { pp_cli_auth: "true" } } or a named admin host.', 'authconf'),
    _rule('OPX-042', 'auth', 'critical', 'Sensitive endpoint allows unauthenticated access', 'CWE-306', 'T1190',
          'allow-unauthenticated: true is set on a sensitive path (catalog, node, file_content, file_metadata, certificate_status, '
          'facts, report, environment_cache, puppet-admin-api).',
          'Remove allow-unauthenticated except for certificate/CRL/CSR submission endpoints.', 'authconf'),
    _rule('OPX-043', 'auth', 'medium', 'Broad allow "*" rule on non-public endpoint', 'CWE-285', 'T1078',
          'A rule grants every authenticated client access to an endpoint not normally open to all nodes.',
          'Scope the allow list to specific certnames, $1 back-references or trusted extensions.', 'authconf'),
    _rule('OPX-044', 'auth', 'critical', 'Catch-all path rule allows everyone', 'CWE-284', 'T1190',
          'A rule matching path "/" (or regex "^/" / ".*") allows "*" or unauthenticated clients, opening every endpoint that is '
          'not matched by an earlier rule.', 'Make the final catch-all rule deny: "*" with sort-order 999.', 'authconf'),
    _rule('OPX-045', 'auth', 'medium', 'No default-deny catch-all rule in auth.conf', 'CWE-276', 'T1078',
          'auth.conf has no final rule matching "/" with deny: "*". Unmatched requests are denied by puppetserver but an explicit '
          'deny documents intent and protects against future rule mistakes.',
          'Append the stock "puppetlabs deny all" rule (path "/", type path, deny "*", sort-order 999).', 'authconf'),
    _rule('OPX-046', 'auth', 'high', 'Legacy auth.conf with allow *', 'CWE-285', 'T1078',
          'Legacy (Puppet 3 / non-HOCON) auth.conf grants `allow *` or `auth any` to a path. The legacy format is deprecated and '
          'frequently over-permissive.', 'Migrate to the HOCON auth.conf used by puppetserver and remove allow * entries.', 'authlegacy'),
    _rule('OPX-047', 'auth', 'high', 'puppet-admin / client authorization not required', 'CWE-306', 'T1190',
          'authorization-required: false or an empty / wildcard client-whitelist exposes puppet-admin-api endpoints (environment '
          'cache flush, JRuby pool) to every client.', 'Remove authorization-required: false and authorize admin endpoints in auth.conf.',
          'serverconf'), _rule('OPX-049', 'auth', 'pass', 'Catalog rule restricted to requesting node ($1)', '', 'T1552',
          'The catalog endpoint is limited to the node whose certname matches the request.', '—', 'authconf'),
    # ── puppetserver / webserver.conf ──────────────────────────
    _rule('OPX-050', 'server', 'high', 'Puppet Server plaintext HTTP listener', 'CWE-319', 'T1040',
          'webserver.conf defines a plaintext "port" (or host + port) in addition to/instead of ssl-port. Catalogs, facts and '
          'reports could be exchanged without TLS.', 'Remove port/host and use ssl-host / ssl-port 8140 only.', 'serverconf'),
    _rule('OPX-051', 'server', 'medium', 'Legacy TLS protocol enabled on Puppet Server', 'CWE-326', 'T1557',
          'ssl-protocols includes SSLv3, TLSv1 or TLSv1.1.', 'Set ssl-protocols: [TLSv1.3, TLSv1.2].', 'serverconf'),
    _rule('OPX-052', 'server', 'high', 'Client certificate authentication disabled', 'CWE-295', 'T1557',
          'client-auth: none makes the server ignore agent certificates; auth.conf rules based on certname then cannot work and '
          'every request is anonymous.', 'Use client-auth: want (default) or need.', 'serverconf'),
    _rule('OPX-053', 'server', 'medium', 'Weak cipher suites configured', 'CWE-327', 'T1557',
          'cipher-suites contains NULL, EXPORT, RC4, DES/3DES, anon or static-RSA CBC suites.',
          'Use only ECDHE AEAD suites (TLS_ECDHE_*_WITH_AES_*_GCM_*, CHACHA20).'),
    # ── PuppetDB ───────────────────────────────────────────────
    _rule('OPX-060', 'puppetdb', 'high', 'PuppetDB plaintext HTTP on all interfaces', 'CWE-319', 'T1046',
          '[jetty] host is 0.0.0.0 (or a non-loopback address) with a cleartext port.',
          'Set host = 127.0.0.1 (or remove port) and expose only ssl-host/ssl-port with client certs.', 'jetty'),
    _rule('OPX-061', 'puppetdb', 'medium', 'PuppetDB has no TLS listener', 'CWE-319', 'T1040',
          'No ssl-port is configured in jetty.ini, so remote Puppet Servers must talk plaintext.',
          'Configure ssl-host, ssl-port = 8081, ssl-key, ssl-cert, ssl-ca-cert.', 'jetty'),
    _rule('OPX-062', 'puppetdb', 'medium', 'PuppetDB legacy TLS protocols', 'CWE-326', 'T1557',
          'ssl-protocols in jetty.ini allows TLSv1 / TLSv1.1 / SSLv3.', 'Set ssl-protocols = TLSv1.3,TLSv1.2.', 'jetty'),
    _rule('OPX-063', 'puppetdb', 'medium', 'PuppetDB TLS without certificate allow-list', 'CWE-284', 'T1078',
          'ssl-port is enabled but no certificate-allowlist / certificate-whitelist restricts which client certificates may use the'
          ' API, so any agent certificate can read all PuppetDB data.',
          'Set certificate-allowlist = /etc/puppetlabs/puppetdb/certificate-allowlist listing server certnames.', 'jetty'),
    _rule('OPX-064', 'puppetdb', 'high', 'PuppetDB client-auth disabled', 'CWE-295', 'T1557',
          'client-auth = none on the TLS listener accepts clients without certificates.', 'Use client-auth = need.', 'jetty'),
    _rule('OPX-065', 'secrets', 'high', 'Inline database password in PuppetDB database.ini', 'CWE-256', 'T1552.001',
          'password is set in clear text in database.ini. Readers of the file obtain full read/write access to the PuppetDB ' 'PostgreSQL database.'
          , 'Restrict the file to puppetdb:puppetdb 0640, or use certificate (sslcert) authentication to PostgreSQL.', 'database'),
    _rule('OPX-066', 'puppetdb', 'medium', 'PuppetDB database connection without TLS', 'CWE-319', 'T1040',
          'subname points to a remote PostgreSQL host without ssl=true / sslmode=verify-full.',
          'Append ?ssl=true&sslmode=verify-full&sslrootcert=... to subname.', 'database'),
    _rule('OPX-067', 'puppetdb', 'medium', 'PuppetDB uses PostgreSQL superuser', 'CWE-250', 'T1078.003',
          'The database user is "postgres". A PuppetDB compromise then grants superuser on the cluster (COPY PROGRAM → OS command ' 'execution).',
          'Create a dedicated puppetdb role owning only the puppetdb database.', 'database'),
    _rule('OPX-068', 'perms', 'high', 'database.ini with password readable by others', 'CWE-732', 'T1552.001',
          'database.ini contains a password and is world-readable.', 'chmod 0640 database.ini; chown puppetdb:puppetdb.', 'database'),
    # ── Hiera / eyaml ──────────────────────────────────────────
    _rule('OPX-070', 'hiera', 'low', 'Legacy Hiera v3 configuration', 'CWE-1104', 'T1195.001',
          'hiera.yaml uses the v3 format (:backends / :hierarchy). It is unsupported in Puppet 7+ and cannot express per-level ' 'eyaml options.',
          'Migrate to Hiera 5 (version: 5, hierarchy with lookup_key: eyaml_lookup_key).', 'hiera'),
    _rule('OPX-071', 'hiera', 'high', 'eyaml private key readable by others', 'CWE-732', 'T1552.004',
          'The pkcs7_private_key referenced by hiera.yaml (or found in a keys dir) is world/group readable. Anyone with the key '
          'decrypts every ENC[PKCS7,...] value in hieradata.', 'chown puppet:puppet and chmod 0400 private_key.pkcs7.pem; directory 0500.', 'hiera') ,
    _rule('OPX-072', 'hiera', 'high', 'eyaml private key stored inside code / data tree', 'CWE-540', 'T1552.001',
          'pkcs7_private_key lives inside the environment / control-repo / datadir. It will be committed to git and deployed by '
          'r10k everywhere the code goes.', 'Store keys outside codedir, e.g. /etc/puppetlabs/puppet/eyaml/, and never commit them.', 'hiera'),
    _rule('OPX-073', 'secrets', 'high', 'Plaintext secret in hieradata', 'CWE-312', 'T1552.001',
          'A hieradata key that looks like a password / token / secret / private key holds a literal value rather than an eyaml '
          'ENC[...] block or a Sensitive lookup. Secrets in hieradata end up in git history.',
          'Encrypt with `eyaml encrypt -l key -s value` and use lookup_options convert_to: Sensitive.', 'hieradata'),
    _rule('OPX-074', 'secrets', 'critical', 'Private key embedded in hieradata', 'CWE-321', 'T1552.004',
          'A PEM private key block appears unencrypted in hieradata.', 'Encrypt the block with eyaml (eyaml encrypt -f key.pem) and rotate the key.'
          , 'hieradata'), _rule('OPX-075', 'secrets', 'critical', 'Cloud access key in code or data', 'CWE-798', 'T1552.001',
          'An AWS access key ID (AKIA/ASIA…) or similar cloud credential appears in clear text.',
          'Revoke the key, move it to eyaml or a secrets backend (Vault lookup).'),
    _rule('OPX-076', 'hiera', 'medium', 'eyaml key directory permissions too open', 'CWE-732', 'T1552.004',
          'The directory holding eyaml keys is accessible by group/others.', 'chmod 0500 the keys directory.', 'hiera'),
    _rule('OPX-077', 'hiera', 'high', 'Hiera datadir writable by others', 'CWE-732', 'T1565.001',
          'Anyone who can write hieradata controls class parameters on every node (package sources, users, exec).',
          'Make datadir owned by the deploy user, 0755 dirs / 0644 files, no group/world write.', 'hiera'),
    _rule('OPX-078', 'hiera', 'pass', 'eyaml-encrypted secrets in use', '', 'T1552.001',
          'Values are encrypted with ENC[PKCS7,...] blocks.', '—', 'hieradata'),
    # ── manifests ──────────────────────────────────────────────
    _rule('OPX-080', 'manifest', 'high', 'exec command with unescaped variable interpolation', 'CWE-78', 'T1059.004',
          'An exec command is a double-quoted string interpolating variables (${var} / $var) without shellquote() or ' 'shell_escape().',
          'Pass an array command (command => ["/usr/bin/tool", $arg]) or wrap values with shell_escape().', 'manifest'),
    _rule('OPX-081', 'manifest', 'critical', 'exec via shell provider with interpolation', 'CWE-78', 'T1059.004',
          'provider => shell executes the command through /bin/sh -c with interpolated variables — straight command injection.',
          'Avoid provider => shell; use array commands with absolute paths.', 'manifest'),
    _rule('OPX-082', 'manifest', 'critical', 'exec pipes remote download into a shell', 'CWE-494', 'T1105',
          'curl/wget output is piped to sh/bash. Integrity of the downloaded script is not verified.',
          'Download with a file resource (checksum + checksum_value) or a package; never pipe to a shell.', 'manifest'),
    _rule('OPX-083', 'manifest', 'high', 'File resource with world-writable mode', 'CWE-732', 'T1222.002',
          'A file / directory is managed with mode 0777, 0666 or another world-writable mode.',
          'Use the minimal mode (0644 files, 0755 dirs, 0600/0640 secrets).', 'manifest'),
    _rule('OPX-084', 'secrets', 'high', 'Plaintext password attribute in manifest', 'CWE-259', 'T1552.001',
          'A resource sets password / *_password to a literal string that is not a crypt hash, Sensitive() wrapper or lookup(). The'
          ' secret is stored in git and in every compiled catalog / report.',
          'Use Sensitive(lookup("key")) with eyaml-encrypted hieradata; user passwords must be $6$ hashes.', 'manifest'),
    _rule('OPX-085', 'manifest', 'high', 'File / package source over plaintext HTTP', 'CWE-494', 'T1195.002',
          'source => "http://..." fetches content without TLS; a network attacker substitutes the file or package.',
          'Use puppet:/// URIs or https:// sources with checksum_value.', 'manifest'),
    _rule('OPX-086', 'manifest', 'medium', 'Package repository signature checking disabled', 'CWE-347', 'T1195.002',
          'yumrepo gpgcheck => 0 / repo_gpgcheck => 0 or apt allow_unsigned / trusted => yes disables package signature ' 'verification.',
          'Set gpgcheck => 1 with gpgkey, and apt key / signed-by.', 'manifest'),
    _rule('OPX-087', 'secrets', 'high', 'Hardcoded secret variable in manifest', 'CWE-798', 'T1552.001',
          'A variable named like *password*/*secret*/*token* is assigned a string literal.',
          'Replace with lookup() of eyaml data wrapped in Sensitive.', 'manifest'),
    _rule('OPX-088', 'manifest', 'medium', 'setuid / setgid mode in file resource', 'CWE-250', 'T1548.001',
          'A file resource sets a 4xxx/2xxx mode, creating a privileged binary.', 'Avoid setuid bits; use sudo rules or capabilities.', 'manifest'),
    _rule('OPX-090', 'manifest', 'high', 'generate() with interpolated arguments runs on the server', 'CWE-78', 'T1059',
          'generate() executes on the Puppet Server at compile time. Interpolating node-supplied data lets a node run commands on ' 'the server.',
          'Avoid generate(); use deferred functions or custom functions without shell.', 'manifest'),
    _rule('OPX-091', 'manifest', 'medium', 'Secret logged via exec logoutput or notify', 'CWE-532', 'T1552',
          'logoutput => true on an exec whose command contains a password, or notify / warning of a secret variable, writes the '
          'secret into reports and PuppetDB.', 'Remove logoutput and never print secrets; use Sensitive.', 'manifest'),
    _rule('OPX-092', 'manifest', 'medium', 'Security control disabled by manifest', 'CWE-693', 'T1562.001',
          'The manifest disables SELinux, stops firewalld/ufw/auditd or sets PermitRootLogin yes.',
          'Keep security controls enforced; scope exceptions narrowly.', 'manifest'),
    # ── r10k / Puppetfile ──────────────────────────────────────
    _rule('OPX-100', 'code', 'high', 'r10k source remote over plaintext / unauthenticated protocol', 'CWE-319', 'T1195.001',
          'An r10k source remote uses http:// or git://. Control-repo code (executed as root on every node) can be tampered in ' 'transit.',
          'Use ssh:// (git@host:repo) or https:// remotes.', 'r10k'),
    _rule('OPX-101', 'secrets', 'critical', 'Credentials embedded in repository URL', 'CWE-798', 'T1552.001',
          'A remote URL contains user:password@ or a token. It is visible in process lists, logs and backups.',
          'Use SSH deploy keys or a credential helper; rotate the leaked token.'),
    _rule('OPX-102', 'code', 'high', 'Puppetfile module from plaintext git / http', 'CWE-494', 'T1195.001',
          'A Puppetfile module uses :git with http:// or git:// URLs.', 'Use https:// or ssh git URLs.', 'puppetfile'),
    _rule('OPX-103', 'code', 'medium', 'Puppetfile git module not pinned', 'CWE-829', 'T1195.001',
          'A :git module has no :ref / :tag / :commit or tracks a branch; any push upstream is deployed straight to production.',
          'Pin to :tag or a full :commit SHA.', 'puppetfile'),
    _rule('OPX-104', 'code', 'low', 'Forge module without version pin', 'CWE-1104', 'T1195.001',
          'mod "author/name" without a version (or with :latest) installs whatever the Forge serves at deploy time.',
          'Pin explicit versions, e.g. mod "puppetlabs/stdlib", "9.6.0".', 'puppetfile'),
    _rule('OPX-105', 'code', 'high', 'Forge source over plaintext HTTP', 'CWE-319', 'T1195.001',
          'forge "http://..." or r10k forge.baseurl over http downloads module tarballs unencrypted.',
          'Use https://forgeapi.puppet.com or an internal HTTPS mirror.'),
    _rule('OPX-106', 'code', 'high', 'r10k private key readable by others', 'CWE-732', 'T1552.004',
          'The git private_key referenced in r10k.yaml is group/world readable.', 'chmod 0600 the deploy key.', 'r10k'),
    _rule('OPX-108', 'code', 'low', 'Puppetfile git module tracks a branch', 'CWE-829', 'T1195.001',
          'A :git module uses :branch (or :ref of a branch name), which is mutable.', 'Pin to an immutable tag or commit.', 'puppetfile'),
    # ── SSL dir ────────────────────────────────────────────────
    _rule('OPX-110', 'ssl', 'critical', 'Private key world-readable in ssldir', 'CWE-732', 'T1552.004',
          'A file under ssl/private_keys is world-readable. Local users can impersonate the node (or the server).',
          'chmod 0640 private_keys/*.pem, owner puppet (server) or root (agent); dir 0750.', 'ssldir'),
    _rule('OPX-111', 'ssl', 'critical', 'CA private key readable by others', 'CWE-732', 'T1552.004',
          'ca_key.pem is group/world readable. Whoever reads it can mint certificates for any certname and authority extension — '
          'full fleet compromise.', 'chmod 0640 (owner puppet) ca/ca_key.pem; consider an intermediate CA with offline root.', 'ssldir'),
    _rule('OPX-112', 'ssl', 'high', 'SSL directory writable by others', 'CWE-732', 'T1222.002',
          'The ssldir or one of its subdirectories is group/world writable — keys and certs can be replaced.',
          'chmod 0771 ssl (puppet default) without world-write; 0750 private_keys.', 'ssldir'),
    _rule('OPX-113', 'ssl', 'medium', 'Private key group-readable', 'CWE-732', 'T1552.004',
          'A private key is group readable; acceptable only when the group is puppet.', 'Use 0640 with group puppet or 0600.', 'ssldir'),
    _rule('OPX-114', 'ssl', 'medium', 'private_keys directory permissions too open', 'CWE-732', 'T1552.004',
          'ssl/private_keys is accessible by others (mode has o+rx).', 'chmod 0750 private_keys.', 'ssldir'),
    _rule('OPX-115', 'ssl', 'low', 'No CRL present in ssldir', 'CWE-299', 'T1550',
          'crl.pem is missing; revocation cannot be enforced locally.', 'Run an agent once against the CA or copy ca/ca_crl.pem to ssl/crl.pem.',
          'ssldir'), _rule('OPX-116', 'ssl', 'medium', 'Unencrypted key material outside private_keys', 'CWE-312', 'T1552.004',
          'A PEM private key file was found outside private_keys / ca (e.g. in certs/ or public_keys/).',
          'Move keys into private_keys with 0640 permissions.', 'ssldir'),
    # ── generic ────────────────────────────────────────────────
    _rule('OPX-120', 'perms', 'high', 'Configuration file writable by others', 'CWE-732', 'T1222.002',
          'A Puppet configuration file is group/world writable. Changing it alters CA, auth or code settings.',
          'chmod 0644 (or 0640) and chown root.'),
    _rule('OPX-121', 'perms', 'medium', 'File containing secrets readable by others', 'CWE-732', 'T1552.001',
          'A file holding a password / key is world-readable.', 'chmod 0640 and restrict the group.'),
    _rule('OPX-122', 'parser', 'info', 'Unparsed / unknown construct', '', 'T1562.001',
          'Part of the file could not be parsed by the stdlib subset parser and was skipped.',
          'Verify the syntax; open an issue if valid syntax is not understood.'),
    _rule('OPX-123', 'parser', 'info', 'File could not be read', '', 'T1562.001',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OPX-124', 'parser', 'info', 'Internal check error', '', 'T1562.001',
          'A check raised an exception; remaining checks continued.', 'Report the evidence to the maintainer.'),
    _rule('OPX-125', 'parser', 'info', 'File audited', '', 'T1082', 'Summary of the parsed file.', '—'),
    _rule('OPX-126', 'ca', 'pass', 'Certificate revocation checking enabled', '', 'T1550',
          'certificate_revocation is chain / leaf / true.', '—', 'puppetconf'),
    _rule('OPX-128', 'secrets', 'medium', 'Generic high-entropy secret literal', 'CWE-798', 'T1552.001',
          'A string resembling an API token (ghp_, glpat-, xox[bp]-, long hex) appears in code or data.',
          'Move it to eyaml / a secrets manager and rotate.'),])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id, "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {"rule": rule_id, "category": r["category"], "severity": sev, "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"], "evidence": evidence, "file": file, "line": int(line or 0),}
