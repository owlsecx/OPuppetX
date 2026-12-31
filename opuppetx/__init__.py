# OPuppetX — Puppet Configuration-Hardening Auditor
# Offline, read-only auditor for a Puppet deployment: puppet.conf, autosign
# (globs + policy executables), auth.conf, puppetserver / ca / webserver TLS,
# PuppetDB (jetty/database/config INI), Hiera and eyaml secrets & key perms,
# manifests (.pp) exec/file/password/source checks, r10k & Puppetfile pins and
# the SSL directory. Ships stdlib INI / HOCON / YAML / Puppet-DSL / Puppetfile
# parsers, correlates CA SAN / authz extensions with broad autosigning, scores
# A+…F with CWE + MITRE ATT&CK on every rule, masks secrets, and exports
# TXT/MD/JSON/CSV/SARIF. Interactive menu plus a non-interactive CLI.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
