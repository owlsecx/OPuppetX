<h1 align="center">🦉 OPuppetX</h1>

<p align="center"><b>Puppet Configuration-Hardening Auditor</b><br/>
puppet.conf · autosign · auth.conf · puppetserver TLS · PuppetDB · Hiera/eyaml · manifests · r10k · SSL</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPuppetX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Offline by design — OPuppetX only reads files, never
> modifies them and makes no network connections. Audit only systems you own or
> are authorised to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

OPuppetX is an **offline, read-only** security auditor for a Puppet deployment.
It parses **puppet.conf**, **autosign** globs and policy executables, **auth.conf**,
puppetserver / **CA** / webserver TLS config, **PuppetDB** (jetty / database /
config INI), **Hiera** and **eyaml** secrets and key permissions, **manifests**
(`.pp`) for dangerous `exec` / `file` / inline-password / remote-source patterns,
**r10k** and **Puppetfile** module pinning, and the **SSL directory**. It ships
its own stdlib **INI / HOCON / YAML / Puppet-DSL / Puppetfile** parsers,
**correlates** CA SAN / authz extensions with broad autosigning, masks secrets,
scores and grades each target **A+…F** with a **CWE** and **MITRE ATT&CK**
mapping on every rule, and exports **HTML / TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

A Puppet master is a root-equivalent control plane for every node it manages, yet
its security posture hides across half a dozen file formats — INI, HOCON, YAML,
the Puppet DSL and a Ruby Puppetfile. Broad `autosign` plus a permissive CA, a
world-readable eyaml key, or an inline password in a manifest can hand an attacker
the fleet. I wanted one dependency-free tool that understands every one of those
formats, reasons about them the way Puppet does (including cross-file correlation),
and produces CI-friendly SARIF with real CWE/ATT&CK context.

## ✨ Features

- Audits **puppet.conf**, **autosign**, **auth.conf**, **puppetserver/CA/webserver**, **PuppetDB**, **Hiera/eyaml**, **manifests**, **r10k/Puppetfile**, **SSL dir**
- Own stdlib **INI / HOCON / YAML / Puppet-DSL / Puppetfile** parsers
- **Cross-file correlation** (CA SAN / authz extensions × broad autosign)
- Secret, token and private-key detection — always **masked**
- **CWE + MITRE ATT&CK** on every rule; **A+…F** scoring and grading
- Offline **discovery** of a host or a mounted image/backup (`--root`)
- Export **HTML / TXT / MD / JSON / CSV / SARIF**; `--fail-on` for CI gating
- **Hardened templates**, a `--demo` self-test and secret masking
- Interactive menu TUI and a non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Puppet setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPuppetX.git
cd OPuppetX
pip install .        # stdlib only, no dependencies
# or: python3 -m opuppetx
```

## 🚀 Usage

```bash
OPuppetX                                                   # interactive menu
OPuppetX --puppetconf /etc/puppetlabs/puppet/puppet.conf   # server/agent settings
OPuppetX --server-conf /etc/puppetlabs/puppetserver/conf.d # auth.conf, ca.conf, webserver.conf
OPuppetX /etc/puppetlabs                                   # auto-detect a whole tree
OPuppetX --root /mnt/image --sarif -o opuppetx.sarif --fail-on high
OPuppetX --scan                                            # discover configs on this host
OPuppetX --list-rules --format md
OPuppetX --explain OPX-001
OPuppetX --template puppetconf > puppet.conf
OPuppetX --demo                                            # self-test
OPuppetX --root ./image -o report.html                      # the file name decides the format
OPuppetX --root ./image --accept accepted.json              # known exceptions, see below
OPuppetX --root ./image --baseline old.json                 # new and resolved findings
OPuppetX --compare old.json new.json -o diff.html           # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Puppet configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OPX-040", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`opuppetx/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `knowledge_base`,
`path_helpers`, `value_helpers`, the parsers (`ini_parser`, `hocon_parser`,
`yaml_parser`, `puppet_dsl`, `puppetfile_parser`), `audit_target`, the per-area
audits (`audit_puppetconf`, `audit_autosign`, `audit_authconf`, `audit_puppetdb`,
`audit_hiera`, `audit_manifest`, `audit_supplychain`, `audit_ssldir`),
`discovery`, `orchestration`, `rendering`, `exports`, `save_clipboard`,
`hardened_templates`, `demo_selftest`, `interactive_modules`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `menu`,
`cli_non_interactive` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPuppetX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
