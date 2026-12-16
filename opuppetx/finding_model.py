from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# Finding model
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,}

_SEV_COLOR: Dict[str, str] = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE, "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,}

_SEV_ICON: Dict[str, str] = {"critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]", "pass": "[✔]",}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "pass": "none",}

CATEGORIES: Dict[str, str] = {"agent":     "puppet.conf — Agent / Server Settings", "ca":        "Certificate Authority & CRL",
    "autosign":  "Autosigning Policy", "auth":      "auth.conf Authorization Rules", "server":    "Puppet Server Web / TLS",
    "puppetdb":  "PuppetDB (jetty.ini / database.ini)", "hiera":     "Hiera & eyaml", "secrets":   "Secrets in Code & Data",
    "manifest":  "Manifests (.pp)", "code":      "r10k / Puppetfile Code Supply Chain", "ssl":       "SSL Directory & Key Material",
    "perms":     "File Permissions", "parser":    "Configuration Hygiene",}

KINDS: Dict[str, str] = {"puppetconf": "puppet.conf", "autosign": "autosign.conf", "autosign_exec": "autosign policy executable",
    "authconf": "auth.conf", "serverconf": "puppetserver / ca / webserver.conf",
    "puppetdb": "PuppetDB jetty.ini / database.ini", "hiera": "hiera.yaml",
    "hieradata": "hieradata YAML", "manifest": "Puppet manifest", "r10k": "r10k.yaml", "puppetfile": "Puppetfile", "ssldir": "Puppet SSL directory",}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
