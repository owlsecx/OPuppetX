from __future__ import annotations

from .presence import path_exists, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .path_helpers import Ctx, group_name, is_group_writable, is_world_readable, is_world_writable, mode_str, read_text
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Audit target
# ═══════════════════════════════════════════════════════════════


class Target:
    """One file or directory to audit, plus the cross-file fact store."""
    def __init__(self, kind: str, path: Path, ctx: Ctx, facts: Dict[str, Any]) -> None:
        self.kind = kind
        self.path = path
        self.ctx = ctx
        self.facts = facts
        self.display = ctx.display(path)
        self.text: Optional[str] = None
        self.read_error = ""
        self.extra: List[Tuple[str, Path]] = []   # follow-up targets discovered while auditing
    def load(self) -> "Target":
        if path_is_file(self.path):
            self.text, self.read_error = read_text(self.path)
        return self
    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

def _adder(ff: List[Dict[str, Any]], d: str) -> Any:
    """Shorthand: add(rule, evidence=..., line=...) appends a finding located in file d."""
    return lambda rid, **kw: ff.append(finding(rid, file=d, **kw))

def _begin(t: Target) -> Tuple[List[Dict[str, Any]], str, Any]:
    ff: List[Dict[str, Any]] = []
    return ff, t.display, _adder(ff, t.display)

def _note_errors(add: Any, errs: List[Tuple[str, int]], limit: int = 5) -> None:
    for e, ln in errs[:limit]:
        add("OPX-122", line=ln, evidence=e)

def perm_findings(t: Target, p: Path, holds_secret: bool) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True) or not path_exists(p):
        return []
    out: List[Dict[str, Any]] = []
    disp = t.disp(p)
    if is_world_writable(p) or (is_group_writable(p) and group_name(p) not in ("root", "puppet", "wheel")):
        out.append(finding("OPX-120", file=disp, evidence="mode " + mode_str(p) + " group " + group_name(p)))
    if holds_secret and is_world_readable(p):
        out.append(finding("OPX-121", file=disp, evidence="mode " + mode_str(p) + " (holds secrets)"))
    return out

def resolve_setting_path(t: Target, raw: str, confdir: Path) -> Path:
    v = raw.strip()
    for var, rep in (("$confdir", str(confdir)), ("$codedir", "/etc/puppetlabs/code"),
                     ("$vardir", "/opt/puppetlabs/puppet/cache"), ("$ssldir", str(confdir / "ssl"))):
        v = v.replace(var, rep)
    p = Path(v)
    if p.is_absolute():
        if t.ctx.root and not str(p).startswith(str(t.ctx.root)):
            return t.ctx.real(v)
        return p
    return confdir / p
