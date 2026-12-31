from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .puppet_dsl import _split_top
from .value_helpers import unquote

# ═══════════════════════════════════════════════════════════════
# Puppetfile parser (Ruby DSL subset)
# ═══════════════════════════════════════════════════════════════


def parse_puppetfile(text: str) -> Tuple[List[Dict[str, Any]], List[Tuple[str, int]], List[Tuple[str, int]]]:
    mods: List[Dict[str, Any]] = []
    forges: List[Tuple[str, int]] = []
    errors: List[Tuple[str, int]] = []
    stmts: List[Tuple[str, int]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = re.sub(r"\s+#.*$", "", raw).strip() if not raw.strip().startswith("#") else ""
        if not s:
            continue
        if not buf:
            start = n
        buf = (buf + " " + s).strip()
        if buf.endswith(",") or buf.endswith("=>") or buf.endswith("("):
            continue
        stmts.append((buf, start))
        buf = ""
    if buf:
        stmts.append((buf, start))
    for st, ln in stmts:
        m = re.match(r"forge\s*\(?\s*['\"]([^'\"]+)['\"]", st)
        if m:
            forges.append((m.group(1), ln))
            continue
        m = re.match(r"mod\s*\(?\s*['\"]([^'\"]+)['\"]\s*(?:,\s*(.*?))?\)?\s*$", st)
        if not m:
            if not re.match(r"(moduledir|require|source|branch|exclude|end|do|path)\b", st):
                errors.append((st[:60], ln))
            continue
        mod: Dict[str, Any] = {"name": m.group(1), "line": ln, "version": None, "opts": {}}
        rest = m.group(2) or ""
        for part, _o in _split_top(rest, ","):
            part = part.strip()
            if not part:
                continue
            km = re.match(r":?([a-z_]+)\s*(?:=>|:)\s*(.+)$", part)
            if km and not part.startswith(("'", '"')):
                mod["opts"][km.group(1)] = unquote(km.group(2).strip().lstrip(":"))
            elif part == ":latest":
                mod["version"] = "latest"
            else:
                mod["version"] = unquote(part)
        mods.append(mod)
    return mods, forges, errors
