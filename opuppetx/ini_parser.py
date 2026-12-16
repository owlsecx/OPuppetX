from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import re

from .value_helpers import unquote

# ═══════════════════════════════════════════════════════════════
# INI parser (puppet.conf, jetty.ini, database.ini)
# ═══════════════════════════════════════════════════════════════


class IniDoc:
    """Sections → key → (value, line). Keys before any section land in [main]."""
    def __init__(self, text: str, default_section: str = "main") -> None:
        self.sections: Dict[str, Dict[str, Tuple[str, int]]] = {}
        self.order: List[str] = []
        self.errors: List[Tuple[str, int]] = []
        cur = default_section
        for n, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or s[0] in "#;":
                continue
            m = re.fullmatch(r"\[\s*([^\]]+?)\s*\]", s)
            if m:
                cur = m.group(1).strip().lower()
                if cur not in self.order:
                    self.order.append(cur)
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*)$", s)
            if not m:
                self.errors.append((s[:60], n))
                continue
            v = m.group(2)
            v = re.sub(r"\s+[#;].*$", "", v) if not v.lstrip().startswith(("'", '"')) else v
            self.sections.setdefault(cur, {})[m.group(1).strip().lower()] = (unquote(v.strip()), n)
    def get(self, key: str, sections: Tuple[str, ...]) -> Tuple[Optional[str], int, str]:
        for sec in sections:
            d = self.sections.get(sec, {})
            if key in d:
                return d[key][0], d[key][1], sec
        return None, 0, ""
    def any(self, key: str) -> Tuple[Optional[str], int, str]:
        return self.get(key, tuple(self.sections))
    def keycount(self) -> int:
        return sum(len(v) for v in self.sections.values())
