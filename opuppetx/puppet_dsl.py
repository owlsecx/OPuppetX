from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple
import re

from .value_helpers import line_of, unquote

# ═══════════════════════════════════════════════════════════════
# Puppet DSL scanner
# ═══════════════════════════════════════════════════════════════


_PP_KEYWORDS: Set[str] = {"class", "define", "node", "if", "elsif", "else", "unless", "case", "default",
                          "function", "plan", "type", "inherits", "and", "or", "in", "true", "false",
                          "undef", "application", "site", "produces", "consumes", "attr", "private",
                          "each", "map", "filter", "reduce", "with", "lambda"}

_PP_LEX = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|(?P<c>\#[^\n]*|/\*.*?(?:\*/|\Z))|[^'"#/]+|/""", re.S)

def pp_strip_comments(text: str) -> str:
    """Blank out # and /* */ comments while preserving string literals and offsets."""
    return "".join(re.sub(r"[^\n]", " ", m.group(0)) if m.group("c") else m.group(0) for m in _PP_LEX.finditer(text))

def _code_chars(s: str, start: int = 0) -> Any:
    """Yield (index, char) for characters outside string literals."""
    i, q = start, ""
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\":
                i += 1
            elif c == q:
                q = ""
        elif c in "'\"":
            q = c
        else:
            yield i, c
        i += 1

def _match_close(t: str, start: int) -> int:
    depth = 0
    for i, c in _code_chars(t, start):
        depth += (c == "{") - (c == "}")
        if c == "}" and depth == 0:
            return i
    return -1

def _split_top(s: str, sep: str) -> List[Tuple[str, int]]:
    """Split at top-level separators (outside strings / brackets); returns (chunk, offset)."""
    out: List[Tuple[str, int]] = []
    depth, start = 0, 0
    for i, c in _code_chars(s):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and i >= start and s.startswith(sep, i) and not (sep == ":" and (s.startswith("::", i) or s[i - 1:i] == ":")):
            out.append((s[start:i], start))
            start = i + len(sep)
    out.append((s[start:], start))
    return out

_RES_RE = re.compile(r"(?<![\w$:@])(@{0,2}[a-z][a-z0-9_]*(?:::[a-z][a-z0-9_]*)*)\s*\{")
_ATTR_RE = re.compile(r"^\s*([a-z_][a-z0-9_]*)\s*(=>|\+>)\s*(.*?)\s*$", re.S)

class Resource:
    def __init__(self, rtype: str, title: str, line: int) -> None:
        self.type = rtype.lstrip("@")
        self.title = title
        self.line = line
        self.attrs: Dict[str, Tuple[str, int]] = {}
    def get(self, k: str) -> Optional[str]:
        a = self.attrs.get(k)
        return a[0] if a else None
    def aline(self, k: str) -> int:
        a = self.attrs.get(k)
        return a[1] if a else self.line

def pp_resources(clean: str) -> List[Resource]:
    out: List[Resource] = []
    for m in _RES_RE.finditer(clean):
        rtype = m.group(1)
        if rtype.lstrip("@") in _PP_KEYWORDS:
            continue
        prev = clean[max(0, m.start() - 40):m.start()].rstrip()
        pw = re.search(r"([A-Za-z_]+)\s*$", prev)
        if pw and pw.group(1) in ("class", "define", "node", "inherits", "function", "type", "plan"):
            continue
        ob = m.end() - 1
        cb = _match_close(clean, ob)
        if cb < 0:
            continue
        body = clean[ob + 1:cb]
        for chunk, off in _split_top(body, ";"):
            parts = _split_top(chunk, ":")
            if len(parts) < 2:
                continue
            title_raw = parts[0][0].strip()
            if not title_raw or "=>" in title_raw:
                continue
            attr_text = chunk[parts[1][1]:]
            base = ob + 1 + off + parts[1][1]
            r = Resource(rtype, unquote(title_raw), line_of(clean, ob + 1 + off + parts[0][1] + (len(parts[0][0]) - len(parts[0][0].lstrip()))))
            for a, aoff in _split_top(attr_text, ","):
                am = _ATTR_RE.match(a)
                if am:
                    lead = len(a) - len(a.lstrip())
                    r.attrs[am.group(1)] = (am.group(3).strip(), line_of(clean, base + aoff + lead))
            out.append(r)
    return out

def pp_interpolates(v: str) -> bool:
    """Double-quoted string containing an unescaped $var / ${...} interpolation."""
    s = v.strip()
    if not s.startswith('"'):
        return False
    return bool(re.search(r"(?<!\\)\$(\{|[a-z_:])", s))

def pp_literal(v: str) -> Optional[str]:
    """Return the literal string value if v is a plain (non-interpolating) quoted string."""
    s = v.strip()
    m = re.fullmatch(r"Sensitive\s*\(\s*(.*)\s*\)", s, re.S)
    if m:
        s = m.group(1).strip()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1]
    if len(s) >= 2 and s[0] == s[-1] == '"' and not pp_interpolates(s):
        return s[1:-1]
    return None

def mode_bits(v: str) -> Optional[int]:
    """Octal or symbolic mode → bits (symbolic: only the world-write bit is derived)."""
    s = unquote(v.strip())
    if re.fullmatch(r"0?[0-7]{3,4}", s):
        return int(s, 8)
    if re.search(r"(^|,)([ugoa]*[ao][ugoa]*)?[+=][rwxXst]*w", s):
        return 0o002
    return None
