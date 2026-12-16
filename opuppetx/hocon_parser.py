from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# HOCON parser
# ═══════════════════════════════════════════════════════════════


class HObj(dict):
    """dict that remembers the source line of each key."""
    def __init__(self, line: int = 0) -> None:
        super().__init__()
        self.lines: Dict[str, int] = {}
        self.line = line

class HList(list):
    line = 0

_HOCON_TOK = re.compile(r'''"""(?P<tq>.*?)"""|"(?P<q>(?:\\.|[^"\\\n])*)"|(?P<c>\#[^\n]*|//[^\n]*)|(?P<p>[{}\[\],:=\n])|'''
                        r"(?P<pe>\+=)|(?P<ws>[ \t\r]+)|(?P<u>[^\s{}\[\],:=\"#]+(?:[ \t]+(?!//)[^\s{}\[\],:=\"#]+)*)", re.S)

class HoconParser:
    """Recursive-descent parser over a token list: (kind, value, line); kinds s=string, u=unquoted, p=punct."""
    def __init__(self, text: str) -> None:
        self.errors: List[Tuple[str, int]] = []
        self.toks: List[Tuple[str, str, int]] = []
        line, pos = 1, 0
        while pos < len(text):
            m = _HOCON_TOK.match(text, pos)
            if not m:
                self.errors.append(("unexpected character " + repr(text[pos]), line)); pos += 1
                continue
            g = m.lastgroup
            if g in ("tq", "q"):
                raw = m.group(g)
                val = raw if g == "tq" else re.sub(r"\\(.)", lambda e: {"n": "\n", "t": "\t"}.get(e.group(1), e.group(1)), raw)
                self.toks.append(("s", val, line))
            elif g == "p":
                self.toks.append(("p", m.group(g), line))
            elif g == "pe":
                self.toks.append(("p", "=", line))
            elif g == "u":
                self.toks.append(("u", m.group(g), line))
            line += m.group(0).count("\n")
            pos = m.end()
        self.i = 0
    def peek(self) -> Tuple[str, str, int]:
        return self.toks[self.i] if self.i < len(self.toks) else ("eof", "", 0)
    def skip_sep(self) -> None:
        while self.peek()[0] == "p" and self.peek()[1] in ("\n", ","):
            self.i += 1
    def parse(self) -> HObj:
        self.skip_sep()
        if self.peek()[1] == "{":
            self.i += 1
            return self.obj("}")
        return self.obj("")
    def obj(self, close: str, depth: int = 0) -> HObj:
        if depth > 80:
            raise RecursionError
        o = HObj(self.peek()[2])
        while True:
            self.skip_sep()
            kind, val, ln = self.peek()
            if kind == "eof":
                if close:
                    self.errors.append(("unterminated object", o.line))
                return o
            if kind == "p" and val in "}]":
                self.i += 1
                if val != close:
                    self.errors.append(("unbalanced " + val, ln))
                    continue
                return o
            if kind == "p":
                self.errors.append(("unexpected " + repr(val), ln)); self.i += 1
                continue
            self.i += 1
            if kind == "u" and val.startswith("include") and self.peek()[0] in ("s", "u"):
                self.i += 1                                  # include "file" / include required("x")
                continue
            parts = [x.strip() for x in val.split(".")] if kind == "u" else [val]
            nk, nv, _nl = self.peek()
            if nk == "p" and nv in ":=":
                self.i += 1
            elif not (nk == "p" and nv == "{"):
                self.errors.append(("key without value: " + val[:40], ln))
                continue
            self._assign(o, [p for p in parts if p], self.value(depth), ln)
    def value(self, depth: int) -> Any:
        kind, val, ln = self.peek()
        if kind == "p" and val == "{":
            self.i += 1
            return self.obj("}", depth + 1)
        if kind == "p" and val == "[":
            self.i += 1
            arr = HList(); arr.line = ln
            while True:
                self.skip_sep()
                k2, v2, l2 = self.peek()
                if k2 == "eof":
                    self.errors.append(("unterminated array", ln)); return arr
                if k2 == "p" and v2 == "]":
                    self.i += 1; return arr
                before = self.i
                arr.append(self.value(depth + 1))
                if self.i == before:
                    self.errors.append(("unexpected " + repr(v2), l2)); self.i += 1
        if kind == "s":
            self.i += 1
            while self.peek()[0] == "s":          # "a" "b" concatenation
                val += self.peek()[1]; self.i += 1
            return val
        if kind == "u":
            self.i += 1
            low = val.lower()
            if low in ("true", "yes", "on", "false", "no", "off"):
                return low in ("true", "yes", "on")
            if low == "null":
                return None
            if re.fullmatch(r"-?\d+", val):
                return int(val)
            return float(val) if re.fullmatch(r"-?\d+\.\d+", val) else val
        return None
    @staticmethod
    def _assign(o: HObj, parts: List[str], val: Any, ln: int) -> None:
        cur = o
        for p in parts[:-1]:
            if not isinstance(cur.get(p), HObj):
                cur[p] = HObj(ln); cur.lines[p] = ln
            cur = cur[p]
        k = parts[-1] if parts else ""
        if isinstance(val, HObj) and isinstance(cur.get(k), HObj):
            for kk, vv in val.items():
                cur[k][kk] = vv
                cur[k].lines[kk] = val.lines.get(kk, ln)
        else:
            cur[k] = val
        cur.lines[k] = ln

def parse_hocon(text: str) -> Tuple[HObj, List[Tuple[str, int]]]:
    p = HoconParser(text)
    try:
        return p.parse(), p.errors
    except RecursionError:
        return HObj(), [("nesting too deep", 0)]

def hget(o: Any, path: str, default: Any = None) -> Any:
    cur = o
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur

def hline(o: Any, path: str) -> int:
    parts = path.split(".")
    cur = o
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return 0
        cur = cur[part]
    return getattr(cur, "lines", {}).get(parts[-1], getattr(cur, "line", 0)) if isinstance(cur, dict) else 0
