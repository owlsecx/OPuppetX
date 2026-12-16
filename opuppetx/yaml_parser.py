from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .puppet_dsl import _split_top
from .value_helpers import unquote

# ═══════════════════════════════════════════════════════════════
# YAML parser (subset)
# ═══════════════════════════════════════════════════════════════


def yaml_scalar(v: str) -> Any:
    s = v.strip()
    if not s:
        return None
    if s[0] in "'\"" and len(s) >= 2 and s[-1] == s[0]:
        inner = s[1:-1]
        return inner.replace("''", "'") if s[0] == "'" else inner.replace('\\"', '"').replace("\\n", "\n")
    if s.startswith("[") and s.endswith("]"):
        body = s[1:-1].strip()
        return [yaml_scalar(x) for x in _split_flow(body)] if body else []
    if s.startswith("{") and s.endswith("}"):
        d: Dict[str, Any] = {}
        for item in _split_flow(s[1:-1]):
            if ":" in item:
                k, _, vv = item.partition(":")
                d[unquote(k.strip())] = yaml_scalar(vv)
        return d
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s) and not (len(s) > 1 and s.startswith("0")):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s

def _split_flow(body: str) -> List[str]:
    return [c.strip() for c, _o in _split_top(body, ",") if c.strip()]

def _yaml_strip_comment(s: str) -> str:
    q = ""
    for i, c in enumerate(s):
        if q:
            if c == q:
                q = ""
        elif c in "'\"" and (i == 0 or s[i - 1] in " :-[{,"):
            q = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()

_YKEY_RE = re.compile(r"""^((?:"[^"]*"|'[^']*'|[^\s'"#][^#]*?))\s*:(?:\s+(.*))?$""")

def _is_item(s: str) -> bool:
    return s == "-" or s.startswith("- ")

class YamlDoc:
    def __init__(self, text: str) -> None:
        self.raw = text.splitlines()
        self.errors: List[Tuple[str, int]] = []
        self.lines: Dict[str, int] = {}
        self.leaves: List[Tuple[str, str, Any, int]] = []   # (path, key, value, line)
        self.entries: List[List[Any]] = []
        for n, r in enumerate(self.raw, 1):
            body = "" if r.strip() in ("---", "...") or r.startswith("%") else _yaml_strip_comment(r)
            if not body.strip():
                continue
            ind = len(body) - len(body.lstrip(" "))
            self.entries.append([ind, body.strip(), n])
        self.i = 0
        try:
            self.data = self._block(0, 0, "") if self.entries else {}
        except RecursionError:
            self.data = {}
            self.errors.append(("nesting too deep", 0))
    def _block_scalar(self, ind: int, lineno: int, style: str) -> str:
        out: List[str] = []
        j = lineno  # raw index of next line (1-based lineno → 0-based next)
        while j < len(self.raw):
            r = self.raw[j]
            if r.strip() and (len(r) - len(r.lstrip(" "))) <= ind:
                break
            out.append(r.strip())
            j += 1
        while self.i < len(self.entries) and self.entries[self.i][2] <= j:
            self.i += 1
        return ("\n" if style.startswith("|") else " ").join(out).strip()
    def _block(self, ind: int, depth: int, path: str) -> Any:
        if depth > 60:
            raise RecursionError
        if self.i >= len(self.entries):
            return None
        e = self.entries[self.i]
        return self._seq(e[0], depth, path) if _is_item(e[1]) else self._map(e[0], depth, path)
    def _seq(self, ind: int, depth: int, path: str) -> List[Any]:
        out: List[Any] = []
        while self.i < len(self.entries):
            e = self.entries[self.i]
            if e[0] != ind or not _is_item(e[1]):
                break
            p = path + "[" + str(len(out)) + "]"
            rest = e[1][1:].lstrip()
            self.lines[p] = e[2]
            if not rest:
                self.i += 1
                if self.i < len(self.entries) and self.entries[self.i][0] > ind:
                    out.append(self._block(self.entries[self.i][0], depth + 1, p))
                else:
                    out.append(None)
                continue
            plain_key = not rest.startswith(("'", '"', "[", "{")) and bool(_YKEY_RE.match(rest))
            quoted_key = rest[0] in "'\"" and bool(re.match(r"""^("[^"]*"|'[^']*')\s*:(\s|$)""", rest))
            if plain_key or quoted_key:
                # "- key: value" → mapping whose keys sit at the column of "key"
                e[0] = ind + (len(e[1]) - len(rest))
                e[1] = rest
                out.append(self._map(e[0], depth + 1, p))
                continue
            self.i += 1
            v: Any = self._block_scalar(ind, e[2], rest) if rest.startswith(("|", ">")) else yaml_scalar(rest)
            out.append(v)
            self.leaves.append((p, "", v, e[2]))
        return out
    def _map(self, ind: int, depth: int, path: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        v: Any = None
        while self.i < len(self.entries):
            e = self.entries[self.i]
            if e[0] < ind:
                break
            if e[0] > ind:
                self.errors.append(("unexpected indentation", e[2]))
                self.i += 1
                continue
            if _is_item(e[1]):
                break
            m = _YKEY_RE.match(e[1])
            if not m:
                self.errors.append(("not a key: " + e[1][:40], e[2]))
                self.i += 1
                continue
            k = unquote(m.group(1).strip())
            rest = (m.group(2) or "").strip()
            p = path + "." + k if path else k
            self.lines[p] = e[2]
            self.i += 1
            if not rest or rest.startswith("&"):
                nxt = self.entries[self.i] if self.i < len(self.entries) else None
                if nxt and (nxt[0] > ind or (nxt[0] == ind and _is_item(nxt[1]))):
                    out[k] = self._block(nxt[0], depth + 1, p)
                else:
                    out[k] = None
                    self.leaves.append((p, k, None, e[2]))
                continue
            v = self._block_scalar(ind, e[2], rest) if rest.startswith(("|", ">")) else yaml_scalar(rest)
            out[k] = v
            self.leaves.append((p, k, v, e[2]))
        return out

def ywalk_keys(o: Any) -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    if isinstance(o, dict):
        for k, v in o.items():
            out.append((str(k).lstrip(":"), v))
            out.extend(ywalk_keys(v))
    elif isinstance(o, list):
        for v in o:
            out.extend(ywalk_keys(v))
    return out
