from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Optional, Tuple
import grp
import stat

# ═══════════════════════════════════════════════════════════════
# Path helpers (--root aware)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""
    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            return self.root / str(pp).lstrip("/") if self.root else pp
        return (base if base is not None else Path.cwd()) / pp
    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def _has_bits(p: Path, bits: int) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & bits)

def is_world_readable(p: Path) -> bool: return _has_bits(p, stat.S_IROTH)
def is_group_readable(p: Path) -> bool: return _has_bits(p, stat.S_IRGRP)
def is_world_writable(p: Path) -> bool: return _has_bits(p, stat.S_IWOTH)
def is_group_writable(p: Path) -> bool: return _has_bits(p, stat.S_IWGRP)
def is_other_accessible(p: Path) -> bool: return _has_bits(p, 0o007)
def is_executable(p: Path) -> bool: return _has_bits(p, 0o111) and path_is_file(p)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def group_name(p: Path) -> str:
    try:
        import grp  # noqa: PLC0415 — unix only
        return grp.getgrgid(p.stat().st_gid).gr_name
    except (ImportError, KeyError, OSError):
        return "?"

def read_text(p: Path, limit: int = 4 * 1024 * 1024) -> Tuple[Optional[str], str]:
    try:
        with open(p, "rb") as f:
            raw = f.read(limit + 1)
    except OSError as e:
        return None, type(e).__name__ + ": " + str(e)
    if b"\x00" in raw[:4096]:
        return None, "binary file"
    return raw[:limit].decode("utf-8", errors="replace"), ""
