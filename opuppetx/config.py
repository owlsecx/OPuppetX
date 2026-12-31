from __future__ import annotations

from .presence import path_exists
from pathlib import Path
from typing import Any, Dict
import json

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# Configuration
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OPuppetX"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":       "",
    "min_severity":       "info", "fail_on":            "none", "max_depth":          10, "max_files":          2000,
    "check_perms":        True, "scan_manifests":     True, "scan_hieradata":     True, "max_ca_ttl_days":    1825, "max_runinterval_h":  24,
    "min_keylength":      2048, "show_secrets":       False, "save_dir":           str(_APP_DIR), "clipboard":          True,}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if path_exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
