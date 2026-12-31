from __future__ import annotations

from .presence import path_exists
import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

_APP_DIR      = Path.home() / "OChronyX"


_CONFIG_FILE  = _APP_DIR / "config.json"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "min_severity":     "info",
    "fail_on":          "none",
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
    "show_remediation": True,
    "show_evidence":    True,
    "follow_includes":  True,
    "max_include_depth": 6,
    "default_root":     "/",
}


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
