from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from .ansi_colour_system import C, color
from .finding_model import sev_label
from .ui_primitives import err, info, section

def _fkey(f: Dict[str, Any]) -> str:
    return f"{f['rule']}|{Path(f['file']).name}|{f['evidence']}"


def diff_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    o = {_fkey(f): f for f in old.get("findings", [])}
    n = {_fkey(f): f for f in new.get("findings", [])}
    return {
        "added": [n[k] for k in sorted(n) if k not in o],
        "removed": [o[k] for k in sorted(o) if k not in n],
        "unchanged": len([k for k in n if k in o]),
        "score_old": old.get("score"), "score_new": new.get("score"),
    }


def render_diff(d: Dict[str, Any]) -> None:
    section("Baseline comparison")
    so, sn = d["score_old"], d["score_new"]
    delta = (sn or 0) - (so or 0)
    clr = C.GREEN if delta >= 0 else C.RED
    print(f"  Score {so} → {sn}  ({color(f'{delta:+d}', clr)})")
    for f in d["added"]:
        print(f"  {color('+', C.RED)} {sev_label(f['severity'])} {f['rule']} {f['title']}")
    for f in d["removed"]:
        print(f"  {color('-', C.GREEN)} {sev_label(f['severity'])} {f['rule']} {f['title']}")
    info(f"{d['unchanged']} unchanged finding(s).")


def load_report(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(Path(path).expanduser(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and "findings" in data:
            return data
        err("Not an OChronyX JSON report.")
    except (OSError, ValueError) as e:
        err(f"Cannot load report: {e}")
    return None
