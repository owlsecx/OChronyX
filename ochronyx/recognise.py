from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:server|servers|pool|peer|allow|deny|cmdallow|cmddeny|cmdport|bindaddress|bindcmdaddress|driftfile|makestep|rtcsync|keyfile|keys|leapsectz|logdir|log|refclock|ntsdumpdir|ntstrustedcerts|ntsservercert|sourcedir|confdir|include|includefile|local|port|stratumweight|minsources|maxupdateskew|authselectmode|user|dumpdir|restrict|broadcast|broadcastclient|multicastclient|manycast\w*|statsdir|statistics|filegen|disable|enable|trustedkey|requestkey|controlkey|crypto|interface|nts|tinker|tos|leapfile|leapseclist|logfile|logconfig|fudge|listen\s+on|sensor|constraints?|NTP|FallbackNTP|RootDistanceMaxSec|PollInterval\w+|Exec\w*)\b(?!\s*\() | ^\s*\[(?:Time|Service|Unit)\]""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no time-sync setting in it"


def known_only(paths, skipped: List[Tuple[str, str]]) -> List[str]:
    """The files that can be graded; the others go to `skipped` with the reason."""
    out = []
    for p in paths or []:
        why = why_unknown(Path(p).expanduser())
        if why:
            skipped.append((str(p), why))
        else:
            out.append(p)
    return out
