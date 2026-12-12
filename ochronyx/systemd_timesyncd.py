from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

from .audit_context_findings import Audit
from .secret_masking_file_helpers import file_mode, parse_timespan, read_text

TIMESYNCD_KEYS = {"ntp", "fallbackntp", "rootdistancemaxsec", "pollintervalminsec",
                  "pollintervalmaxsec", "connectionretrysec", "saveintervalsec"}


def parse_ini(path: Path, audit: Audit, product: str) -> List[Tuple[str, str, str, int]]:
    """Parse a systemd-style INI file → list of (section, key, value, line)."""
    text, problem = read_text(path)
    mode = file_mode(path)
    if text is None:
        audit.note_file(product, path, mode, problem)
        audit.add("GEN-004", str(path), 0, problem)
        return []
    audit.note_file(product, path, mode, "parsed" if not problem else problem)
    audit.check_file_perms(product, path)
    out = []
    sect = ""
    cont = ""
    cont_line = 0
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if cont:
            s = cont + " " + s
            ln = cont_line
            cont = ""
        if not s or s[0] in "#;":
            continue
        if s.endswith("\\"):
            cont = s[:-1].strip()
            cont_line = ln
            continue
        if s.startswith("[") and s.endswith("]"):
            sect = s[1:-1].strip()
            continue
        if "=" not in s:
            continue
        k, _, v = s.partition("=")
        out.append((sect, k.strip(), v.strip(), ln))
    return out


def analyze_timesyncd(paths: List[Path], audit: Audit) -> Dict[str, Any]:
    merged: Dict[str, Tuple[str, str, int]] = {}
    for p in paths:
        for sect, k, v, ln in parse_ini(p, audit, "timesyncd"):
            kl = k.lower()
            if sect.lower() != "time":
                audit.add("TSD-008", str(p), ln, f"{k}={v}",
                          f"'{k}' is in section [{sect or 'none'}] and is ignored.")
                continue
            if kl not in TIMESYNCD_KEYS:
                audit.add("GEN-003", str(p), ln, f"{k}={v}", f"Unknown timesyncd key '{k}'.")
                continue
            if kl in ("ntp", "fallbackntp"):
                # list semantics: assignments accumulate, an empty assignment resets
                prev = merged.get(kl, ("", "", 0))[0]
                val = "" if v == "" else (prev + " " + v).strip()
                merged[kl] = (val, str(p), ln)
            else:
                merged[kl] = (v, str(p), ln)
    first = str(paths[0]) if paths else ""
    ntp = merged.get("ntp", ("", first, 0))
    fb = merged.get("fallbackntp")
    summary = {"ntp": ntp[0].split(), "fallback": fb[0].split() if fb else None}
    if not ntp[0].strip():
        if fb is not None and not fb[0].strip():
            audit.add("TSD-004", fb[1], fb[2], "NTP= and FallbackNTP= empty")
        else:
            audit.add("TSD-001", ntp[1], ntp[2], "NTP=" + ntp[0])
            if fb is not None and fb[0].strip():
                audit.add("TSD-009", fb[1], fb[2], "FallbackNTP=" + fb[0])
    elif len(ntp[0].split()) == 1:
        pass
    v = merged.get("rootdistancemaxsec")
    if v:
        sec = parse_timespan(v[0])
        if sec is not None and sec > 5:
            audit.add("TSD-002", v[1], v[2], f"RootDistanceMaxSec={v[0]}",
                      f"Root distance limit {sec:g}s (default 5s).")
    v = merged.get("pollintervalmaxsec")
    if v:
        sec = parse_timespan(v[0])
        if sec is not None and sec > 8192:
            audit.add("TSD-003", v[1], v[2], f"PollIntervalMaxSec={v[0]}")
    v = merged.get("pollintervalminsec")
    if v:
        sec = parse_timespan(v[0])
        if sec is not None and sec < 16:
            audit.add("TSD-006", v[1], v[2], f"PollIntervalMinSec={v[0]}")
    for key, limit in (("connectionretrysec", 3600), ("saveintervalsec", 86400)):
        v = merged.get(key)
        if v:
            sec = parse_timespan(v[0])
            if sec is not None and sec > limit:
                audit.add("TSD-007", v[1], v[2], f"{key}={v[0]}")
    audit.add("TSD-005", first, 0, "systemd-timesyncd (SNTP)")
    return summary
