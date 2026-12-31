from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity import __version__
from .ansi_colour_system import C
from .audit_context_findings import Audit, filter_findings
from .chrony_parser_analyzer import analyze_chrony, parse_chrony
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_rank
from .ntpd_ntpsec_parser_analyzer import analyze_ntp, parse_ntp
from .openntpd import analyze_openntpd, parse_openntpd
from .secret_masking_file_helpers import read_text
from .systemd_timesyncd import analyze_timesyncd
from .systemd_units_drop_ins import UNIT_DAEMONS, analyze_unit
from .ui_primitives import stamp

DISCOVERY: Dict[str, List[str]] = {
    "chrony": ["etc/chrony.conf", "etc/chrony/chrony.conf", "etc/chronyd.conf",
               "etc/chrony/chronyd.conf", "usr/local/etc/chrony.conf"],
    "ntpd": ["etc/ntp.conf", "etc/ntpsec/ntp.conf", "etc/ntp/ntp.conf",
             "usr/local/etc/ntp.conf"],
    "timesyncd": ["etc/systemd/timesyncd.conf", "usr/lib/systemd/timesyncd.conf",
                  "lib/systemd/timesyncd.conf"],
    "openntpd": ["etc/openntpd/ntpd.conf", "etc/ntpd.conf", "usr/local/etc/ntpd.conf"],
}


TIMESYNCD_DROPIN_DIRS = ["usr/lib/systemd/timesyncd.conf.d", "lib/systemd/timesyncd.conf.d",
                         "run/systemd/timesyncd.conf.d", "etc/systemd/timesyncd.conf.d"]


UNIT_DIRS = ["usr/lib/systemd/system", "lib/systemd/system", "run/systemd/system",
             "etc/systemd/system"]


def _is_openntpd(path: Path) -> bool:
    """/etc/ntpd.conf is shared by OpenNTPD and some ntpd builds — sniff the syntax."""
    text, _ = read_text(path)
    if not text:
        return False
    return bool(re.search(r"^\s*(servers|constraints?|listen\s+on|sensor)\b", text, re.M))


def discover(root: Path) -> Dict[str, Any]:
    """Locate time-sync configuration under an offline root (or '/')."""
    found: Dict[str, Any] = {"chrony": [], "ntpd": [], "timesyncd": [], "openntpd": [], "units": {}}
    for prod, rels in DISCOVERY.items():
        for rel in rels:
            p = root / rel
            if path_is_file(p):
                if prod == "openntpd" and rel.endswith("etc/ntpd.conf") and not _is_openntpd(p):
                    continue
                if prod in ("chrony", "ntpd") and found[prod]:
                    continue   # first match wins (daemon reads one main file)
                found[prod].append(p)
    ts = list(found["timesyncd"])
    if ts:
        # /etc overrides vendor copy
        etc = [p for p in ts if "etc/" in str(p)]
        found["timesyncd"] = etc[:1] or ts[:1]
    drop: Dict[str, Path] = {}
    for rel in TIMESYNCD_DROPIN_DIRS:
        d = root / rel
        if path_is_dir(d):
            for f in sorted(d.glob("*.conf")):
                drop[f.name] = f
    found["timesyncd"].extend(drop[k] for k in sorted(drop))
    for unit in UNIT_DAEMONS:
        files: List[Path] = []
        main = None
        for rel in UNIT_DIRS:
            p = root / rel / f"{unit}.service"
            if path_is_file(p):
                main = p
        if main:
            files.append(main)
        dmap: Dict[str, Path] = {}
        for rel in UNIT_DIRS:
            d = root / rel / f"{unit}.service.d"
            if path_is_dir(d):
                for f in sorted(d.glob("*.conf")):
                    dmap[f.name] = f
        files.extend(dmap[k] for k in sorted(dmap))
        if files:
            found["units"][unit] = files
    return found


def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    penalty = 0
    seen = set()
    for f in findings:
        k = (f["rule"], f["severity"])
        if k in seen:
            penalty += _SEV_PENALTY.get(f["severity"], 0) // 3
            continue
        seen.add(k)
        penalty += _SEV_PENALTY.get(f["severity"], 0)
    score = max(0, 100 - penalty)
    return score, _letter(score)


def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"


def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)


def run_audit(chrony: Optional[List[str]] = None, ntp: Optional[List[str]] = None,
              timesyncd: Optional[List[str]] = None, openntp: Optional[List[str]] = None,
              root: Optional[str] = None, units: Optional[Dict[str, List[Path]]] = None
              ) -> Dict[str, Any]:
    """Run the full audit. Explicit files and/or an offline root may be combined."""
    audit = Audit()
    rootp = Path(root).expanduser() if root else None
    targets: Dict[str, Any] = {
        "chrony": [Path(p).expanduser() for p in (chrony or [])],
        "ntpd": [Path(p).expanduser() for p in (ntp or [])],
        "timesyncd": [Path(p).expanduser() for p in (timesyncd or [])],
        "openntpd": [Path(p).expanduser() for p in (openntp or [])],
        "units": dict(units or {}),
    }
    if rootp is not None:
        disc = discover(rootp)
        for k in ("chrony", "ntpd", "timesyncd", "openntpd"):
            for p in disc[k]:
                if p not in targets[k]:
                    targets[k].append(p)
        for u, files in disc["units"].items():
            targets["units"].setdefault(u, files)
    summaries: Dict[str, Any] = {}
    for p in targets["chrony"]:
        dirs = parse_chrony(p, audit, rootp)
        if dirs or path_exists(p):
            summaries.setdefault("chrony", []).append(analyze_chrony(dirs, audit, rootp))
    for p in targets["ntpd"]:
        dirs = parse_ntp(p, audit, rootp)
        if dirs or path_exists(p):
            summaries.setdefault("ntpd", []).append(analyze_ntp(dirs, audit, rootp))
    if targets["timesyncd"]:
        summaries["timesyncd"] = [analyze_timesyncd(targets["timesyncd"], audit)]
    for p in targets["openntpd"]:
        dirs = parse_openntpd(p, audit)
        summaries.setdefault("openntpd", []).append(analyze_openntpd(dirs, audit))
    for u, files in sorted(targets["units"].items()):
        summaries.setdefault("systemd", []).append(analyze_unit(u, files, audit))
    daemons = [k for k in ("chrony", "ntpd", "timesyncd", "openntpd") if summaries.get(k)]
    if len(daemons) > 1:
        audit.add("GEN-002", "", 0, ", ".join(daemons),
                  f"Configured implementations: {', '.join(daemons)}.")
    if not daemons and not summaries.get("systemd"):
        audit.add("GEN-005", str(rootp or ""), 0, "nothing found")
    findings = audit.sorted_findings()
    score, grade = compute_score(findings)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    return {
        "tool": "OChronyX", "version": __version__, "generated": stamp(),
        "root": str(rootp) if rootp else "", "daemons": daemons,
        "files": audit.files, "summaries": summaries, "findings": findings,
        "counts": counts, "score": score, "grade": grade,
    }


def apply_min_severity(report: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    rep = dict(report)
    rep["findings"] = filter_findings(report["findings"], min_sev)
    rep["min_severity"] = min_sev
    return rep


def fail_triggered(report: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    floor = sev_rank(fail_on)
    return any(sev_rank(f["severity"]) >= floor for f in report["findings"])
