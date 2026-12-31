from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict

from .ansi_colour_system import C, color
from .configuration import CONFIG
from .discovery_orchestration import grade_color
from .finding_model import PRODUCTS, SEVERITIES, _SEV_COLOR, sev_label
from .ui_primitives import info, ok, print_header, section, table, wrap_print

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_files(report: Dict[str, Any]) -> None:
    section("Files examined")
    if not report["files"]:
        info("No files examined.")
        return
    rows = [[f["product"], f["mode"], f["status"], f["path"]] for f in report["files"]]
    table(["Product", "Mode", "Status", "Path"], rows, max_col=60)


def render_findings(report: Dict[str, Any], verbose: bool = True) -> None:
    section(f"Findings ({len(report['findings'])})")
    if not report["findings"]:
        ok("No findings at the selected severity.")
        return
    show_fix = CONFIG.get("show_remediation", True)
    show_ev = CONFIG.get("show_evidence", True)
    for f in report["findings"]:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE + C.BOLD)}")
        if loc:
            print(f"        {color('where :', C.DIM)} {loc}")
        if verbose:
            if show_ev and f["evidence"]:
                print(f"        {color('ev    :', C.DIM)} {color(f['evidence'], C.MAGENTA)}")
            print(f"        {color('map   :', C.DIM)} {f['cwe']}  {f['mitre']}")
            wrap_print(f["detail"], indent=8)
            if show_fix:
                wrap_print("Fix: " + f["fix"], indent=8, clr=C.GREEN)
        print()


def render_summary(report: Dict[str, Any]) -> None:
    section("Summary")
    g = report["grade"]
    print(f"  {color('Score  :', C.DIM)} {score_bar(report['score'])} "
          f"{color(str(report['score']) + '/100', C.WHITE + C.BOLD)}   "
          f"{color('Grade : ' + g, grade_color(g))}")
    print(f"  {color('Daemons:', C.DIM)} {', '.join(PRODUCTS.get(d, d) for d in report['daemons']) or 'none'}")
    parts = []
    for s in SEVERITIES:
        n = report["counts"].get(s, 0)
        parts.append(color(f"{s}:{n}", _SEV_COLOR[s]))
    print(f"  {color('Counts :', C.DIM)} " + "  ".join(parts))


def render_report(report: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OChronyX — Time-Sync Configuration Audit")
    render_files(report)
    render_findings(report, verbose)
    render_summary(report)
    print(accepted_text(report), end="")
