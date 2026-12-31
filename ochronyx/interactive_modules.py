from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_exists
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import ansi_colour_system as ui
from .identity import __author__, __version__, __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .configuration import CONFIG, _CONFIG_FILE, save_config
from .discovery_orchestration import apply_min_severity, discover, run_audit
from .export_save_oheaders_style import offer_clipboard, offer_export, offer_save
from .finding_model import MITRE_NAMES, PRODUCTS, SEVERITIES, _SEV_COLOR, sev_label
from .hardened_templates import TEMPLATES
from .remediation_plan import _PLAN_CMDS, remediation_plan
from .rendering import render_report
from .rule_registry import RULES
from .secret_masking_file_helpers import parse_int
from .self_test_demo import run_demo
from .ui_primitives import ask, banner, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn, wrap_print

_LAST: Dict[str, Any] = {}


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _finish(report: Dict[str, Any], label: str) -> None:
    if all(why_unknown(f["path"]) for f in report["files"]):
        err("Not graded: no time-sync configuration with settings.")
        return
    rep = apply_min_severity(_without_accepted(report), CONFIG.get("min_severity", "info"))
    render_report(rep)
    _LAST["report"] = rep
    offer_export(rep, label)


def _ask_path(prompt: str, default: str = "") -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    if not p:
        err("No path entered.")
        return None
    if not path_exists(Path(p).expanduser()):
        err(f"Not found: {p}")
        return None
    return p


def module_file(product: str) -> None:
    defaults = {"chrony": "/etc/chrony/chrony.conf", "ntpd": "/etc/ntp.conf",
                "timesyncd": "/etc/systemd/timesyncd.conf", "openntpd": "/etc/openntpd/ntpd.conf"}
    print_header(f"Audit {PRODUCTS[product]} configuration")
    p = _ask_path("Configuration file", defaults[product])
    if not p:
        return
    kw: Dict[str, Any] = {}
    key = {"chrony": "chrony", "ntpd": "ntp", "timesyncd": "timesyncd", "openntpd": "openntp"}[product]
    kw[key] = [p]
    rep = spinner_run(lambda: run_audit(**kw), "auditing")
    _finish(rep, product)


def module_root() -> None:
    print_header("Auto-discover under an offline root")
    hint("Point at a mounted image, container rootfs or extracted backup.")
    p = _ask_path("Root directory", CONFIG.get("default_root", "/"))
    if not p:
        return
    found = discover(Path(p).expanduser())
    section("Discovered")
    n = 0
    for k in ("chrony", "ntpd", "timesyncd", "openntpd"):
        for f in found[k]:
            print(f"  {color(k, C.CYAN):<20} {f}")
            n += 1
    for u, files in found["units"].items():
        for f in files:
            print(f"  {color('unit:' + u, C.CYAN):<20} {f}")
            n += 1
    if not n:
        warn("Nothing found.")
    rep = spinner_run(lambda: run_audit(root=p), "auditing")
    _finish(rep, "root")


def module_scan() -> None:
    print_header("Scan this system (read-only)")
    info("Reads /etc and systemd unit directories; nothing is modified.")
    rep = spinner_run(lambda: run_audit(root="/"), "scanning")
    _finish(rep, "scan")


def render_rules(product: Optional[str] = None) -> None:
    rows = []
    for r in RULES.values():
        if product and r.product != product:
            continue
        rows.append([r.rid, color(r.severity, _SEV_COLOR[r.severity]), r.product, r.cwe, r.mitre, r.title])
    table(["Rule", "Sev", "Product", "CWE", "MITRE", "Title"], rows, max_col=58)
    print()
    info(f"{len(rows)} rule(s).")


def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.strip().upper())
    if not r:
        err(f"Unknown rule '{rid}'.")
        close = [k for k in RULES if k.startswith(rid.strip().upper()[:3])]
        if close:
            hint("Known: " + ", ".join(close[:12]) + (" …" if len(close) > 12 else ""))
        return False
    print_header(f"{r.rid} — {r.title}")
    print(f"  {color('Severity :', C.DIM)} {sev_label(r.severity)}")
    print(f"  {color('Product  :', C.DIM)} {PRODUCTS.get(r.product, r.product)}")
    print(f"  {color('CWE      :', C.DIM)} {r.cwe}")
    mname = MITRE_NAMES.get(r.mitre, "")
    print(f"  {color('MITRE    :', C.DIM)} {r.mitre}  {color(mname, C.DIM)}")
    section("Description")
    wrap_print(r.desc, indent=4, clr=C.WHITE)
    section("Remediation")
    wrap_print(r.fix, indent=4, clr=C.GREEN)
    if r.rid in _PLAN_CMDS:
        section("Plan snippet")
        print("    " + color(_PLAN_CMDS[r.rid], C.MAGENTA))
    return True


def module_rules() -> None:
    print_header("Rule catalogue")
    opts = {"1": "All rules", "2": "chrony", "3": "ntpd / ntpsec", "4": "systemd-timesyncd",
            "5": "OpenNTPD", "6": "systemd units", "7": "General"}
    ch = menu_choice(opts, "Filter")
    if not ch:
        return
    prod = {"1": None, "2": "chrony", "3": "ntpd", "4": "timesyncd", "5": "openntpd",
            "6": "systemd", "7": "general"}[ch]
    render_rules(prod)


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule id (e.g. CHR-001)")
    if rid:
        explain_rule(rid)


def module_templates() -> None:
    print_header("Hardened configuration templates")
    keys = list(TEMPLATES)
    opts = {str(i + 1): f"{k:<14} → {TEMPLATES[k][0]}" for i, k in enumerate(keys)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    name = keys[int(ch) - 1]
    fname, content = TEMPLATES[name]
    section(fname)
    for ln in content.splitlines():
        clr = C.DIM if ln.startswith("#") else C.WHITE
        print("    " + color(ln, clr))
    offer_save(content, fname)
    offer_clipboard(content)


def module_plan() -> None:
    print_header("Remediation plan for last audit")
    rep = _LAST.get("report")
    if not rep:
        warn("Run an audit first.")
        return
    plan = remediation_plan(rep)
    for ln in plan.splitlines():
        print("  " + color(ln, C.DIM if ln.startswith("#") else C.WHITE))
    offer_save(plan, "ochronyx-plan.sh")



def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OChronyX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ochronyx-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    rows = [[k, str(v)] for k, v in CONFIG.items()]
    table(["Key", "Value"], rows, max_col=60)
    print()
    key = ask("Key to change (blank = back)")
    if not key:
        return
    if key not in CONFIG:
        err("Unknown key.")
        return
    cur = CONFIG[key]
    val = ask(f"New value for {key}", str(cur))
    if isinstance(cur, bool):
        CONFIG[key] = val.lower() in ("1", "y", "yes", "true", "on")
    elif isinstance(cur, int):
        iv = parse_int(val)
        if iv is None:
            err("Not an integer.")
            return
        CONFIG[key] = iv
    else:
        if key in ("min_severity",) and val not in SEVERITIES:
            err(f"Must be one of {SEVERITIES}")
            return
        if key == "fail_on" and val not in SEVERITIES + ["none"]:
            err("Must be a severity or 'none'.")
            return
        CONFIG[key] = val
    if save_config(CONFIG):
        ok("Saved.")


def module_demo() -> None:
    run_demo(verbose=True)


def module_about() -> None:
    print_header("About OChronyX")
    lines = [
        ("Tool", "OChronyX — offline time-synchronization configuration auditor"),
        ("Version", f"{__version__}"),
        ("Author", __author__), ("Website", __website__), ("License", "GPL-3.0"),
        ("Covers", "chrony, ntpd / ntpsec, systemd-timesyncd, OpenNTPD, systemd units"),
        ("Rules", str(len(RULES))), ("Mode", "Read-only, stdlib only, no network"),
        ("Settings", str(_CONFIG_FILE)),
    ]
    for k, v in lines:
        print(f"  {color(k + ':', C.DIM):<22} {color(v, C.WHITE)}")
    section("Why time matters")
    wrap_print("Kerberos rejects tickets outside a 5-minute skew, TLS certificate validity, "
               "TOTP codes, log correlation and forensic timelines all depend on correct time. "
               "Open NTP servers are also classic DDoS amplifiers (monlist, mode 6/7).", indent=4)


_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN, "Audit chrony", "chrony.conf / chronyd.conf (+includes)"),
    ("2", C.GREEN, "Audit ntpd/ntpsec", "ntp.conf"),
    ("3", C.GREEN, "Audit timesyncd", "timesyncd.conf"),
    ("4", C.GREEN, "Audit OpenNTPD", "ntpd.conf"),
    ("5", C.CYAN, "Auto-discover root", "offline image / rootfs"),
    ("6", C.CYAN, "Scan this system", "read-only scan of /"),
    ("7", C.BLUE, "Rule catalogue", "CWE / MITRE mapping"),
    ("8", C.BLUE, "Explain rule", "details + remediation"),
    ("9", C.BLUE, "Hardened templates", "chrony / ntpsec / timesyncd / ..."),
    ("P", C.MAGENTA, "Remediation plan", "for last audit"),
    ("B", C.MAGENTA, "Compare reports", "what is new, what was resolved"),
    ("D", C.MAGENTA, "Self-test demo", "weak vs hardened"),
    ("S", C.YELLOW, "Settings", ""),
    ("A", C.YELLOW, "About", ""),
    ("X", C.RED, "Exit", ""),
]


_DISPATCH: Dict[str, Any] = {
    "1": lambda: module_file("chrony"),
    "2": lambda: module_file("ntpd"),
    "3": lambda: module_file("timesyncd"),
    "4": lambda: module_file("openntpd"),
    "5": module_root, "6": module_scan, "7": module_rules, "8": module_explain,
    "9": module_templates, "P": module_plan, "B": module_compare, "D": module_demo,
    "S": module_settings, "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
