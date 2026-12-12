from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__, __website__
from .ansi_colour_system import C, color, set_no_color
from .baseline_diff import diff_reports, load_report, render_diff
from .configuration import CONFIG
from .discovery_orchestration import apply_min_severity, fail_triggered, run_audit
from .exporters import EXPORTERS, report_to_txt
from .finding_model import SEVERITIES
from .hardened_templates import TEMPLATES, get_template
from .interactive_modules import explain_rule, main_menu, render_rules
from .remediation_plan import remediation_plan
from .rendering import render_report
from .self_test_demo import run_demo
from .systemd_units_drop_ins import UNIT_DAEMONS

_EPILOG = """examples:
  OChronyX --chrony /etc/chrony/chrony.conf          audit chrony
  OChronyX --ntp /etc/ntpsec/ntp.conf --format md -o ntp.md
  OChronyX --timesyncd /etc/systemd/timesyncd.conf
  OChronyX --openntp /etc/openntpd/ntpd.conf
  OChronyX --root /mnt/image --format sarif -o time.sarif
  OChronyX --scan --min-severity medium --fail-on high
  OChronyX --list-rules                               rule catalogue
  OChronyX --explain CHR-001                          rule details
  OChronyX --template chrony > chrony.conf            hardened template
  OChronyX --demo                                     self-test

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 demo detection missed
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] Written {p} ({len(text.encode()):,} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[!] Cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OChronyX",
        description="OChronyX — offline time-synchronization configuration auditor "
                    "(chrony, ntpd/ntpsec, systemd-timesyncd, OpenNTPD).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("targets")
    g.add_argument("--chrony", action="append", metavar="FILE", help="chrony.conf / chronyd.conf")
    g.add_argument("--ntp", action="append", metavar="FILE", help="ntp.conf (ntpd / ntpsec)")
    g.add_argument("--timesyncd", action="append", metavar="FILE",
                   help="timesyncd.conf (repeat for drop-ins, in order)")
    g.add_argument("--openntp", action="append", metavar="FILE", help="OpenNTPD ntpd.conf")
    g.add_argument("--unit", action="append", metavar="FILE",
                   help="systemd unit or drop-in for chronyd/ntpd (name decides daemon)")
    g.add_argument("--root", metavar="DIR", help="auto-discover under an offline root")
    g.add_argument("--scan", action="store_true", help="scan this system (read-only, root '/')")
    o = ap.add_argument_group("output")
    o.add_argument("--format", "-f", choices=["text", "txt", "md", "json", "csv", "sarif", "plan"],
                   default="text", help="output format (default: coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None, help="hide lower findings")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if a finding at/above this severity exists")
    o.add_argument("--brief", action="store_true", help="text output without details")
    o.add_argument("--score-only", action="store_true", help="print only score and grade")
    o.add_argument("--baseline", metavar="JSON", help="compare with a previous JSON report")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    i = ap.add_argument_group("information")
    i.add_argument("--list-rules", action="store_true", help="list all rules")
    i.add_argument("--explain", metavar="RULE", help="explain a rule")
    i.add_argument("--template", choices=sorted(TEMPLATES), help="print a hardened template")
    i.add_argument("--demo", action="store_true", help="run the self-test demo")
    i.add_argument("--version", action="version",
                   version=f"OChronyX {__version__} ({__website__})")
    return ap


def _units_from_args(paths: List[str]) -> Dict[str, List[Path]]:
    units: Dict[str, List[Path]] = {}
    for p in paths:
        pp = Path(p).expanduser()
        name = pp.parent.name[:-len(".service.d")] if pp.parent.name.endswith(".service.d") else pp.stem
        if name not in UNIT_DAEMONS:
            low = pp.name.lower()
            name = "chronyd" if "chrony" in low else "ntpd" if "ntp" in low else name
        units.setdefault(name, []).append(pp)
    for k in units:
        units[k].sort(key=lambda x: (x.suffix != ".service", x.name))
    return units


def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    if args.demo:
        return run_demo(verbose=True)
    if args.list_rules:
        render_rules()
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template:
        return _emit(get_template(args.template) or "", args.output)
    root = "/" if args.scan else args.root
    if root and not Path(root).expanduser().is_dir():
        print(f"[!] Root directory not found: {root}", file=sys.stderr)
        return 1
    for lst in (args.chrony, args.ntp, args.timesyncd, args.openntp, args.unit):
        for p in lst or []:
            if not Path(p).expanduser().exists():
                print(f"[!] File not found: {p}", file=sys.stderr)
                return 1
    if not any([args.chrony, args.ntp, args.timesyncd, args.openntp, args.unit, root]):
        build_parser().print_help()
        return 1
    report = run_audit(chrony=args.chrony, ntp=args.ntp, timesyncd=args.timesyncd,
                       openntp=args.openntp, root=root,
                       units=_units_from_args(args.unit or []))
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    rep = apply_min_severity(report, min_sev)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if args.score_only:
        print(f"{rep['score']}/100 {rep['grade']}")
    elif args.format == "text":
        if args.output:
            rc = _emit(report_to_txt(rep), args.output)
            if rc:
                return rc
        else:
            render_report(rep, verbose=not args.brief)
    elif args.format == "plan":
        rc = _emit(remediation_plan(rep), args.output)
        if rc:
            return rc
    else:
        key = "txt" if args.format == "txt" else args.format
        rc = _emit(EXPORTERS[key][0](rep), args.output)
        if rc:
            return rc
    if args.baseline:
        base = load_report(args.baseline)
        if base is None:
            return 1
        render_diff(diff_reports(base, rep))
    if fail_triggered(rep, fail_on):
        print(f"[!] fail-on '{fail_on}' threshold reached", file=sys.stderr)
        return 2
    return 0


def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
