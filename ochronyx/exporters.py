from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
import re
import textwrap
from pathlib import Path
from typing import Any, Dict, Tuple

from .identity import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rule_registry import RULES

def report_to_txt(report: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w(f"OChronyX v{__version__} — Time-Sync Configuration Audit\n")
    w(f"Generated : {report['generated']}\n")
    w(f"Root      : {report.get('root') or '-'}\n")
    w(f"Daemons   : {', '.join(report['daemons']) or 'none'}\n")
    w(f"Score     : {report['score']}/100  Grade {report['grade']}\n")
    w("Counts    : " + ", ".join(f"{s}={report['counts'].get(s, 0)}" for s in SEVERITIES) + "\n")
    w("=" * 72 + "\n\nFILES\n")
    for f in report["files"]:
        w(f"  [{f['product']}] {f['mode']} {f['status']:<10} {f['path']}\n")
    w("\nFINDINGS\n")
    for f in report["findings"]:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        w(f"\n[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        w(f"  Location : {loc or '-'}\n")
        if f["evidence"]:
            w(f"  Evidence : {f['evidence']}\n")
        w(f"  Mapping  : {f['cwe']} / {f['mitre']}\n")
        for ln in textwrap.wrap(f["detail"], 68):
            w(f"  {ln}\n")
        for i, ln in enumerate(textwrap.wrap(f["fix"], 66)):
            prefix = "Fix: " if i == 0 else "     "
            w(f"  {prefix}{ln}\n")
    w(f"\n-- {__website__}\n")
    return out.getvalue() + accepted_text(report)


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def report_to_md(report: Dict[str, Any]) -> str:
    lines = [f"# OChronyX Time-Sync Audit", "",
             f"*Generated {report['generated']} by OChronyX v{__version__} ({__website__})*", "",
             f"**Score:** {report['score']}/100 — **Grade:** {report['grade']}  ",
             f"**Daemons:** {', '.join(report['daemons']) or 'none'}", "",
             "| Severity | Count |", "|---|---|"]
    for s in SEVERITIES:
        lines.append(f"| {s} | {report['counts'].get(s, 0)} |")
    lines += ["", "## Files", "", "| Product | Mode | Status | Path |", "|---|---|---|---|"]
    for f in report["files"]:
        lines.append(f"| {f['product']} | `{f['mode']}` | {f['status']} | `{_md_escape(f['path'])}` |")
    lines += ["", "## Findings", "",
              "| Severity | Rule | Title | Location | CWE | MITRE |", "|---|---|---|---|---|---|"]
    for f in report["findings"]:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        lines.append(f"| {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | "
                     f"`{_md_escape(loc)}` | {f['cwe']} | {f['mitre']} |")
    lines += ["", "## Details", ""]
    for f in report["findings"]:
        lines.append(f"### {f['rule']} — {f['title']} ({f['severity']})")
        lines.append("")
        if f["evidence"]:
            lines.append(f"- **Evidence:** `{_md_escape(f['evidence'])}`")
        lines.append(f"- **Detail:** {_md_escape(f['detail'])}")
        lines.append(f"- **Remediation:** {_md_escape(f['fix'])}")
        lines.append("")
    return "\n".join(lines) + "\n" + accepted_text(report, "md")


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)


def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    cols = ["severity", "rule", "product", "title", "file", "line", "evidence",
            "cwe", "mitre", "detail", "fix"]
    wr.writerow(cols)
    for f in report["findings"]:
        wr.writerow([f[c] for c in cols])
    return buf.getvalue()


def report_to_sarif(report: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in report["findings"]})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.title.title())[:60],
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.desc},
            "help": {"text": r.fix},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {"tags": [t for t in (r.cwe, r.mitre, r.product) if t and t != "-"],
                           "security-severity": {"critical": "9.5", "high": "7.5",
                                                 "medium": "5.0", "low": "2.5",
                                                 "info": "0.0"}[r.severity]},
        })
    results = []
    for f in report["findings"]:
        res: Dict[str, Any] = {
            "ruleId": f["rule"], "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}. {f['detail']}"},
            "properties": {"severity": f["severity"], "evidence": f["evidence"]},
        }
        if f["file"]:
            region = {"startLine": max(1, int(f["line"] or 1))}
            res["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": Path(f["file"]).as_posix().lstrip("/")},
                "region": region}}]
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OChronyX", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
