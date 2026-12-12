from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from .audit_context_findings import Audit, Directive
from .secret_masking_file_helpers import file_mode, is_ip_literal, is_loopback, is_wildcard, read_text, strip_comment

OPENNTPD_DIRECTIVES = {"listen", "server", "servers", "sensor", "constraint",
                       "constraints", "query", "rtable"}


def parse_openntpd(path: Path, audit: Audit) -> List[Directive]:
    text, problem = read_text(path)
    mode = file_mode(path)
    if text is None:
        audit.note_file("openntpd", path, mode, problem)
        audit.add("GEN-004", str(path), 0, problem)
        return []
    audit.note_file("openntpd", path, mode, "parsed" if not problem else problem)
    audit.check_file_perms("openntpd", path)
    out = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw, "#")
        if not s:
            continue
        try:
            import shlex
            parts = shlex.split(s)
        except ValueError:
            parts = s.split()
        if not parts:
            continue
        d = Directive(parts[0].lower(), parts[1:], s, str(path), ln)
        out.append(d)
        if d.name not in OPENNTPD_DIRECTIVES:
            audit.add_d("GEN-003", d, f"Unknown OpenNTPD directive '{d.name}'.")
    return out


def analyze_openntpd(dirs: List[Directive], audit: Audit) -> Dict[str, Any]:
    first = dirs[0].file if dirs else ""
    by: Dict[str, List[Directive]] = {}
    for d in dirs:
        by.setdefault(d.name, []).append(d)
    for d in by.get("listen", []):
        if d.arg(0).lower() == "on":
            addr = d.arg(1)
            if is_wildcard(addr):
                audit.add_d("ONT-001", d)
            elif not is_loopback(addr):
                audit.add_d("ONT-007", d)
    servers = by.get("server", [])
    pools = by.get("servers", [])
    sensors = by.get("sensor", [])
    if not servers and not pools and not sensors:
        audit.add("ONT-004", first, 0, "no server/servers/sensor")
    elif len(servers) == 1 and not pools:
        audit.add_d("ONT-005", servers[0])
    cons = by.get("constraint", []) + by.get("constraints", [])
    if not cons:
        audit.add("ONT-002", first, 0, "no constraint(s) from")
    for d in cons:
        url = d.arg(1) if d.arg(0).lower() == "from" else d.arg(0)
        host = re.sub(r"^https?://", "", url).split("/")[0]
        if is_ip_literal(host):
            audit.add_d("ONT-003", d)
    for d in sensors:
        if d.has("trusted"):
            audit.add_d("ONT-006", d)
    return {"servers": len(servers), "pools": len(pools), "constraints": len(cons)}
