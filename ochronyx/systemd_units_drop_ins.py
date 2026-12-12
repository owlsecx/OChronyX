from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_context_findings import Audit
from .systemd_timesyncd import parse_ini

UNIT_DAEMONS: Dict[str, str] = {
    "chrony": "chrony", "chronyd": "chrony",
    "ntp": "ntpd", "ntpd": "ntpd", "ntpsec": "ntpd",
    "openntpd": "openntpd",
}


def analyze_unit(name: str, files: List[Path], audit: Audit) -> Dict[str, Any]:
    """Merge a unit and its drop-ins (in order) and review privileges."""
    daemon = UNIT_DAEMONS.get(name, "")
    keys: Dict[str, Tuple[str, str, int]] = {}
    execs: List[Tuple[str, str, int]] = []
    reset_in: Optional[Tuple[str, int]] = None
    has_main = False
    for f in files:
        if f.suffix == ".service":
            has_main = True
        for sect, k, v, ln in parse_ini(f, audit, "systemd"):
            if sect.lower() != "service":
                continue
            if k == "ExecStart":
                if v == "":
                    execs = []
                    reset_in = (str(f), ln)
                else:
                    execs.append((v, str(f), ln))
            else:
                keys[k] = (v, str(f), ln)
    u = keys.get("User")
    if u and u[0] in ("root", "0"):
        audit.add("SYS-006", u[1], u[2], f"User={u[0]}")
    for cmd, f, ln in execs:
        low = cmd.lower()
        has_u = re.search(r"(^|\s)-u\s*\S+", cmd) is not None
        if daemon == "chrony" and "chronyd" in low:
            if re.search(r"(^|\s)-u\s*root\b", cmd):
                audit.add("SYS-002", f, ln, cmd)
            elif reset_in and not has_u and "$options" not in low and "${options}" not in low:
                audit.add("SYS-007", f, ln, cmd, severity="low",
                          detail="chronyd defaults to its compiled user, but the override drops '-u'.")
        if daemon == "ntpd" and re.search(r"\bntpd\b", low):
            if re.search(r"(^|\s)-u\s*root\b", cmd):
                audit.add("SYS-001", f, ln, cmd, severity="high")
            elif not has_u and "$ntpd_opts" not in low and "$ntpd_opts" not in low and "${" not in cmd \
                    and "$" not in cmd:
                if reset_in:
                    audit.add("SYS-007", f, ln, cmd)
                else:
                    audit.add("SYS-001", f, ln, cmd)
    first = str(files[-1]) if files else ""
    if has_main or reset_in:
        nnp = keys.get("NoNewPrivileges")
        if not nnp or nnp[0].lower() not in ("yes", "true", "1", "on"):
            audit.add("SYS-003", first, 0, f"{name}.service")
        if "ProtectSystem" not in keys and "ProtectHome" not in keys:
            audit.add("SYS-004", first, 0, f"{name}.service")
        if "CapabilityBoundingSet" not in keys:
            audit.add("SYS-005", first, 0, f"{name}.service")
    return {"unit": name, "daemon": daemon, "files": [str(f) for f in files]}
