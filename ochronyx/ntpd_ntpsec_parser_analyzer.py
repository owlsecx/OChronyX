from __future__ import annotations

from .presence import path_exists
import glob
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_context_findings import Audit, Directive
from .chrony_parser_analyzer import _WEAK_ALGS, parse_keyfile
from .configuration import CONFIG
from .secret_masking_file_helpers import file_mode, is_group_or_world_readable, is_ip_literal, is_loopback, is_wildcard, mode_str, parse_float, read_text, resolve_under, strip_comment

NTP_DIRECTIVES = {
    "server", "pool", "peer", "broadcast", "manycastclient", "manycastserver",
    "broadcastclient", "multicastclient", "refclock", "fudge", "restrict", "unrestrict",
    "discard", "mru", "driftfile", "leapfile", "statsdir", "statistics", "filegen",
    "logfile", "logconfig", "keys", "trustedkey", "controlkey", "requestkey", "crypto",
    "keysdir", "revoke", "autokey", "enable", "disable", "interface", "tinker", "tos",
    "includefile", "setvar", "ttl", "broadcastdelay", "calldelay", "saveconfigdir",
    "phone", "pidfile", "nonvolatile", "minsane", "trap", "rlimit", "nts", "ntpsigndsocket",
    "authenticate", "dscp", "orphan", "leapsmearinterval", "nic", "qos", "noise",
}


def parse_ntp(path: Path, audit: Audit, root: Optional[Path] = None,
              depth: int = 0, seen: Optional[set] = None) -> List[Directive]:
    if seen is None:
        seen = set()
    key = str(path)
    if key in seen:
        return []
    seen.add(key)
    text, problem = read_text(path)
    mode = file_mode(path)
    if text is None:
        audit.note_file("ntpd", path, mode, problem)
        audit.add("GEN-004", str(path), 0, problem)
        return []
    audit.note_file("ntpd", path, mode, "parsed" if not problem else problem)
    audit.check_file_perms("ntpd", path)
    out: List[Directive] = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw, "#")
        if not s:
            continue
        parts = s.split()
        name = parts[0].lower()
        d = Directive(name, parts[1:], s, str(path), ln)
        out.append(d)
        if name not in NTP_DIRECTIVES:
            audit.add_d("GEN-003", d, f"Unknown ntp.conf directive '{name}'.")
        if name == "includefile" and d.args and depth < int(CONFIG.get("max_include_depth", 6)):
            for m in sorted(glob.glob(str(resolve_under(root, d.arg(0), path.parent)))):
                out.extend(parse_ntp(Path(m), audit, root, depth + 1, seen))
    return out


def _restrict_target(d: Directive) -> Tuple[str, List[str]]:
    """Return (target, flags) for a restrict line; target normalised to default/default4/default6."""
    args = list(d.args)
    fam = ""
    if args and args[0] in ("-4", "-6"):
        fam = args.pop(0)[1]
    target = args.pop(0).lower() if args else ""
    if target == "mask" or (args and args[0].lower() == "mask"):
        if args and args[0].lower() == "mask":
            args = args[2:]
    if target == "default":
        target = "default" + fam
    elif target in ("0.0.0.0",) and "mask" in [a.lower() for a in d.args]:
        target = "default4"
    elif target in ("::",) and "mask" in [a.lower() for a in d.args]:
        target = "default6"
    flags = [a.lower() for a in args if a.lower() != "mask" and not is_ip_literal(a)]
    return target, flags


def analyze_ntp(dirs: List[Directive], audit: Audit, root: Optional[Path] = None) -> Dict[str, Any]:
    by: Dict[str, List[Directive]] = {}
    for d in dirs:
        by.setdefault(d.name, []).append(d)
    first = dirs[0].file if dirs else ""
    src = [d for d in dirs if d.name in ("server", "pool", "peer")]
    real = [d for d in src if not d.arg(0).startswith("127.127.")]
    refclocks = by.get("refclock", []) + [d for d in src if d.arg(0).startswith("127.127.")
                                          and not d.arg(0).startswith("127.127.1.")]
    summary: Dict[str, Any] = {"sources": len(real), "restrict_default": False}

    # ── restrict policy ───────────────────────────────────────
    defaults: Dict[str, Tuple[Directive, List[str]]] = {}
    loop = False
    for d in by.get("restrict", []):
        t, flags = _restrict_target(d)
        if t.startswith("default"):
            defaults[t] = (d, flags)
        elif is_loopback(t):
            loop = True
    noquery_default = False
    if not defaults:
        audit.add("NTP-001", first, 0, "restrict default missing")
    else:
        summary["restrict_default"] = True
        if ("default4" in defaults) != ("default6" in defaults) and "default" not in defaults:
            d = (defaults.get("default4") or defaults.get("default6"))[0]
            audit.add_d("NTP-026", d)
        all_q = True
        for t, (d, flags) in defaults.items():
            fs = set(flags)
            if "ignore" in fs:
                continue
            if not ({"nomodify", "noquery"} <= fs):
                audit.add_d("NTP-002", d, "missing: " + ", ".join(
                    sorted({"nomodify", "noquery"} - fs)))
            if "noquery" not in fs:
                all_q = False
            if not ({"kod", "limited"} <= fs):
                audit.add_d("NTP-003", d, "missing: " + ", ".join(sorted({"kod", "limited"} - fs)))
        noquery_default = all_q
    if not loop:
        audit.add("NTP-015", first, 0, "no restrict 127.0.0.1 / ::1")

    # ── modes / features ──────────────────────────────────────
    for d in by.get("enable", []):
        flags = {a.lower() for a in d.args}
        if "mode7" in flags:
            audit.add_d("NTP-008", d)
        if "monitor" in flags and not noquery_default:
            audit.add_d("NTP-009", d)
    disabled = {a.lower() for d in by.get("disable", []) for a in d.args}
    enabled = {a.lower() for d in by.get("enable", []) for a in d.args}
    if "monitor" not in disabled and "monitor" not in enabled and not noquery_default:
        audit.add("NTP-009", first, 0, "monitor not disabled and default lacks noquery",
                  "The MRU monitor is active by default (enabled by 'limited') and is queryable.")
    for d in by.get("disable", []):
        if d.has("auth"):
            audit.add_d("NTP-014", d)
    for d in src + by.get("fudge", []):
        if d.arg(0).startswith("127.127.1."):
            audit.add_d("NTP-004", d)
    for d in by.get("broadcast", []):
        if d.option_value("key") is None:
            audit.add_d("NTP-005", d)
        else:
            audit.add_d("NTP-005", d, severity="low", detail="Authenticated broadcast; still prefer unicast.")
    for name in ("broadcastclient", "multicastclient"):
        for d in by.get(name, []):
            audit.add_d("NTP-006", d)
    for name in ("manycastclient", "manycastserver"):
        for d in by.get(name, []):
            audit.add_d("NTP-025", d)
    for name in ("crypto", "autokey", "revoke"):
        for d in by.get(name, []):
            audit.add_d("NTP-007", d)
    for d in src:
        if d.has("autokey"):
            audit.add_d("NTP-007", d)
        if d.name == "peer" and d.option_value("key") is None and not d.has("nts"):
            audit.add_d("NTP-024", d)
    for d in by.get("interface", []):
        if d.arg(0).lower() == "listen" and (len(d.args) < 2 or is_wildcard(d.arg(1))):
            audit.add_d("NTP-013", d)
    for d in by.get("tinker", []):
        v = d.option_value("panic")
        if v is not None and parse_float(v) == 0:
            audit.add_d("NTP-020", d)
    for name in ("controlkey", "requestkey"):
        for d in by.get(name, []):
            audit.add_d("NTP-021", d)

    # ── sources ───────────────────────────────────────────────
    if not real and not refclocks:
        audit.add("NTP-018", first, 0, "no server/pool/peer")
    elif len(real) == 1 and real[0].name != "pool" and not refclocks:
        audit.add_d("NTP-019", real[0])
    authed = [d for d in real if d.option_value("key") is not None or d.has("nts")]
    if real and not authed:
        audit.add("NTP-012", real[0].file, real[0].line, real[0].raw)

    # ── keys ──────────────────────────────────────────────────
    for d in by.get("keys", []):
        p = resolve_under(root, d.arg(0))
        if not by.get("trustedkey"):
            audit.add_d("NTP-011", d)
        if not path_exists(p):
            continue
        m = file_mode(p)
        audit.note_file("ntpd-keys", p, m, "key file")
        if is_group_or_world_readable(m):
            audit.add_d("NTP-010", d, f"{p} has mode {mode_str(m)} (other-readable).")
        for k in parse_keyfile(p):
            if k["alg"] in _WEAK_ALGS or k["bytes"] < 20:
                audit.add("NTP-023", str(p), k["line"], k["masked"],
                          f"key {k['id']} uses {k['alg']} with {k['bytes']} bytes.")

    # ── housekeeping / forensics ──────────────────────────────
    if not by.get("driftfile"):
        audit.add("NTP-016", first, 0, "driftfile absent")
    if not by.get("statistics") and not by.get("filegen"):
        audit.add("NTP-017", first, 0, "statistics absent")
    if not by.get("leapfile"):
        audit.add("NTP-022", first, 0, "leapfile absent")
    return summary
