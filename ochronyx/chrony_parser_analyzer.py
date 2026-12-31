from __future__ import annotations

from .presence import path_exists, path_is_dir
import glob
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_context_findings import Audit, Directive
from .configuration import CONFIG
from .secret_masking_file_helpers import _KEYLINE_RE, file_mode, is_group_or_world_readable, is_loopback, is_wildcard, mask_key_line, mode_str, parse_float, parse_int, prefix_len, read_text, resolve_under, strip_comment

CHRONY_DIRECTIVES = {
    "server", "pool", "peer", "refclock", "sourcedir", "include", "confdir",
    "allow", "deny", "cmdallow", "cmddeny", "bindaddress", "bindacqaddress",
    "bindcmdaddress", "bindacqdevice", "binddevice", "bindcmddevice", "port",
    "cmdport", "acquisitionport", "local", "makestep", "maxchange", "rtcsync",
    "rtcfile", "rtcdevice", "rtconutc", "rtcautotrim", "hwclockfile", "smoothtime",
    "dumpdir", "dumponexit", "keyfile", "noclientlog", "clientloglimit", "logchange",
    "log", "logdir", "logbanner", "leapsectz", "leapseclist", "leapsecmode",
    "maxslewrate", "maxdistance", "maxupdateskew", "maxdrift", "maxjitter",
    "minsources", "combinelimit", "corrtimeratio", "reselectdist", "stratumweight",
    "driftfile", "ntsdumpdir", "ntsserverkey", "ntsservercert", "ntstrustedcerts",
    "nosystemcert", "nocerttimecheck", "ntsport", "ntsprocesses", "maxntsconnections",
    "ntsrefresh", "ntsrotate", "ntsntpserver", "ratelimit", "cmdratelimit",
    "ntsratelimit", "manual", "mailonchange", "lock_all", "sched_priority", "user",
    "pidfile", "hwtimestamp", "initstepslew", "fallbackdrift", "tempcomp",
    "clockprecision", "dscp", "ptpport", "ptpdomain", "maxsamples", "minsamples",
    "authselectmode", "broadcast", "opencommands", "commandkey", "generatecommandkey",
    "linux_hz", "linux_freq_scale", "makestep", "leapsecmode", "maxclockerror",
}


CHRONY_SOURCE_DIRECTIVES = ("server", "pool", "peer")


def _chrony_tokenize(text: str) -> List[Tuple[int, str]]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;!%":
            continue
        s = strip_comment(s)
        if s:
            out.append((i, s))
    return out


def parse_chrony(path: Path, audit: Audit, root: Optional[Path] = None,
                 depth: int = 0, seen: Optional[set] = None,
                 source_only: bool = False) -> List[Directive]:
    """Parse a chrony config file (recursively following include/confdir/sourcedir)."""
    if seen is None:
        seen = set()
    try:
        key = str(path.resolve())
    except OSError:
        key = str(path)
    if key in seen:
        return []
    seen.add(key)
    text, problem = read_text(path)
    mode = file_mode(path)
    if text is None:
        audit.note_file("chrony", path, mode, problem)
        audit.add("GEN-004", str(path), 0, problem)
        return []
    audit.note_file("chrony", path, mode, "parsed" if not problem else problem)
    audit.check_file_perms("chrony", path)
    out: List[Directive] = []
    max_depth = int(CONFIG.get("max_include_depth", 6))
    follow = bool(CONFIG.get("follow_includes", True))
    for ln, s in _chrony_tokenize(text):
        parts = s.split()
        name = parts[0].lower()
        args = parts[1:]
        d = Directive(name, args, s, str(path), ln)
        if source_only and name not in ("server", "pool", "peer", "refclock"):
            audit.add("GEN-003", str(path), ln, s,
                      f"'{name}' is not allowed in a .sources file and is ignored by chronyd.")
            continue
        out.append(d)
        if name not in CHRONY_DIRECTIVES:
            audit.add_d("GEN-003", d, f"Unknown chrony directive '{name}'.")
        if not follow or depth >= max_depth:
            continue
        if name == "include" and args:
            matches = sorted(glob.glob(str(resolve_under(root, args[0], path.parent))))
            if not matches:
                audit.add_d("CHR-032", d, f"include pattern '{args[0]}' matched nothing.")
            for m in matches:
                out.extend(parse_chrony(Path(m), audit, root, depth + 1, seen))
        elif name in ("confdir", "sourcedir"):
            ext = ".conf" if name == "confdir" else ".sources"
            found_any = False
            for dname in args:
                dpath = resolve_under(root, dname, path.parent)
                if not path_is_dir(dpath):
                    continue
                for f in sorted(dpath.glob("*" + ext)):
                    found_any = True
                    out.extend(parse_chrony(f, audit, root, depth + 1, seen,
                                            source_only=(name == "sourcedir")))
            if not found_any and name == "confdir":
                audit.add_d("CHR-032", d, f"confdir {' '.join(args)} contains no *.conf files.")
    return out


def parse_keyfile(path: Path) -> List[Dict[str, Any]]:
    """Parse a chrony / ntpd key file. Returns key metadata only (never the secret)."""
    text, _ = read_text(path)
    keys: List[Dict[str, Any]] = []
    if text is None:
        return keys
    for i, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw)
        if not s:
            continue
        m = _KEYLINE_RE.match(s)
        if not m:
            continue
        kid, alg, enc, secret = m.group(1), m.group(2).upper(), (m.group(3) or "").upper(), m.group(4)
        if alg in ("M",):
            alg = "MD5"
        if enc == "HEX" or (not enc and re.fullmatch(r"[0-9A-Fa-f]{40,}", secret)):
            nbytes = len(secret) // 2
        else:
            nbytes = len(secret)
        keys.append({"id": kid, "alg": alg, "bytes": nbytes, "line": i,
                     "masked": mask_key_line(s)})
    return keys


_WEAK_ALGS = {"MD5", "SHA1", "SHA", "RMD160", "MD4", "M"}


def _chrony_source_auth(d: Directive) -> bool:
    return d.has("nts") or d.option_value("key") is not None


def analyze_chrony(dirs: List[Directive], audit: Audit, root: Optional[Path] = None) -> Dict[str, Any]:
    by: Dict[str, List[Directive]] = {}
    for d in dirs:
        by.setdefault(d.name, []).append(d)
    first_file = dirs[0].file if dirs else ""
    sources = [d for d in dirs if d.name in CHRONY_SOURCE_DIRECTIVES]
    refclocks = by.get("refclock", [])
    summary: Dict[str, Any] = {"sources": len(sources), "refclocks": len(refclocks),
                               "server_mode": bool(by.get("allow")), "nts": False}

    # ── sources ────────────────────────────────────────────────
    if not sources and not refclocks:
        audit.add("CHR-020", first_file, 0, "no server/pool/peer/refclock")
    else:
        pools = [d for d in sources if d.name == "pool"]
        if len(sources) + len(refclocks) == 1 and not pools:
            d = sources[0] if sources else refclocks[0]
            audit.add_d("CHR-021", d)
        authed = [d for d in sources if _chrony_source_auth(d)]
        summary["nts"] = any(d.has("nts") for d in sources)
        if sources and not authed and not refclocks:
            audit.add("CHR-006", sources[0].file, sources[0].line, sources[0].raw,
                      f"{len(sources)} source(s) configured, none uses 'nts' or 'key'.")
        for d in sources:
            if d.has("offline") and not by.get("mailonchange") and "networkmanager" not in d.raw.lower():
                audit.add_d("CHR-007", d)
            if (d.has("trust") or d.has("require")) and not _chrony_source_auth(d) and d.has("trust"):
                audit.add_d("CHR-029", d)
        minsrc = by.get("minsources")
        if len(sources) > 1 and not by.get("maxchange"):
            if minsrc and parse_int(minsrc[-1].arg(0)) == 1:
                audit.add_d("CHR-034", minsrc[-1])
        if summary["nts"] and not by.get("ntsdumpdir"):
            audit.add("CHR-024", first_file, 0, "nts sources without ntsdumpdir")

    # ── server mode / amplification ───────────────────────────
    allows = by.get("allow", [])
    for d in allows:
        if not d.args or d.arg(0).lower() == "all" or is_wildcard(d.arg(0)):
            audit.add_d("CHR-001", d)
            continue
        addr, pre, fam = prefix_len(d.arg(0))
        if pre is not None and ((fam == 4 and pre < 16) or (fam == 6 and pre < 32)):
            if pre == 0:
                audit.add_d("CHR-001", d)
            else:
                audit.add_d("CHR-002", d, f"allow covers /{pre} (IPv{fam}).")
    ports = by.get("port", [])
    port_zero = bool(ports) and ports[-1].arg(0) == "0"
    if port_zero:
        audit.add_d("CHR-011", ports[-1])
    if allows and not port_zero and not by.get("ratelimit"):
        audit.add("CHR-026", allows[0].file, allows[0].line, allows[0].raw)
    for d in by.get("noclientlog", []):
        if allows:
            audit.add_d("CHR-016", d)
        else:
            audit.add_d("CHR-016", d, severity="info",
                        detail="noclientlog on a pure client has little forensic impact.")

    # ── command channel ───────────────────────────────────────
    cmdallows = by.get("cmdallow", [])
    cmdports = by.get("cmdport", [])
    cmdport_zero = bool(cmdports) and cmdports[-1].arg(0) == "0"
    binds = by.get("bindcmdaddress", [])
    for d in binds:
        if d.args and is_wildcard(d.arg(0)):
            audit.add_d("CHR-004", d)
    if not cmdport_zero:
        for d in cmdallows:
            if not d.args or d.arg(0).lower() == "all" or is_wildcard(d.arg(0)):
                audit.add_d("CHR-033", d)
            else:
                audit.add_d("CHR-003", d)
        loop_bound = any(d.args and (is_loopback(d.arg(0)) or d.arg(0).startswith("/"))
                         for d in binds)
        if cmdallows and not loop_bound:
            audit.add("CHR-005", cmdallows[0].file, cmdallows[0].line, cmdallows[0].raw)
        if cmdallows and not by.get("cmdratelimit"):
            audit.add("CHR-027", cmdallows[0].file, cmdallows[0].line, cmdallows[0].raw)
    for d in by.get("manual", []):
        audit.add_d("CHR-030", d)

    # ── clock discipline ──────────────────────────────────────
    for d in by.get("local", []):
        if d.has("orphan"):
            audit.add_d("CHR-008", d, severity="medium",
                        detail="'local ... orphan' is safer but still serves an undisciplined clock "
                               "when all sources are lost.")
        else:
            audit.add_d("CHR-008", d)
    for d in by.get("makestep", []):
        thr = parse_float(d.arg(0))
        lim = parse_int(d.arg(1)) if len(d.args) > 1 else None
        if lim is not None and lim < 0:
            audit.add_d("CHR-009", d, "makestep limit -1 allows steps at any time.")
        elif thr is not None and thr > 600:
            audit.add_d("CHR-009", d, f"makestep threshold {thr}s is very large.", severity="medium")
        elif lim is not None and lim > 100:
            audit.add_d("CHR-009", d, f"makestep allows {lim} step updates.", severity="medium")
    if not by.get("rtcsync") and not by.get("rtcfile"):
        audit.add("CHR-010", first_file, 0, "rtcsync absent")
    for d in by.get("smoothtime", []):
        if not d.has("leaponly"):
            audit.add_d("CHR-012", d)
    for d in by.get("maxdistance", []):
        v = parse_float(d.arg(0))
        if v is not None and v > 10:
            audit.add_d("CHR-022", d, f"maxdistance {v}s (default 3s).")
    for d in by.get("maxupdateskew", []):
        v = parse_float(d.arg(0))
        if v is not None and v > 1000:
            audit.add_d("CHR-023", d, f"maxupdateskew {v} ppm.")
    for d in by.get("nocerttimecheck", []):
        v = parse_int(d.arg(0))
        if v is None or v > 1:
            audit.add_d("CHR-025", d)
    if not by.get("driftfile"):
        audit.add("CHR-028", first_file, 0, "driftfile absent")

    # ── forensics ─────────────────────────────────────────────
    if not by.get("logchange"):
        audit.add("CHR-017", first_file, 0, "logchange absent")
    logs = by.get("log", [])
    logged = {a.lower() for d in logs for a in d.args}
    if not by.get("logdir") or not ({"measurements", "statistics", "tracking"} & logged):
        audit.add("CHR-018", first_file, 0,
                  "log: " + (",".join(sorted(logged)) if logged else "none"))
    if not by.get("leapsectz") and not by.get("leapseclist"):
        audit.add("CHR-019", first_file, 0, "leapsectz absent")

    # ── files referenced by the config ────────────────────────
    for name in ("dumpdir", "ntsdumpdir"):
        for d in by.get(name, []):
            p = resolve_under(root, d.arg(0))
            if path_is_dir(p):
                m = file_mode(p)
                if m is not None and (m & (stat.S_IWOTH | stat.S_IWGRP | stat.S_IROTH)):
                    audit.add_d("CHR-013", d, f"{p} has mode {mode_str(m)}.")
    for d in by.get("keyfile", []):
        p = resolve_under(root, d.arg(0))
        if not path_exists(p):
            continue
        m = file_mode(p)
        audit.note_file("chrony-keys", p, m, "key file")
        if is_group_or_world_readable(m):
            audit.add_d("CHR-014", d, f"{p} has mode {mode_str(m)} (other-readable).")
        for k in parse_keyfile(p):
            if k["alg"] in _WEAK_ALGS or k["bytes"] < 20:
                audit.add("CHR-015", str(p), k["line"], k["masked"],
                          f"key {k['id']} uses {k['alg']} with {k['bytes']} bytes.")
    for d in by.get("ntsserverkey", []):
        p = resolve_under(root, d.arg(0))
        if path_exists(p) and is_group_or_world_readable(file_mode(p)):
            audit.add_d("CHR-031", d, f"{p} has mode {mode_str(file_mode(p))}.")
    return summary
