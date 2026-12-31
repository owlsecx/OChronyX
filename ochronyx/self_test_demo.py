from __future__ import annotations

from .presence import path_exists
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .ansi_colour_system import C, color
from .discovery_orchestration import run_audit
from .exporters import EXPORTERS
from .finding_model import sev_rank
from .hardened_templates import TEMPLATES
from .remediation_plan import remediation_plan
from .rule_registry import RULES
from .ui_primitives import err, info, ok, print_header, section, table

_DEMO_SECRETS = ["SuperSecretKey123", "hunter2secret", "md5secretpass",
                 "0123456789abcdef0123", "NTSPRIVATEKEYMATERIAL"]


_WEAK_FILES: Dict[str, Tuple[str, int]] = {
    "etc/chrony/chrony.conf": ("""\
# deliberately weak chrony configuration (OChronyX demo)
server ntp.example.com offline trust
allow
allow 10.0.0.0/8
cmdallow all
bindcmdaddress 0.0.0.0
local stratum 3
makestep 1000 -1
smoothtime 400 0.01
noclientlog
manual
maxdistance 60
maxupdateskew 5000
nocerttimecheck 5
keyfile /etc/chrony/chrony.keys
ntsserverkey /etc/chrony/server.key
dumpdir /var/lib/chrony
include /etc/chrony/missing.d/*.conf
bogusdirective 1
""", 0o644),
    "etc/chrony/chrony.keys": ("1 MD5 SuperSecretKey123\n2 SHA1 HEX:0123456789abcdef0123\n", 0o644),
    "etc/chrony/server.key": ("-----BEGIN PRIVATE KEY-----\nNTSPRIVATEKEYMATERIAL\n-----END PRIVATE KEY-----\n", 0o644),
    "etc/ntp.conf": ("""\
# deliberately weak ntp.conf (OChronyX demo)
server 127.127.1.0
fudge 127.127.1.0 stratum 10
server pool.example.org
peer 10.1.1.1
broadcast 192.168.1.255
broadcastclient
multicastclient 224.0.1.1
manycastclient 239.1.1.1
crypto pw hunter2secret
enable mode7 monitor
disable auth
interface listen all
tinker panic 0
keys /etc/ntp.keys
controlkey 1
requestkey 1
restrict -4 default nomodify
""", 0o644),
    "etc/ntp.keys": ("1 M md5secretpass\n", 0o644),
    "etc/systemd/timesyncd.conf": ("""\
NTP=stray.example.org
[Time]
NTP=
RootDistanceMaxSec=60
PollIntervalMinSec=4
PollIntervalMaxSec=1d
ConnectionRetrySec=2h
""", 0o644),
    "etc/openntpd/ntpd.conf": ("""\
listen on *
server 192.0.2.1
sensor nmea0 trusted
constraint from "https://203.0.113.5/"
""", 0o666),
    "etc/systemd/system/chronyd.service.d/override.conf": ("""\
[Service]
User=root
ExecStart=
ExecStart=/usr/sbin/chronyd -u root -F 2
""", 0o644),
    "etc/systemd/system/ntpd.service.d/override.conf": ("""\
[Service]
ExecStart=
ExecStart=/usr/sbin/ntpd -g -n
""", 0o644),
}


_WEAK_DIRS: Dict[str, int] = {"var/lib/chrony": 0o777}


EXPECTED_WEAK: List[str] = [
    "CHR-001", "CHR-002", "CHR-004", "CHR-005", "CHR-006", "CHR-007", "CHR-008",
    "CHR-009", "CHR-010", "CHR-012", "CHR-013", "CHR-014", "CHR-015", "CHR-016",
    "CHR-017", "CHR-018", "CHR-019", "CHR-021", "CHR-022", "CHR-023", "CHR-025",
    "CHR-026", "CHR-027", "CHR-028", "CHR-029", "CHR-030", "CHR-031", "CHR-032",
    "CHR-033",
    "NTP-002", "NTP-003", "NTP-004", "NTP-005", "NTP-006", "NTP-007", "NTP-008",
    "NTP-009", "NTP-010", "NTP-011", "NTP-012", "NTP-013", "NTP-014", "NTP-015",
    "NTP-016", "NTP-017", "NTP-020", "NTP-021", "NTP-022", "NTP-023", "NTP-024",
    "NTP-025", "NTP-026",
    "TSD-001", "TSD-002", "TSD-003", "TSD-005", "TSD-006", "TSD-007", "TSD-008",
    "ONT-001", "ONT-003", "ONT-005", "ONT-006",
    "SYS-002", "SYS-003", "SYS-004", "SYS-005", "SYS-006", "SYS-007",
    "GEN-001", "GEN-002", "GEN-003",
]


def _write_tree(base: Path, files: Dict[str, Tuple[str, int]], dirs: Dict[str, int]) -> None:
    for rel, mode in dirs.items():
        p = base / rel
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
    for rel, (content, mode) in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, mode)


def run_demo(verbose: bool = True) -> int:
    """Self-test: weak set must trigger every expected rule; hardened sets near zero."""
    print_header("OChronyX self-test demo")
    tmp = Path(tempfile.mkdtemp(prefix="ochronyx-demo-"))
    rc = 0
    try:
        weak = tmp / "weak"
        _write_tree(weak, _WEAK_FILES, _WEAK_DIRS)
        rep = run_audit(root=str(weak))
        hit = {f["rule"] for f in rep["findings"]}
        missed = [r for r in EXPECTED_WEAK if r not in hit]
        section("Weak configuration set")
        info(f"{len(rep['findings'])} findings, score {rep['score']}/100 grade {rep['grade']}")
        rows = []
        for rid in EXPECTED_WEAK:
            st = color("detected", C.GREEN) if rid in hit else color("MISSED", C.RED + C.BOLD)
            rows.append([rid, RULES[rid].severity, st, RULES[rid].title])
        if verbose:
            table(["Rule", "Sev", "Status", "Title"], rows, max_col=56)
        if missed:
            err(f"Missed detections: {', '.join(missed)}")
            rc = 3
        else:
            ok(f"All {len(EXPECTED_WEAK)} expected detections present.")

        section("Secret leakage check")
        blobs = [fn(rep) for fn, _ in EXPORTERS.values()] + [remediation_plan(rep)]
        leaked = [s for s in _DEMO_SECRETS for b in blobs if s in b]
        if leaked:
            err(f"Secrets leaked in output: {sorted(set(leaked))}")
            rc = 3
        else:
            ok(f"No secrets present in TXT/MD/JSON/CSV/SARIF/plan output ({len(_DEMO_SECRETS)} probes).")

        section("Hardened templates")
        for name, (fname, content) in TEMPLATES.items():
            hdir = tmp / ("hard-" + name)
            hdir.mkdir(parents=True)
            p = hdir / fname
            p.write_text(content, encoding="utf-8")
            os.chmod(p, 0o644)
            kw: Dict[str, Any] = {}
            if name.startswith("chrony"):
                kw["chrony"] = [str(p)]
            elif name == "ntp":
                kw["ntp"] = [str(p)]
            elif name == "timesyncd":
                kw["timesyncd"] = [str(p)]
            elif name == "openntpd":
                kw["openntp"] = [str(p)]
            else:
                kw["units"] = {"chronyd": [p]}
            hrep = run_audit(**kw)
            bad = [f for f in hrep["findings"] if sev_rank(f["severity"]) >= sev_rank("medium")]
            lows = [f["rule"] for f in hrep["findings"] if f["severity"] == "low"]
            msg = (f"{name:<14} score {hrep['score']:>3}/100 grade {hrep['grade']:<2} "
                   f"medium+:{len(bad)} low:{len(lows)}")
            if bad or hrep["score"] < 90:
                err(msg + "  ← " + ", ".join(f["rule"] for f in bad))
                rc = 3
            else:
                ok(msg)
        section("Explain / catalogue sanity")
        if all(r.cwe and r.mitre and r.fix for r in RULES.values()):
            ok(f"{len(RULES)} rules carry CWE, MITRE and remediation metadata.")
        else:
            err("Rule metadata incomplete.")
            rc = 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not path_exists(tmp):
            info("Temporary demo files removed.")
    print()
    if rc == 0:
        ok(color("DEMO PASSED", C.GREEN + C.BOLD))
    else:
        err("DEMO FAILED")
    return rc
