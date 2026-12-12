from __future__ import annotations

import re
import textwrap
from typing import Any, Dict

_PLAN_CMDS: Dict[str, str] = {
    "CHR-001": "sed -i 's/^\\s*allow\\s*\\(all\\|0\\/0\\|::\\/0\\)\\?\\s*$/# &  # OChronyX: restrict to client subnet/' {file}",
    "CHR-003": "sed -i 's/^\\s*cmdallow/# &/' {file}",
    "CHR-033": "sed -i 's/^\\s*cmdallow/# &/' {file}",
    "CHR-004": "sed -i 's/^\\s*bindcmdaddress\\s\\+\\(0\\.0\\.0\\.0\\|::\\)/bindcmdaddress 127.0.0.1/' {file}",
    "CHR-008": "sed -i 's/^\\s*local\\b/# &/' {file}",
    "CHR-009": "sed -i 's/^\\s*makestep.*/makestep 1.0 3/' {file}",
    "CHR-010": "echo 'rtcsync' >> {file}",
    "CHR-016": "sed -i 's/^\\s*noclientlog/# &/' {file}",
    "CHR-017": "echo 'logchange 0.5' >> {file}",
    "CHR-018": "printf 'logdir /var/log/chrony\\nlog measurements statistics tracking\\n' >> {file}",
    "CHR-019": "echo 'leapsectz right/UTC' >> {file}",
    "CHR-026": "echo 'ratelimit interval 1 burst 16 leak 2' >> {file}",
    "CHR-028": "echo 'driftfile /var/lib/chrony/chrony.drift' >> {file}",
    "CHR-030": "sed -i 's/^\\s*manual/# &/' {file}",
    "CHR-014": "chown root:chrony {target} && chmod 0640 {target}",
    "CHR-031": "chown root:chrony {target} && chmod 0640 {target}",
    "CHR-013": "chown chrony:chrony {target} && chmod 0750 {target}",
    "NTP-001": "echo 'restrict default kod limited nomodify nopeer noquery notrap' >> {file}",
    "NTP-008": "sed -i 's/\\bmode7\\b//' {file}",
    "NTP-009": "echo 'disable monitor' >> {file}",
    "NTP-010": "chown root:ntp {target} && chmod 0640 {target}",
    "NTP-014": "sed -i 's/^\\s*disable\\s\\+auth/# &/' {file}",
    "NTP-020": "sed -i 's/^\\s*tinker\\s\\+panic\\s\\+0/# &/' {file}",
    "NTP-015": "printf 'restrict 127.0.0.1\\nrestrict ::1\\n' >> {file}",
    "NTP-016": "echo 'driftfile /var/lib/ntp/ntp.drift' >> {file}",
    "GEN-001": "chmod o-w {file}",
    "ONT-001": "sed -i 's/^\\s*listen on \\*/# &/' {file}",
    "SYS-006": "sed -i 's/^User=root/# &/' {file}",
}


def _target_from_detail(detail: str) -> str:
    m = re.match(r"^(\S+) has mode", detail)
    return m.group(1) if m else "<path>"


def remediation_plan(report: Dict[str, Any]) -> str:
    """Produce a reviewable shell plan. OChronyX never executes it."""
    lines = ["#!/bin/sh",
             "# OChronyX remediation plan — REVIEW BEFORE RUNNING. Generated " + report["generated"],
             "# OChronyX is read-only; nothing here has been executed.",
             "set -eu", ""]
    done = set()
    for f in report["findings"]:
        tmpl = _PLAN_CMDS.get(f["rule"])
        lines.append(f"# [{f['severity'].upper()}] {f['rule']} {f['title']}")
        if tmpl:
            cmd = tmpl.format(file=f["file"] or "<file>", target=_target_from_detail(f["detail"]))
            if cmd in done:
                lines.append("#   (command already listed above)")
            else:
                done.add(cmd)
                lines.append("# " + cmd)
        else:
            for ln in textwrap.wrap("manual: " + f["fix"], 74):
                lines.append("#   " + ln)
        lines.append("")
    lines.append("# Afterwards restart the daemon, e.g.: systemctl restart chronyd")
    return "\n".join(lines) + "\n"
