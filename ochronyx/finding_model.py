from __future__ import annotations

from typing import Dict, List

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 7, "low": 2, "info": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}


PRODUCTS: Dict[str, str] = {
    "chrony":    "chrony (chronyd)",
    "ntpd":      "ntpd / ntpsec",
    "timesyncd": "systemd-timesyncd",
    "openntpd":  "OpenNTPD",
    "systemd":   "systemd units",
    "general":   "General",
}


MITRE_NAMES: Dict[str, str] = {
    "T1498":     "Network Denial of Service (reflection / amplification)",
    "T1498.002": "Reflection Amplification",
    "T1557":     "Adversary-in-the-Middle (time skew / spoofed time)",
    "T1070.006": "Indicator Removal: Timestomp (clock manipulation)",
    "T1562":     "Impair Defenses",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1552.001": "Unsecured Credentials: Credentials in Files",
    "T1068":     "Exploitation for Privilege Escalation",
    "T1046":     "Network Service Discovery",
    "T1499":     "Endpoint Denial of Service",
    "T1078":     "Valid Accounts (Kerberos replay window)",
    "-":         "",
}


def sev_rank(sev: str) -> int:
    return _SEV_RANK.get(sev, 0)


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
