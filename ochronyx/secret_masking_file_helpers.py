from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Dict, Optional, Tuple

_MASK = "********"


_SECRET_DIRECTIVES = {"crypto", "keysdir", "ntpsigndsocket"}


_KEYLINE_RE = re.compile(
    r"^\s*(\d+)\s+([A-Za-z0-9_-]+)\s+(?:(HEX|ASCII):)?(\S+)(.*)$", re.IGNORECASE)


def mask_key_line(line: str) -> str:
    """Mask the secret field of a chrony/ntpd key-file line."""
    m = _KEYLINE_RE.match(line)
    if not m:
        return _MASK if line.strip() else line
    kid, alg, enc = m.group(1), m.group(2), m.group(3)
    prefix = f"{enc}:" if enc else ""
    return f"{kid} {alg} {prefix}{_MASK}"


def mask_secrets(text: str) -> str:
    """Mask secrets that may appear inside configuration evidence."""
    if not text:
        return text
    out = text
    out = re.sub(r"(\bpw\s+)\S+", r"\g<1>" + _MASK, out, flags=re.IGNORECASE)
    out = re.sub(r"(\bpassword\s*[=:]?\s*)\S+", r"\g<1>" + _MASK, out, flags=re.IGNORECASE)
    out = re.sub(r"\b(HEX|ASCII):\S+", r"\g<1>:" + _MASK, out, flags=re.IGNORECASE)
    out = re.sub(r"(\bkey\s*=\s*)\S+", r"\g<1>" + _MASK, out, flags=re.IGNORECASE)
    return out


def strip_comment(line: str, markers: str = "#;!%") -> str:
    """Remove trailing comments but keep quoted strings intact."""
    res = []
    quote = ""
    for ch in line:
        if quote:
            res.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            res.append(ch)
            continue
        if ch in markers:
            break
        res.append(ch)
    return "".join(res).strip()


def read_text(path: Path) -> Tuple[Optional[str], str]:
    try:
        data = path.read_bytes()
    except PermissionError:
        return None, "permission denied"
    except FileNotFoundError:
        return None, "not found"
    except OSError as e:
        return None, str(e)
    try:
        return data.decode("utf-8"), ""
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace"), "non-utf8 content"


def file_mode(path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def mode_str(mode: Optional[int]) -> str:
    return "????" if mode is None else f"{mode:04o}"


def is_world_writable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & stat.S_IWOTH)


def is_other_readable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & (stat.S_IROTH | stat.S_IRGRP)) and bool(mode & stat.S_IROTH)


def is_group_or_world_readable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & (stat.S_IROTH))


def is_group_world_writable(mode: Optional[int]) -> bool:
    return mode is not None and bool(mode & (stat.S_IWOTH | stat.S_IWGRP))


def resolve_under(root: Optional[Path], p: str, base: Optional[Path] = None) -> Path:
    """Resolve a path referenced in a config file relative to an audit root."""
    pp = Path(p)
    if pp.is_absolute():
        if root is not None and str(root) not in ("/", ""):
            return root / str(pp).lstrip("/")
        return pp
    if base is not None:
        return base / pp
    return pp


def parse_float(s: str) -> Optional[float]:
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def parse_int(s: str) -> Optional[int]:
    try:
        return int(s, 0)
    except (TypeError, ValueError):
        return None


_TIMESPAN_UNITS: Dict[str, float] = {
    "": 1.0, "s": 1.0, "sec": 1.0, "second": 1.0, "seconds": 1.0,
    "ms": 0.001, "msec": 0.001, "us": 1e-6, "usec": 1e-6,
    "m": 60.0, "min": 60.0, "minute": 60.0, "minutes": 60.0,
    "h": 3600.0, "hr": 3600.0, "hour": 3600.0, "hours": 3600.0,
    "d": 86400.0, "day": 86400.0, "days": 86400.0,
    "w": 604800.0, "week": 604800.0, "weeks": 604800.0,
}


def parse_timespan(s: str) -> Optional[float]:
    """Parse a systemd time span such as '34min 8s' or '2048' into seconds."""
    s = (s or "").strip()
    if not s:
        return None
    total = 0.0
    matched = False
    for num, unit in re.findall(r"([0-9]*\.?[0-9]+)\s*([A-Za-z]*)", s):
        u = unit.lower()
        if u not in _TIMESPAN_UNITS:
            return None
        total += float(num) * _TIMESPAN_UNITS[u]
        matched = True
    return total if matched else None


_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def is_ip_literal(s: str) -> bool:
    s = s.strip("[]")
    return bool(_IPV4_RE.match(s)) or (":" in s and re.fullmatch(r"[0-9A-Fa-f:.]+", s) is not None)


def is_loopback(addr: str) -> bool:
    a = addr.strip("[]").lower()
    return a.startswith("127.") or a in ("::1", "localhost", "0:0:0:0:0:0:0:1")


def is_wildcard(addr: str) -> bool:
    a = addr.strip("[]").lower()
    return a in ("0.0.0.0", "::", "*", "all", "any", "0::0", "wildcard", "0/0", "::/0", "0.0.0.0/0")


def prefix_len(spec: str) -> Tuple[Optional[str], Optional[int], int]:
    """Return (address, prefix, family) for a chrony allow spec. Family 4/6/0."""
    spec = spec.strip()
    if not spec:
        return None, 0, 0
    addr, _, pre = spec.partition("/")
    fam = 6 if ":" in addr else 4
    if pre:
        p = parse_int(pre)
        if p is None and fam == 4 and _IPV4_RE.match(pre):
            # netmask notation
            bits = "".join(f"{int(o):08b}" for o in pre.split("."))
            p = bits.count("1")
        return addr, p, fam
    if fam == 4:
        parts = [x for x in addr.split(".") if x != ""]
        if not all(x.isdigit() for x in parts):
            return addr, None, 0   # hostname
        return addr, 8 * len(parts) if len(parts) < 4 else 32, 4
    return addr, 128, 6
