from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .finding_model import sev_rank
from .rule_registry import RULES
from .secret_masking_file_helpers import file_mode, is_world_writable, mask_secrets, mode_str
from .ui_primitives import stamp

class Directive:
    __slots__ = ("name", "args", "raw", "file", "line")

    def __init__(self, name: str, args: List[str], raw: str, file: str, line: int) -> None:
        self.name = name
        self.args = args
        self.raw = raw
        self.file = file
        self.line = line

    def arg(self, i: int, default: str = "") -> str:
        return self.args[i] if i < len(self.args) else default

    def has(self, word: str) -> bool:
        w = word.lower()
        return any(a.lower() == w for a in self.args)

    def option_value(self, opt: str) -> Optional[str]:
        low = [a.lower() for a in self.args]
        if opt in low:
            i = low.index(opt)
            if i + 1 < len(self.args):
                return self.args[i + 1]
        return None

    def loc(self) -> str:
        return f"{self.file}:{self.line}"


class Audit:
    """Collects findings for one audit run."""

    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.files: List[Dict[str, str]] = []
        self.products: Dict[str, List[str]] = {}
        self._seen: set = set()
        self.started = stamp()

    def add(self, rid: str, file: str = "", line: int = 0, evidence: str = "",
            detail: str = "", severity: Optional[str] = None) -> None:
        rule = RULES[rid]
        key = (rid, file, line, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "rule": rid,
            "product": rule.product,
            "severity": severity or rule.severity,
            "title": rule.title,
            "file": file,
            "line": line,
            "evidence": mask_secrets(evidence)[:240],
            "detail": detail or rule.desc,
            "cwe": rule.cwe,
            "mitre": rule.mitre,
            "fix": rule.fix,
        })

    def add_d(self, rid: str, d: Directive, detail: str = "",
              severity: Optional[str] = None) -> None:
        self.add(rid, d.file, d.line, d.raw, detail, severity)

    def note_file(self, product: str, path: Path, mode: Optional[int], status: str) -> None:
        self.files.append({"product": product, "path": str(path),
                           "mode": mode_str(mode), "status": status})
        self.products.setdefault(product, []).append(str(path))

    def check_file_perms(self, product: str, path: Path) -> None:
        mode = file_mode(path)
        if is_world_writable(mode):
            self.add("GEN-001", str(path), 0, f"mode {mode_str(mode)}",
                     f"{path} is world-writable (mode {mode_str(mode)}).")

    def sorted_findings(self) -> List[Dict[str, Any]]:
        return sorted(self.findings,
                      key=lambda f: (-sev_rank(f["severity"]), f["rule"], f["file"], f["line"]))


def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    floor = sev_rank(min_sev)
    return [f for f in findings if sev_rank(f["severity"]) >= floor]
