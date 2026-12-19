from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List, Optional

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    severity: str          # critical | high | medium | low | info
    category: str          # core-integrity | malware-heuristic | suspicious-file | config
    path: str              # path relative to the WordPress root
    title: str
    detail: str = ""
    line: Optional[int] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    wp_version: Optional[str] = None
    checksums_source: Optional[str] = None
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.path, f.line or 0),
        )

    def counts(self) -> dict:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "wp_version": self.wp_version,
            "checksums_source": self.checksums_source,
            "files_scanned": self.files_scanned,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
        }
