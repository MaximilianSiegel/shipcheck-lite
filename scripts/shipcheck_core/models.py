"""Core data models for ShipCheck findings, file metadata, and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

SEVERITY_LABELS = {
    "en": {
        "CRITICAL": "Critical",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
    },
    "zh": {
        "CRITICAL": "致命",
        "HIGH": "高危",
        "MEDIUM": "中危",
        "LOW": "低危",
    },
}

MODULE_LABELS = {
    "en": {
        "secrets": "Secrets & Credentials",
        "hygiene": "Pre-Launch Hygiene",
        "vulnerabilities": "Code Vulnerabilities",
        "licenses": "License & Supply Chain",
        "infra": "Infra & Web Security",
    },
    "zh": {
        "secrets": "密钥与凭证安全",
        "hygiene": "上线前基础规范",
        "vulnerabilities": "高危代码漏洞",
        "licenses": "开源协议与依赖合规",
        "infra": "容器与服务器配置",
    },
}


@dataclass
class FileInfo:
    """Metadata and optional UTF-8 text content of a scanned repository file."""

    abs_path: Path
    rel_path: str
    size_bytes: int
    is_binary: bool = False
    too_large_for_text: bool = False
    content: Optional[str] = None
    lines: List[str] = field(default_factory=list)


@dataclass
class Finding:
    """A single security or compliance finding with strictly redacted evidence."""

    rule_id: str
    module: str
    severity: str
    title_en: str
    title_zh: str
    description_en: str
    description_zh: str
    file_path: str
    line: int
    evidence: str
    remediation_en: str
    remediation_zh: str
    before_code: str = ""
    after_code: str = ""
    cwe: str = ""
    confidence: str = "HIGH"

    def title(self, lang: str = "en") -> str:
        return self.title_zh if lang == "zh" else self.title_en

    def description(self, lang: str = "en") -> str:
        return self.description_zh if lang == "zh" else self.description_en

    def remediation(self, lang: str = "en") -> str:
        return self.remediation_zh if lang == "zh" else self.remediation_en

    def to_dict(self, lang: str = "en") -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "module": self.module,
            "severity": self.severity,
            "title": self.title(lang),
            "description": self.description(lang),
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation(lang),
            "before_code": self.before_code,
            "after_code": self.after_code,
            "cwe": self.cwe,
            "confidence": self.confidence,
        }


@dataclass
class ScanResult:
    """Aggregated audit result, score, and release gate decision."""

    tool_name: str
    version: str
    target_name: str
    scanned_at: str
    duration_ms: int
    files_scanned: int
    files_skipped: int
    findings: List[Finding]
    score: int
    gate: str
    exit_code: int
    counts_by_severity: Dict[str, int]
    counts_by_module: Dict[str, int]
    detected_env_keys: List[str] = field(default_factory=list)
    detected_stacks: List[str] = field(default_factory=list)
    enabled_modules: List[str] = field(default_factory=list)

    def to_dict(self, lang: str = "en") -> Dict[str, object]:
        return {
            "tool": self.tool_name,
            "version": self.version,
            "target": self.target_name,
            "scanned_at": self.scanned_at,
            "duration_ms": self.duration_ms,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "score": self.score,
            "gate": self.gate,
            "exit_code": self.exit_code,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": dict(self.counts_by_severity),
                "by_module": dict(self.counts_by_module),
            },
            "enabled_modules": list(self.enabled_modules),
            "findings": [f.to_dict(lang) for f in self.findings],
        }
