"""Security score calculation, release gate policy, and finding deduplication."""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

from shipcheck_core.models import Finding, SEVERITY_ORDER


SEVERITY_PENALTIES = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 5,
    "LOW": 2,
}


def deduplicate_and_sort(findings: Sequence[Finding]) -> List[Finding]:
    """Remove duplicate findings on the same rule/file/line and sort deterministically."""
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    unique.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.module,
            f.file_path,
            f.line,
            f.rule_id,
        )
    )
    return unique


def compute_score_and_gate(
    findings: Sequence[Finding],
    enabled_modules: Sequence[str],
) -> Tuple[int, str, int, Dict[str, int], Dict[str, int]]:
    """Compute 0-100 score, gate (PASS/WARN/BLOCK), exit code (0/1/2), and counts."""
    counts_by_severity: Dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    counts_by_module: Dict[str, int] = {mod: 0 for mod in enabled_modules}

    penalty = 0
    for f in findings:
        sev = f.severity if f.severity in counts_by_severity else "LOW"
        counts_by_severity[sev] += 1
        counts_by_module[f.module] = counts_by_module.get(f.module, 0) + 1
        penalty += SEVERITY_PENALTIES.get(sev, 2)

    score = max(0, min(100, 100 - penalty))

    if counts_by_severity["CRITICAL"] > 0 or score < 50:
        gate = "BLOCK"
        exit_code = 2
    elif counts_by_severity["HIGH"] > 0 or counts_by_severity["MEDIUM"] > 0 or score < 85:
        gate = "WARN"
        exit_code = 1
    else:
        gate = "PASS"
        exit_code = 0

    return score, gate, exit_code, counts_by_severity, counts_by_module
