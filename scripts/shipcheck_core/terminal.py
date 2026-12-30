"""Clean cross-platform terminal summary renderer (zero ads, strictly redacted)."""

from __future__ import annotations

import os
import sys

from shipcheck_core.models import MODULE_LABELS, SEVERITY_LABELS, ScanResult


class _Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"


def supports_color(no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        return bool(os.environ.get("WT_SESSION") or os.environ.get("ANSICON") or os.environ.get("TERM"))
    return True


def _c(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{_Colors.RESET}"


def render_terminal_summary(
    result: ScanResult,
    lang: str = "en",
    no_color: bool = False,
    max_findings: int = 50,
) -> str:
    """Format a clear red/yellow/green terminal audit report."""
    use_color = supports_color(no_color)
    sev_labels = SEVERITY_LABELS.get(lang, SEVERITY_LABELS["en"])
    mod_labels = MODULE_LABELS.get(lang, MODULE_LABELS["en"])

    gate_color = {
        "PASS": _Colors.GREEN,
        "WARN": _Colors.YELLOW,
        "BLOCK": _Colors.RED,
    }.get(result.gate, _Colors.CYAN)

    sev_colors = {
        "CRITICAL": _Colors.RED,
        "HIGH": _Colors.RED,
        "MEDIUM": _Colors.YELLOW,
        "LOW": _Colors.CYAN,
    }

    lines = []
    bar = "=" * 68
    lines.append(_c(bar, _Colors.DIM, use_color))
    if lang == "zh":
        header = f"  ShipCheck 上线前安全与合规体检  ({result.tool_name} v{result.version})"
    else:
        header = f"  ShipCheck Pre-Launch Security & Compliance Audit ({result.tool_name} v{result.version})"
    lines.append(_c(header, _Colors.BOLD, use_color))
    lines.append(_c(bar, _Colors.DIM, use_color))

    gate_text = _c(f"[{result.gate}]", _Colors.BOLD + gate_color, use_color)
    score_text = _c(f"{result.score}/100", _Colors.BOLD + gate_color, use_color)

    if lang == "zh":
        lines.append(f"  扫描项目 : {result.target_name}")
        lines.append(f"  安全评分 : {score_text}   发布门禁 : {gate_text}   退出码 : {result.exit_code}")
        lines.append(
            f"  扫描文件 : {result.files_scanned} 个 (跳过 {result.files_skipped} 个)   耗时 : {result.duration_ms} ms"
        )
    else:
        lines.append(f"  Target   : {result.target_name}")
        lines.append(f"  Score    : {score_text}   Release Gate : {gate_text}   Exit Code : {result.exit_code}")
        lines.append(
            f"  Files    : {result.files_scanned} scanned ({result.files_skipped} skipped)   Time : {result.duration_ms} ms"
        )

    c = result.counts_by_severity
    crit_n = c["CRITICAL"]
    high_n = c["HIGH"]
    med_n = c["MEDIUM"]
    low_n = c["LOW"]
    if lang == "zh":
        summary_line = (
            "  风险统计 : "
            + _c("致命 " + str(crit_n), _Colors.RED, use_color)
            + " | "
            + _c("高危 " + str(high_n), _Colors.RED, use_color)
            + " | "
            + _c("中危 " + str(med_n), _Colors.YELLOW, use_color)
            + " | "
            + _c("低危 " + str(low_n), _Colors.CYAN, use_color)
        )
    else:
        summary_line = (
            "  Findings : "
            + _c("CRITICAL " + str(crit_n), _Colors.RED, use_color)
            + " | "
            + _c("HIGH " + str(high_n), _Colors.RED, use_color)
            + " | "
            + _c("MEDIUM " + str(med_n), _Colors.YELLOW, use_color)
            + " | "
            + _c("LOW " + str(low_n), _Colors.CYAN, use_color)
        )
    lines.append(summary_line)
    lines.append(_c("-" * 68, _Colors.DIM, use_color))

    if not result.findings:
        if lang == "zh":
            lines.append(_c("  未发现安全或合规问题，可以安全发布！", _Colors.GREEN, use_color))
        else:
            lines.append(_c("  No security or compliance issues detected. Ready to ship!", _Colors.GREEN, use_color))
        lines.append(_c(bar, _Colors.DIM, use_color))
        return "\n".join(lines)

    shown = result.findings[:max_findings]
    for idx, f in enumerate(shown, start=1):
        sev_col = sev_colors.get(f.severity, _Colors.CYAN)
        sev_tag = _c(f"[{f.severity}/{sev_labels.get(f.severity, f.severity)}]", sev_col + _Colors.BOLD, use_color)
        loc = f"{f.file_path}:{f.line}" if f.line > 0 else f.file_path
        mod_name = mod_labels.get(f.module, f.module)
        lines.append(f"  {idx:02d}. {sev_tag} {f.rule_id} - {f.title(lang)}")
        if lang == "zh":
            lines.append(f"      位置 : {loc}  ({mod_name})")
            if f.evidence:
                lines.append(f"      证据 : {f.evidence}")
            lines.append(f"      建议 : {f.remediation(lang)}")
        else:
            lines.append(f"      Location : {loc}  ({mod_name})")
            if f.evidence:
                lines.append(f"      Evidence : {f.evidence}")
            lines.append(f"      Fix      : {f.remediation(lang)}")

    if len(result.findings) > max_findings:
        remaining = len(result.findings) - max_findings
        if lang == "zh":
            lines.append(f"  ... 还有 {remaining} 条问题未展开（请导出完整报告查看）。")
        else:
            lines.append(f"  ... and {remaining} more findings (export JSON/HTML/Markdown report for full details).")

    lines.append(_c(bar, _Colors.DIM, use_color))
    return "\n".join(lines)
