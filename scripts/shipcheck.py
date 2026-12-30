#!/usr/bin/env python3
"""ShipCheck Lite - Offline Pre-Launch Secret & Hygiene Audit CLI (100% Python stdlib)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

sys.dont_write_bytecode = True

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from shipcheck_core import __version__
from shipcheck_core.models import ScanResult
from shipcheck_core.scoring import compute_score_and_gate, deduplicate_and_sort
from shipcheck_core.terminal import render_terminal_summary
from shipcheck_core.walker import collect_files, write_utf8_lf
from shipcheck_lite_checks.hygiene_check import scan_hygiene
from shipcheck_lite_checks.secrets_check import scan_secrets


LITE_MODULES = ["secrets", "hygiene"]


def run_lite_scan(target_path: Path) -> ScanResult:
    """Execute ShipCheck Lite (Modules 1 & 2) offline against target_path."""
    started = time.monotonic()
    resolved = target_path.resolve()
    files, skipped_count, stacks = collect_files(resolved)

    secret_findings, env_keys = scan_secrets(files, resolved)
    hygiene_findings = scan_hygiene(files, resolved)

    all_findings = deduplicate_and_sort(secret_findings + hygiene_findings)
    score, gate, exit_code, counts_sev, counts_mod = compute_score_and_gate(
        all_findings, LITE_MODULES
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)

    text_scanned = sum(1 for f in files if f.content is not None)

    return ScanResult(
        tool_name="shipcheck-lite",
        version=__version__,
        target_name=resolved.name or "repository",
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_ms=elapsed_ms,
        files_scanned=text_scanned,
        files_skipped=skipped_count,
        findings=all_findings,
        score=score,
        gate=gate,
        exit_code=exit_code,
        counts_by_severity=counts_sev,
        counts_by_module=counts_mod,
        detected_env_keys=env_keys,
        detected_stacks=stacks,
        enabled_modules=list(LITE_MODULES),
    )


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shipcheck",
        description="ShipCheck Lite - Offline pre-launch secret & hygiene scanner (zero dependencies).",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to the project directory or file to scan (default: current directory).",
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        default=None,
        metavar="FILE",
        help="Output JSON report to stdout (if no FILE) or write JSON to FILE.",
    )
    parser.add_argument(
        "--lang",
        choices=("en", "zh"),
        default="en",
        help="Report language: en (default) or zh.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in terminal summary.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"shipcheck-lite {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {args.target}", file=sys.stderr)
        return 2

    if args.json and args.json != "-":
        out_path = Path(args.json)
        if out_path.exists() and out_path.is_dir():
            print(
                f"Error: --json output path cannot be a directory: {args.json}\n"
                "Tip: place the target directory BEFORE --json (e.g. shipcheck.py <target_dir> --json).",
                file=sys.stderr,
            )
            return 2

    result = run_lite_scan(target)
    json_payload = json.dumps(result.to_dict(lang=args.lang), indent=2, ensure_ascii=False)

    if args.json == "-":
        print(json_payload)
        return result.exit_code

    if args.json:
        out_path = Path(args.json)
        write_utf8_lf(out_path, json_payload + "\n")

    print(render_terminal_summary(result, lang=args.lang, no_color=args.no_color))
    if args.json:
        msg = f"JSON report saved to: {args.json}" if args.lang != "zh" else f"JSON 报告已保存至: {args.json}"
        print(msg)

    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
