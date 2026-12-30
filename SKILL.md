---
name: shipcheck-lite
description: Run an offline, zero-dependency pre-launch security check on any local repository to catch leaked API keys (OpenAI, Anthropic, Gemini, AWS, Stripe, GitHub, Slack, private keys, database URIs, high-entropy secrets), unignored .env files, leftover debug switches, hardcoded backdoor passwords, and missing .gitignore files. Use before shipping code, pushing to GitHub, opening a PR, or handing off a client project.
license: MIT
metadata:
  version: "1.0.0"
  runtime: "python3 (>=3.8, standard library only)"
  network: "offline"
---

# ShipCheck Lite - Pre-Launch Secret & Hygiene Audit

Run fast, 100% local offline pre-launch security checks using only Python 3.8+ standard library. No source code leaves the machine, no API keys are required, and all detected secrets are automatically redacted in output.

## When to Use

Trigger this skill whenever the user asks to:
- Check a repository for leaked API keys, tokens, private keys, or database passwords before pushing or deploying.
- Verify pre-launch hygiene (debug switches left on, hardcoded admin passwords, console logging of secrets, missing `.gitignore`, unignored `.env`).
- Run a quick offline CI release gate (`PASS` / `WARN` / `BLOCK`) with deterministic exit codes.

## Quick Execution

All scripts are self-contained inside this skill's `scripts/` directory. Run from the skill directory or reference the script path relative to this skill:

```bash
# Scan a target project directory (default English terminal summary)
python3 scripts/shipcheck.py /path/to/project

# Scan with Chinese output
python3 scripts/shipcheck.py /path/to/project --lang zh

# Output structured JSON to stdout for programmatic parsing
python3 scripts/shipcheck.py /path/to/project --json

# Write JSON report to a file while also printing terminal summary
python3 scripts/shipcheck.py /path/to/project --json ./shipcheck-lite-report.json
```

On Windows PowerShell, use `python` or `py -3` if `python3` is not mapped (if `python` opens the Microsoft Store stub, use `py -3`).

## Standard Workflow for AI Agents

1. **Run the scanner** against the user's project root using `python3 scripts/shipcheck.py <target_dir> --json` (or without `--json` for direct human-readable output).
2. **Interpret the release gate and exit code**:
   - Exit code `0` (`PASS`): Score >= 85 and zero Critical/High/Medium risks. Safe to ship.
   - Exit code `1` (`WARN`): Score >= 50 with High or Medium warnings (no Critical risks). Review and fix before release.
   - Exit code `2` (`BLOCK`): At least one `CRITICAL` risk detected (or score < 50). Do NOT deploy or push until resolved.
3. **Never echo plaintext secrets**: ShipCheck automatically masks detected values (e.g., `sk-pro****9xYz`). Keep secrets redacted when summarizing findings to the user.
4. **Fix findings safely**:
   - Move hardcoded keys and database URIs into environment variables (`os.environ[...]` / `process.env...`) and rotate any compromised live credentials immediately.
   - Exclude `.env` / `.env.*` in `.gitignore` while keeping a safe `.env.example`.
   - Disable `DEBUG = True` / `app.run(debug=True)` / hardcoded `NODE_ENV=development` and remove hardcoded passwords.
5. **Handle intentional exceptions cleanly**:
   - For repository-wide exclusions, add glob patterns to `<project>/.shipcheckignore`.
   - For verified safe lines, add an inline comment `# shipcheck-ignore` or `// shipcheck-ignore` (optionally scoped: `# shipcheck-ignore: SC-SEC-017`).
6. **Re-run ShipCheck** after applying fixes to confirm the score improves and the gate reaches `PASS` (exit code `0`).

## Rule Reference

See [references/rules-overview.md](references/rules-overview.md) for the complete list of ShipCheck Lite rule IDs, severity deductions, and placeholder filtering rules.
