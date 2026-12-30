# ShipCheck Lite

> **Offline, zero-dependency pre-launch secret & hygiene scanner for developers, startups, and AI coding agents.**

**Watch Demo Video (EN / ZH / JA Subtitles):** [https://youtu.be/tM_bBCJs74Q](https://youtu.be/tM_bBCJs74Q)  
**Full 7-Module Pro Edition (Agensi):** [ShipCheck Pro on Agensi](https://www.agensi.io/skills/shipcheck-pro-offline-security-compliance-audit-kit) · [Creator Store](https://www.agensi.io/creators/maximilian-siegel)


ShipCheck Lite runs 100% locally on Python 3.8+ standard library. Your source code never leaves your machine, requires zero external packages, incurs $0 API costs, and automatically redacts detected secrets before displaying results.

## Key Capabilities

- **Module 1 - Secret & Credential Scanner (18 Rules)**:
  - Detects OpenAI, Anthropic, Google Gemini, AWS Access/Secret Keys, Stripe Live/Test Keys, GitHub PATs, Slack tokens/webhooks, PEM/OpenSSH private keys, database URIs with embedded passwords, Twilio, SendGrid, Discord webhooks, Alibaba/Tencent Cloud keys, hardcoded Bearer headers, and high-entropy secret assignments (Shannon entropy).
  - Flags `.env`, `.env.local`, and `.env.production` files that are not excluded in `.gitignore`.
- **Module 2 - Pre-Launch Hygiene Audit**:
  - Catches debug switches left enabled (`DEBUG = True`, `app.run(debug=True)`, hardcoded `NODE_ENV=development`).
  - Catches hardcoded admin/backdoor passwords and secret variables printed to console logs.
  - Flags repositories missing a root `.gitignore`.
- **Anti-False-Positive & Privacy Engineering**:
  - Automatically skips `.git/`, `node_modules/`, `venv/`, `.venv/`, `dist/`, `build/`, `__pycache__/`, `.next/`, `vendor/`, binaries, and files > 2 MB.
  - Smart placeholder filter ignores `YOUR_API_KEY`, `example`, `changeme`, `dummy`, `placeholder`, `xxxx`, and `<REDACTED>`.
  - Supports `.shipcheckignore` (glob patterns) and inline ignores (`# shipcheck-ignore`, `// shipcheck-ignore`).
  - Automatically masks detected secrets (e.g., `sk-pro****9xYz`) in terminal and JSON output.

## Quick Start

Requires **Python 3.8+** (no third-party dependencies).

```bash
# Scan a project directory
python3 scripts/shipcheck.py /path/to/your/project

# Chinese terminal output
python3 scripts/shipcheck.py /path/to/your/project --lang zh

# Output structured JSON to stdout
python3 scripts/shipcheck.py /path/to/your/project --json

# Write JSON report to a file
python3 scripts/shipcheck.py /path/to/your/project --json ./audit.json
```

## CI Exit Codes

| Gate | Exit Code | Meaning |
| --- | :---: | --- |
| `PASS` | `0` | Score >= 85, no Critical/High/Medium findings |
| `WARN` | `1` | High or Medium warnings present (no Critical risks) |
| `BLOCK` | `2` | One or more Critical findings (or score < 50) |

## Ignoring Intentional Patterns

Create a `.shipcheckignore` file in your project root:

```text
# Ignore test fixtures and generated docs
tests/fixtures/*
docs/examples/
*.min.js
```

Or ignore a single line directly in code:

```python
SAMPLE_KEY = "non-sensitive-test-fixture"  # shipcheck-ignore
```

## License

MIT License. See [LICENSE.txt](LICENSE.txt).

---

*Need full multi-language static vulnerability scanning (SQLi, RCE, XSS, weak crypto, TLS bypass, unsafe deserialization), open-source license/supply-chain auditing, Docker/CORS/Cookie hardening, non-destructive fix-pack generation, and offline HTML/Markdown/SARIF 2.1.0 executive reports? Those capabilities are available in the companion [**ShipCheck Pro** on Agensi](https://www.agensi.io/skills/shipcheck-pro-offline-security-compliance-audit-kit) ([Creator Store](https://www.agensi.io/creators/maximilian-siegel)).*
