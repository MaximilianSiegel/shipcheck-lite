# ShipCheck Lite - Rule & Scoring Reference

ShipCheck Lite executes **2 offline audit modules** using Python 3.8+ standard library only.

## Module 1: Secrets & Credentials (`secrets`)

| Rule ID | Severity | Detection Target | CWE |
| --- | --- | --- | --- |
| `SC-SEC-001` | CRITICAL | OpenAI API Keys (`sk-proj-...`, `sk-svcacct-...`, `sk-...`) | CWE-798 |
| `SC-SEC-002` | CRITICAL | Anthropic API Keys (`sk-ant-api...`) | CWE-798 |
| `SC-SEC-003` | CRITICAL | Google / Gemini API Keys (`AIza...`) | CWE-798 |
| `SC-SEC-004` | CRITICAL | AWS Access Key IDs (`AKIA...`, `ASIA...`) | CWE-798 |
| `SC-SEC-005` | CRITICAL | AWS Secret Access Keys (40-char assignment) | CWE-798 |
| `SC-SEC-006` | CRITICAL | Stripe Live Secret / Restricted Keys (`sk_live_...`, `rk_live_...`) | CWE-798 |
| `SC-SEC-007` | HIGH | Stripe Test Keys hardcoded (`sk_test_...`, `rk_test_...`) | CWE-798 |
| `SC-SEC-008` | CRITICAL | GitHub PAT / OAuth / Fine-Grained Tokens (`ghp_...`, `github_pat_...`) | CWE-798 |
| `SC-SEC-009` | CRITICAL | Slack Tokens (`xoxb-...`) & Incoming Webhooks | CWE-798 |
| `SC-SEC-010` | CRITICAL | PEM / OpenSSH Private Key Headers | CWE-321 |
| `SC-SEC-011` | CRITICAL | Database URIs with Embedded Password (Postgres/MySQL/MongoDB/Redis/AMQP) | CWE-798 |
| `SC-SEC-012` | CRITICAL | Twilio API Key SIDs (`SK...`) | CWE-798 |
| `SC-SEC-013` | CRITICAL | SendGrid API Keys (`SG....`) | CWE-798 |
| `SC-SEC-014` | HIGH | Discord Webhook URLs | CWE-798 |
| `SC-SEC-015` | CRITICAL | Alibaba Cloud (`LTAI...`) & Tencent Cloud (`AKID...`) Access Keys | CWE-798 |
| `SC-SEC-016` | HIGH | Hardcoded HTTP Bearer Authorization Headers | CWE-798 |
| `SC-SEC-017` | HIGH | High-Entropy Secret Assignments (Shannon Entropy >= 3.7) | CWE-798 |
| `SC-SEC-018` | CRITICAL | Unignored `.env` / `.env.local` / `.env.production` Files | CWE-200 |

## Module 2: Pre-Launch Hygiene (`hygiene`)

| Rule ID | Severity | Detection Target | CWE |
| --- | --- | --- | --- |
| `SC-HYG-001` | HIGH | Debug Mode Enabled (`DEBUG = True`, `debug=True`, hardcoded `NODE_ENV=development`) | CWE-489 |
| `SC-HYG-002` | CRITICAL | Hardcoded Admin / Backdoor / Weak Passwords | CWE-798 |
| `SC-HYG-003` | MEDIUM | Missing Root `.gitignore` File | CWE-200 |
| `SC-HYG-004` | HIGH | Sensitive Secret or Password Variables Logged to Console/Stdout | CWE-532 |

## Scoring & Release Gate Policy

Starting from `100`:
- `CRITICAL`: `-25`
- `HIGH`: `-12`
- `MEDIUM`: `-5`
- `LOW`: `-2`

Clamped to `0..100`:
- `BLOCK` (exit code `2`): Any `CRITICAL` finding, or score `< 50`
- `WARN` (exit code `1`): No `CRITICAL` finding and score `>= 50`, with any `HIGH` or `MEDIUM` finding (or score `< 85`)
- `PASS` (exit code `0`): Zero `CRITICAL`/`HIGH`/`MEDIUM` findings and score `>= 85`

## Anti-False-Positive Safeguards

- Automatically skips `.git/`, `node_modules/`, `venv/`, `.venv/`, `dist/`, `build/`, `__pycache__/`, `.next/`, `vendor/`, binary files, and files > 2 MB.
- Built-in placeholder recognition ignores values such as `YOUR_API_KEY`, `example`, `changeme`, `dummy`, `placeholder`, `xxxx`, and `<REDACTED>`.
- Supports `.shipcheckignore` glob patterns and inline comments (`# shipcheck-ignore`, `// shipcheck-ignore`).
- Automatically redacts all detected secrets before printing or saving JSON.
