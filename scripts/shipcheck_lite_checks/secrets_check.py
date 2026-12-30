"""Module 1: High-precision secret & credential leak scanner + Shannon entropy + .env exposure."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import List, Optional, Pattern, Sequence, Set, Tuple

from shipcheck_core.filters import (
    MAX_LINE_LENGTH_COMPLEX_SCAN,
    count_char_classes,
    has_inline_ignore,
    is_env_example_file,
    is_placeholder_value,
    shannon_entropy,
)
from shipcheck_core.models import FileInfo, Finding
from shipcheck_core.redactor import redact_line


class _SecretRule:
    def __init__(
        self,
        rule_id: str,
        severity: str,
        pattern: str,
        title_en: str,
        title_zh: str,
        desc_en: str,
        desc_zh: str,
        rem_en: str,
        rem_zh: str,
        before_code: str,
        after_code: str,
        cwe: str = "CWE-798",
        secret_group: int = 0,
        flags: int = 0,
        min_classes: int = 2,
        fast_markers: Tuple[str, ...] = (),
    ) -> None:
        self.rule_id = rule_id
        self.severity = severity
        self.regex: Pattern[str] = re.compile(pattern, flags)
        self.title_en = title_en
        self.title_zh = title_zh
        self.desc_en = desc_en
        self.desc_zh = desc_zh
        self.rem_en = rem_en
        self.rem_zh = rem_zh
        self.before_code = before_code
        self.after_code = after_code
        self.cwe = cwe
        self.secret_group = secret_group
        self.min_classes = min_classes
        self.fast_markers = fast_markers


_SECRET_RULES: Tuple[_SecretRule, ...] = (
    _SecretRule(
        rule_id="SC-SEC-001",
        severity="CRITICAL",
        pattern=r"\b(sk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|sk-(?!ant-|live_|test_)[A-Za-z0-9]{20,})\b",
        title_en="OpenAI API Key Exposed",
        title_zh="疑似泄露 OpenAI API 密钥",
        desc_en="A hardcoded OpenAI API key was detected in source or config files. Anyone with repository access can incur unauthorized API billing.",
        desc_zh="在源码或配置文件中检测到硬编码的 OpenAI API 密钥，可能导致账号被盗刷产生高额账单。",
        rem_en="Revoke this key immediately in the OpenAI dashboard, load it from an environment variable (OPENAI_API_KEY), and purge it from git history.",
        rem_zh="立即在 OpenAI 控制台吊销该密钥，改用环境变量 OPENAI_API_KEY 读取，并清理 Git 历史记录。",
        before_code='OPENAI_API_KEY = "sk-proj-******"',
        after_code='import os\nOPENAI_API_KEY = os.environ["OPENAI_API_KEY"]',
        secret_group=1,
        fast_markers=("sk-",),
    ),
    _SecretRule(
        rule_id="SC-SEC-002",
        severity="CRITICAL",
        pattern=r"\b(sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,})\b",
        title_en="Anthropic API Key Exposed",
        title_zh="疑似泄露 Anthropic API 密钥",
        desc_en="A hardcoded Anthropic Claude API key was detected in the repository.",
        desc_zh="在代码中检测到硬编码的 Anthropic API 密钥，存在凭证盗用和费用损失风险。",
        rem_en="Rotate the key in the Anthropic Console and inject it via ANTHROPIC_API_KEY environment variable.",
        rem_zh="请立即在 Anthropic 控制台轮换密钥，并通过环境变量 ANTHROPIC_API_KEY 注入。",
        before_code='ANTHROPIC_API_KEY = "sk-ant-api03-******"',
        after_code='import os\nANTHROPIC_API_KEY = os.environ["ANTHROPIC_API_KEY"]',
        secret_group=1,
        fast_markers=("sk-ant-",),
    ),
    _SecretRule(
        rule_id="SC-SEC-003",
        severity="CRITICAL",
        pattern=r"\b(AIza[0-9A-Za-z_-]{35})\b",
        title_en="Google / Gemini API Key Exposed",
        title_zh="疑似泄露 Google / Gemini API 密钥",
        desc_en="A hardcoded Google Cloud or Gemini API key was detected in the codebase.",
        desc_zh="在代码中检测到硬编码的 Google / Gemini API 密钥，可能导致配额盗刷或云服务越权访问。",
        rem_en="Regenerate the key in Google Cloud / AI Studio, apply API restrictions, and load via GEMINI_API_KEY.",
        rem_zh="在 Google Cloud / AI Studio 中重新生成密钥并设置访问限制，改用环境变量 GEMINI_API_KEY 读取。",
        before_code='GEMINI_API_KEY = "AIzaSy******"',
        after_code='import os\nGEMINI_API_KEY = os.environ["GEMINI_API_KEY"]',
        secret_group=1,
        fast_markers=("AIza",),
    ),
    _SecretRule(
        rule_id="SC-SEC-004",
        severity="CRITICAL",
        pattern=r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        title_en="AWS Access Key ID Exposed",
        title_zh="疑似泄露 AWS Access Key ID",
        desc_en="An AWS IAM Access Key ID was found hardcoded in repository files.",
        desc_zh="在代码仓库中检测到硬编码的 AWS Access Key ID，极易引发云服务器被劫持或挖矿风险。",
        rem_en="Deactivate and rotate the IAM access key immediately; use IAM roles or AWS Secrets Manager.",
        rem_zh="立即在 AWS IAM 控制台禁用并轮换该密钥，优先使用 IAM 角色或环境变量配置。",
        before_code='AWS_ACCESS_KEY_ID = "AKIA******"',
        after_code='import os\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]',
        secret_group=1,
        fast_markers=("AKIA", "ASIA"),
    ),
    _SecretRule(
        rule_id="SC-SEC-005",
        severity="CRITICAL",
        pattern=r"(?i)\baws_secret(?:_access)?_key\b\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
        title_en="AWS Secret Access Key Exposed",
        title_zh="疑似泄露 AWS Secret Access Key",
        desc_en="A 40-character AWS Secret Access Key assignment was detected.",
        desc_zh="检测到硬编码的 40 位 AWS Secret Access Key，可能导致云账号完全失陷。",
        rem_en="Rotate AWS IAM credentials immediately and configure credentials via IAM roles or environment variables.",
        rem_zh="立即轮换 AWS 凭证，并通过 IAM 角色或部署平台的机密管理注入。",
        before_code='AWS_SECRET_ACCESS_KEY = "wJalrX******"',
        after_code='import os\nAWS_SECRET_ACCESS_KEY = os.environ["AWS_SECRET_ACCESS_KEY"]',
        secret_group=1,
    ),
    _SecretRule(
        rule_id="SC-SEC-006",
        severity="CRITICAL",
        pattern=r"\b((?:sk_live_|rk_live_)[0-9a-zA-Z]{16,})\b",
        title_en="Stripe Live Secret Key Exposed",
        title_zh="疑似泄露 Stripe 生产环境收款密钥",
        desc_en="A live Stripe secret or restricted key was found in code. Attackers can issue refunds or access customer payment data.",
        desc_zh="检测到硬编码的 Stripe 线上（Live）密钥，攻击者可直接操作收款、退款或窃取账单数据。",
        rem_en="Roll the live key immediately in the Stripe Dashboard and store it in a server-side secret manager.",
        rem_zh="立即在 Stripe 后台重置该生产密钥，仅在服务端通过环境变量 STRIPE_SECRET_KEY 读取。",
        before_code='stripe.api_key = "sk_live_******"',
        after_code='import os\nstripe.api_key = os.environ["STRIPE_SECRET_KEY"]',
        secret_group=1,
        fast_markers=("sk_live_", "rk_live_"),
    ),
    _SecretRule(
        rule_id="SC-SEC-007",
        severity="HIGH",
        pattern=r"\b((?:sk_test_|rk_test_)[0-9a-zA-Z]{16,})\b",
        title_en="Stripe Test Key Hardcoded",
        title_zh="硬编码 Stripe 测试密钥",
        desc_en="A Stripe test key is committed in source code. Hardcoded keys blur config boundaries and risk accidental live-key commits.",
        desc_zh="代码中硬编码了 Stripe 测试密钥，虽然非生产密钥，但容易造成配置混用并在后续误提交生产密钥。",
        rem_en="Move the test key into a local .env file (excluded by .gitignore) and read via STRIPE_SECRET_KEY.",
        rem_zh="将测试密钥移入已被 .gitignore 忽略的本地 .env 文件，并通过环境变量读取。",
        before_code='const stripeKey = "sk_test_******";',
        after_code="const stripeKey = process.env.STRIPE_SECRET_KEY;",
        secret_group=1,
        fast_markers=("sk_test_", "rk_test_"),
    ),
    _SecretRule(
        rule_id="SC-SEC-008",
        severity="CRITICAL",
        pattern=r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
        title_en="GitHub Access Token Exposed",
        title_zh="疑似泄露 GitHub 访问令牌（PAT）",
        desc_en="A GitHub Personal Access Token or Fine-Grained Token was detected in the repository.",
        desc_zh="检测到硬编码的 GitHub 访问令牌，可能导致私有代码库泄露或被恶意植入后门代码。",
        rem_en="Revoke the token in GitHub Settings -> Developer Settings and use GitHub Actions secrets or env vars.",
        rem_zh="立即在 GitHub 开发者设置中吊销该令牌，改用环境变量或 GitHub Actions Secrets。",
        before_code='GITHUB_TOKEN = "ghp_******"',
        after_code='import os\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]',
        secret_group=1,
        fast_markers=("ghp_", "gho_", "ghu_", "ghs_", "github_pat_"),
    ),
    _SecretRule(
        rule_id="SC-SEC-009",
        severity="CRITICAL",
        pattern=r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b|(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)",
        title_en="Slack Token or Webhook Exposed",
        title_zh="疑似泄露 Slack 令牌或 Webhook",
        desc_en="A hardcoded Slack API token or Incoming Webhook URL was detected.",
        desc_zh="检测到硬编码的 Slack Token 或 Webhook 地址，可能导致团队频道消息泄露或被恶意推送。",
        rem_en="Revoke and regenerate the Slack token/webhook and inject it via environment variables.",
        rem_zh="立即重置该 Slack 令牌或 Webhook，并改为通过环境变量读取。",
        before_code='SLACK_TOKEN = "xoxb-******"',
        after_code='import os\nSLACK_TOKEN = os.environ["SLACK_TOKEN"]',
        secret_group=0,
        fast_markers=("xox", "hooks.slack.com"),
    ),
    _SecretRule(
        rule_id="SC-SEC-010",
        severity="CRITICAL",
        pattern=r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)",
        title_en="Private Key Block Committed in Source",
        title_zh="源码中直接包含私钥内容（Private Key）",
        desc_en="A PEM/OpenSSH private key header was found inside a tracked text file.",
        desc_zh="检测到明文私钥块被直接写入代码或配置文件，一旦仓库泄露将导致服务器或 TLS 证书彻底失效。",
        rem_en="Remove the private key from the repo, rotate the key pair/certificate, and mount keys via secret volumes at deploy time.",
        rem_zh="立即删除该私钥并重新签发密钥对/证书，生产环境通过密钥挂载或 KMS 注入。",
        before_code="-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]",
        after_code='# Load key path from environment\nPRIVATE_KEY_PATH = os.environ["TLS_PRIVATE_KEY_PATH"]',
        cwe="CWE-321",
        secret_group=1,
        min_classes=1,
        fast_markers=("PRIVATE KEY-----",),
    ),
    _SecretRule(
        rule_id="SC-SEC-011",
        severity="CRITICAL",
        # Supports empty username (redis://:pass@host) and passwords containing '@'
        pattern=r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s:@\"'`]*:([^\s\"'`]{3,})@[A-Za-z0-9._\-\[\]:]+(?:/[^\s\"'`]*)?)",
        title_en="Database Connection URI with Hardcoded Password",
        title_zh="数据库连接字符串包含明文密码",
        desc_en="A database or cache connection string with an embedded password was found hardcoded in the codebase.",
        desc_zh="检测到硬编码的数据库/Redis/消息队列连接串（含明文密码），可能导致线上数据库被直接拖库或删库。",
        rem_en="Rotate the database password and inject DATABASE_URL strictly via runtime environment variables.",
        rem_zh="立即修改数据库密码，改为从环境变量 DATABASE_URL 读取连接串，不要写入源码。",
        before_code='DATABASE_URL = "postgresql://admin:******@db.prod:5432/app"',
        after_code='import os\nDATABASE_URL = os.environ["DATABASE_URL"]',
        secret_group=1,
        min_classes=1,
    ),
    _SecretRule(
        rule_id="SC-SEC-012",
        severity="CRITICAL",
        pattern=r"\b(SK[0-9a-fA-F]{32})\b",
        title_en="Twilio API Key Exposed",
        title_zh="疑似泄露 Twilio API 密钥",
        desc_en="A hardcoded Twilio API Key SID pattern (SK + 32 hex characters) was detected.",
        desc_zh="检测到硬编码的 Twilio API 密钥（SK 开头 34 位），可能导致短信/语音接口被盗刷。",
        rem_en="Revoke the key in the Twilio Console and supply it via TWILIO_API_KEY environment variable.",
        rem_zh="在 Twilio 控制台吊销该密钥，并通过环境变量 TWILIO_API_KEY 注入。",
        before_code='TWILIO_KEY = "SK******"',
        after_code='import os\nTWILIO_KEY = os.environ["TWILIO_API_KEY"]',
        secret_group=1,
        fast_markers=("SK",),
    ),
    _SecretRule(
        rule_id="SC-SEC-013",
        severity="CRITICAL",
        pattern=r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        title_en="SendGrid API Key Exposed",
        title_zh="疑似泄露 SendGrid 邮件服务密钥",
        desc_en="A hardcoded SendGrid API key was detected, risking domain reputation abuse and spam.",
        desc_zh="检测到硬编码的 SendGrid 密钥，可能被攻击者用来冒充企业域名群发钓鱼邮件。",
        rem_en="Revoke the SendGrid API key immediately and inject it via SENDGRID_API_KEY.",
        rem_zh="立即在 SendGrid 后台删除该密钥并重新创建，改用环境变量读取。",
        before_code='SENDGRID_API_KEY = "SG.******"',
        after_code='import os\nSENDGRID_API_KEY = os.environ["SENDGRID_API_KEY"]',
        secret_group=1,
        fast_markers=("SG.",),
    ),
    _SecretRule(
        rule_id="SC-SEC-014",
        severity="HIGH",
        pattern=r"(https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{30,})",
        title_en="Discord Webhook URL Exposed",
        title_zh="疑似泄露 Discord Webhook 地址",
        desc_en="A hardcoded Discord Webhook URL was found in source code.",
        desc_zh="检测到硬编码的 Discord Webhook URL，外部人员可直接向团队频道发送任意消息。",
        rem_en="Delete and recreate the Discord webhook and store it in DISCORD_WEBHOOK_URL.",
        rem_zh="重置该 Discord Webhook，并通过环境变量 DISCORD_WEBHOOK_URL 配置。",
        before_code='WEBHOOK = "https://discord.com/api/webhooks/******"',
        after_code='import os\nWEBHOOK = os.environ["DISCORD_WEBHOOK_URL"]',
        secret_group=1,
        fast_markers=("api/webhooks/",),
    ),
    _SecretRule(
        rule_id="SC-SEC-015",
        severity="CRITICAL",
        pattern=r"\b(LTAI[A-Za-z0-9]{16,24}|AKID[A-Za-z0-9]{32})\b",
        title_en="Cloud Provider Access Key Exposed (Alibaba / Tencent Cloud)",
        title_zh="疑似泄露阿里云 / 腾讯云 AccessKey",
        desc_en="A hardcoded Alibaba Cloud (LTAI...) or Tencent Cloud (AKID...) access key was detected.",
        desc_zh="检测到硬编码的阿里云（LTAI）或腾讯云（AKID）访问密钥，极易导致云资源被恶意控制。",
        rem_en="Disable and rotate this key in RAM/CAM immediately and migrate to STS temporary credentials or env vars.",
        rem_zh="立即在云厂商 RAM/CAM 控制台禁用并轮换该密钥，改用环境变量或 STS 临时凭证。",
        before_code='CLOUD_ACCESS_KEY = "LTAI******"',
        after_code='import os\nCLOUD_ACCESS_KEY = os.environ["CLOUD_ACCESS_KEY"]',
        secret_group=1,
        fast_markers=("LTAI", "AKID"),
    ),
    _SecretRule(
        rule_id="SC-SEC-016",
        severity="HIGH",
        pattern=r"(?i)Authorization['\"]?\s*[:=]\s*['\"]Bearer\s+([A-Za-z0-9._~+/=-]{20,})['\"]",
        title_en="Hardcoded Bearer Authorization Token",
        title_zh="硬编码 Bearer 鉴权令牌",
        desc_en="A hardcoded HTTP Bearer token was found directly in an Authorization header.",
        desc_zh="在 Authorization 请求头中检测到写死的 Bearer 令牌，可能导致接口鉴权被绕过。",
        rem_en="Read the bearer token from a secure runtime secret store or environment variable.",
        rem_zh="将 Bearer 令牌移至环境变量或密钥管理系统，运行时动态拼接请求头。",
        before_code='headers = {"Authorization": "Bearer ******"}',
        after_code='headers = {"Authorization": f"Bearer {os.environ[\'API_TOKEN\']}"}',
        secret_group=1,
    ),
)

_SECRET_VAR_NAME = (
    r"[A-Za-z0-9_]*(?:api_?key|secret_?key|access_?token|auth_?token|private_?key|client_?secret|"
    r"signing_?secret|encryption_?key|webhook_?secret|app_?secret|master_?key|bearer_?token|service_?key)"
)
_ENTROPY_TRIPLE_RE = re.compile(
    r"""(?i)\b(""" + _SECRET_VAR_NAME + r""")\b\s*[:=]\s*(?:\"\"\"|''')([^\s"'`]{20,})(?:\"\"\"|''')"""
)
_ENTROPY_QUOTED_RE = re.compile(
    r"""(?i)\b(""" + _SECRET_VAR_NAME + r""")\b\s*[:=]\s*(?:"((?:\\.|[^"\\\s\n]){20,})"|'((?:\\.|[^'\\\s\n]){20,})')"""
)
_ENTROPY_UNQUOTED_RE = re.compile(
    r"""(?i)(?:^|[;&|])\s*(?:export\s+)?(""" + _SECRET_VAR_NAME + r""")\s*[:=]\s*([^\s"'`#&;]{20,})"""
)
_UNQUOTED_CONFIG_EXTS = {".yml", ".yaml", ".ini", ".conf", ".cfg", ".properties", ".toml", ".sh", ".bash", ".zsh"}

_ENV_LINE_KEY_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,64})\s*=")
_CODE_ENV_REF_RE = re.compile(
    r"""(?:os\.getenv|os\.environ\.get)\(\s*["']([A-Z][A-Z0-9_]{1,64})["']|os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,64})["']\s*\]|process\.env\.([A-Z][A-Z0-9_]{1,64})\b"""
)
_SENSITIVE_ENV_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.prod",
    ".env.staging",
    ".env.development",
    ".env.dev",
    ".env.secret",
    ".env.secrets",
}


def _is_env_ignored_by_gitignore(rel_path: str, gitignore_lines: Sequence[str]) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    ignored = False
    for raw in gitignore_lines:
        rule = raw.strip()
        if not rule or rule.startswith("#"):
            continue
        negated = rule.startswith("!")
        pat = rule[1:] if negated else rule
        pat = pat.lstrip("/").replace("\\", "/")
        matched = (
            fnmatch.fnmatch(name, pat)
            or fnmatch.fnmatch(rel_path, pat)
            or (pat == ".env*" and name.startswith(".env"))
            or (pat == ".env.*" and name.startswith(".env."))
        )
        if matched:
            ignored = not negated
    return ignored


def _is_config_file(f: FileInfo) -> bool:
    name_low = f.abs_path.name.lower()
    ext = f.abs_path.suffix.lower()
    return ext in _UNQUOTED_CONFIG_EXTS or name_low == ".env" or name_low.startswith(".env.")


def scan_secrets(files: Sequence[FileInfo], root: Path) -> Tuple[List[Finding], List[str]]:
    """Run Module 1 (Secrets & Credentials) and collect env variable key names (never values)."""
    findings: List[Finding] = []
    env_keys: Set[str] = set()

    gitignore_path = root / ".gitignore"
    gitignore_lines: List[str] = []
    if gitignore_path.is_file():
        try:
            gitignore_lines = gitignore_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            gitignore_lines = []

    for f in files:
        base_name = f.abs_path.name.lower()

        # Check SC-SEC-018: Unignored .env files
        if (
            base_name in _SENSITIVE_ENV_NAMES
            or (base_name.startswith(".env.") and not is_env_example_file(f.rel_path))
        ):
            if not _is_env_ignored_by_gitignore(f.rel_path, gitignore_lines):
                findings.append(
                    Finding(
                        rule_id="SC-SEC-018",
                        module="secrets",
                        severity="CRITICAL",
                        title_en="Sensitive .env File Not Excluded in .gitignore",
                        title_zh="敏感 .env 文件未被 .gitignore 忽略",
                        description_en=(
                            f"Environment file '{f.rel_path}' is present in the project and is not ignored by .gitignore. "
                            "It can easily be committed with production secrets."
                        ),
                        description_zh=(
                            f"项目中存在环境配置文件 '{f.rel_path}'，且未在 .gitignore 中排除，极易导致真实密钥被误提交到代码仓库。"
                        ),
                        file_path=f.rel_path,
                        line=1,
                        evidence=f"Untracked/unignored env file: {f.rel_path}",
                        remediation_en="Add '.env' and '.env.*' (with '!.env.example') to .gitignore and keep only placeholder keys in .env.example.",
                        remediation_zh="在 .gitignore 中添加 '.env' 和 '.env.*'（保留 '!.env.example'），仅提交不含真实密钥的 .env.example。",
                        before_code="# .gitignore missing .env rules",
                        after_code=".env\n.env.*\n!.env.example",
                        cwe="CWE-200",
                    )
                )

        if f.content is None:
            continue

        # Collect env key names (never values) for .env.example generation
        if base_name == ".env" or base_name.startswith(".env."):
            for line in f.lines:
                m_env = _ENV_LINE_KEY_RE.match(line)
                if m_env:
                    env_keys.add(m_env.group(1))
        else:
            for m_ref in _CODE_ENV_REF_RE.finditer(f.content):
                for grp in m_ref.groups():
                    if grp:
                        env_keys.add(grp)

        allow_unquoted = _is_config_file(f)

        for idx, line in enumerate(f.lines):
            if not line.strip():
                continue

            is_very_long = len(line) > MAX_LINE_LENGTH_COMPLEX_SCAN
            matched_specific_on_line = False

            for rule in _SECRET_RULES:
                if is_very_long:
                    # On huge minified single lines, only evaluate fast prefix rules whose marker is present
                    if not rule.fast_markers or not any(m in line for m in rule.fast_markers):
                        continue

                for match in rule.regex.finditer(line):
                    if has_inline_ignore(f.lines, idx, rule.rule_id):
                        continue
                    if rule.secret_group and match.lastindex and rule.secret_group <= match.lastindex:
                        candidate = match.group(rule.secret_group)
                    else:
                        candidate = match.group(0)
                    if not candidate:
                        candidate = match.group(0)

                    if rule.rule_id == "SC-SEC-011":
                        db_pass = match.group(2)
                        if is_placeholder_value(db_pass, line):
                            continue
                    else:
                        if is_placeholder_value(candidate, line):
                            continue
                        if rule.min_classes > 1 and count_char_classes(candidate) < rule.min_classes:
                            continue

                    matched_specific_on_line = True
                    evidence = redact_line(line, secrets=[candidate])
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            module="secrets",
                            severity=rule.severity,
                            title_en=rule.title_en,
                            title_zh=rule.title_zh,
                            description_en=rule.desc_en,
                            description_zh=rule.desc_zh,
                            file_path=f.rel_path,
                            line=idx + 1,
                            evidence=evidence,
                            remediation_en=rule.rem_en,
                            remediation_zh=rule.rem_zh,
                            before_code=rule.before_code,
                            after_code=rule.after_code,
                            cwe=rule.cwe,
                        )
                    )
                    break

            # SC-SEC-017: Shannon entropy high-entropy secret assignment (triple/quoted/unquoted config)
            if not is_very_long and not matched_specific_on_line and not has_inline_ignore(f.lines, idx, "SC-SEC-017"):
                var_name = ""
                val = ""
                m_trip = _ENTROPY_TRIPLE_RE.search(line)
                if m_trip:
                    var_name, val = m_trip.group(1), m_trip.group(2)
                else:
                    m_ent = _ENTROPY_QUOTED_RE.search(line)
                    if m_ent:
                        var_name = m_ent.group(1)
                        val = m_ent.group(2) if m_ent.group(2) is not None else (m_ent.group(3) or "")
                    elif allow_unquoted:
                        m_unq = _ENTROPY_UNQUOTED_RE.search(line)
                        if m_unq:
                            var_name, val = m_unq.group(1), m_unq.group(2)
                if var_name and val:
                    if _is_high_entropy_secret(val, line):
                        evidence = redact_line(line, secrets=[val])
                        findings.append(
                            Finding(
                                rule_id="SC-SEC-017",
                                module="secrets",
                                severity="HIGH",
                                title_en="High-Entropy Hardcoded Secret Detected",
                                title_zh="检测到高熵可疑硬编码密钥",
                                description_en=(
                                    f"Variable '{var_name}' is assigned a high-entropy literal string "
                                    "(Shannon entropy >= 3.7) that strongly resembles a live secret or signing key."
                                ),
                                description_zh=(
                                    f"变量 '{var_name}' 被赋予了一段高随机度字符串（香农熵 >= 3.7），高度疑似真实密钥或签名凭证。"
                                ),
                                file_path=f.rel_path,
                                line=idx + 1,
                                evidence=evidence,
                                remediation_en=(
                                    f"Rotate the secret in '{var_name}' and load it from environment variable "
                                    f"or secret management instead of hardcoding."
                                ),
                                remediation_zh=(
                                    f"请轮换变量 '{var_name}' 对应的密钥，并改为从环境变量或密钥管理服务读取。"
                                ),
                                before_code=f'{var_name} = "******"',
                                after_code=f'import os\n{var_name} = os.environ["{var_name.upper()}"]',
                                cwe="CWE-798",
                                confidence="MEDIUM",
                            )
                        )

    return findings, sorted(env_keys)


def _is_high_entropy_secret(val: str, line: str) -> bool:
    if len(val) < 20:
        return False
    if val.startswith(("$", "${", "{{", "http://", "https://", "/", "./", "../", "data:")):
        return False
    if is_placeholder_value(val, line):
        return False
    if " " in val:
        return False
    if count_char_classes(val) < 2:
        return False
    return shannon_entropy(val) >= 3.7
