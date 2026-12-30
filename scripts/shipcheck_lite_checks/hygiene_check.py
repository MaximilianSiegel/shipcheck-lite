"""Module 2: Pre-Launch Hygiene quick checks (debug switches, weak passwords, .gitignore, secret logs)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Sequence

from shipcheck_core.filters import (
    MAX_LINE_LENGTH_COMPLEX_SCAN,
    build_non_code_line_mask,
    has_inline_ignore,
    is_env_example_file,
    is_placeholder_value,
)
from shipcheck_core.models import FileInfo, Finding
from shipcheck_core.redactor import redact_line


_DOC_EXTENSIONS = {".md", ".rst", ".txt", ".adoc"}
_UNQUOTED_CONFIG_EXTS = {".yml", ".yaml", ".ini", ".conf", ".cfg", ".properties", ".toml", ".sh", ".bash", ".zsh"}

# SC-HYG-001: Debug mode enabled
_DEBUG_PATTERNS = (
    re.compile(r"^\s*(?:export\s+)?DEBUG\s*=\s*(?:True|true|1|['\"]true['\"])\b"),
    re.compile(r"\bapp\.run\s*\([^)]*\bdebug\s*=\s*True\b"),
    re.compile(r"\bAPP_DEBUG\s*=\s*(?:true|True|1)\b"),
    re.compile(r"^\s*(?:ENV\s+|export\s+)?NODE_ENV\s*[:=]\s*['\"]?development['\"]?(?:\s|$|;|,)"),
    re.compile(r"(?i)\bdisplay_errors\s*=\s*(?:On|1|true)\b"),
)

# SC-HYG-002: Hardcoded weak/backdoor admin passwords (quoted or unquoted config/shell)
_PWD_VAR_PATTERN = (
    r"[A-Za-z_]*(?:admin_?pass(?:word)?|root_?pass(?:word)?|master_?pass(?:word)?|"
    r"default_?pass(?:word)?|backdoor_?pass(?:word)?|db_?pass(?:word)?|user_?pass(?:word)?|password|passwd)"
)
_PASSWORD_QUOTED_RE = re.compile(
    r"""(?i)\b(""" + _PWD_VAR_PATTERN + r""")\b\s*(?:[:=]|==|===)\s*(?:"((?:\\.|[^"\\\n]){4,64})"|'((?:\\.|[^'\\\n]){4,64})')"""
)
_PASSWORD_UNQUOTED_RE = re.compile(
    r"""(?i)(?:^|[;&|])\s*(?:export\s+)?(""" + _PWD_VAR_PATTERN + r""")\s*[:=]\s*([^\s"'`#&;]{4,64})"""
)

# SC-HYG-004: Logging sensitive variables to stdout/console
_SECRET_VAR_TOKEN = (
    r"[A-Za-z0-9_]*(?:password|passwd|secret|api_?key|stripe_?key|private_?key|access_?key|access_?token|auth_?token|jwt_?secret|bot_?token)"
)
_SECRET_LOG_RE = re.compile(
    r"""(?i)\b(?:console\.(?:log|debug|info|warn)|print|logger\.(?:info|debug|warning))\s*\([^)\n]*(?:\b"""
    + _SECRET_VAR_TOKEN
    + r"""\b)[^)\n]*\)"""
)
_SAFE_LOG_STRING_ONLY_RE = re.compile(
    r"""^\s*(?:console\.(?:log|debug|info|warn)|print|logger\.(?:info|debug|warning))\s*\(\s*["'][^"'{}]*["']\s*\)\s*;?\s*$"""
)


def _is_config_file(f: FileInfo) -> bool:
    name_low = f.abs_path.name.lower()
    ext = f.abs_path.suffix.lower()
    return ext in _UNQUOTED_CONFIG_EXTS or name_low == ".env" or name_low.startswith(".env.")


def scan_hygiene(files: Sequence[FileInfo], root: Path) -> List[Finding]:
    """Run Module 2 (Pre-Launch Hygiene) checks."""
    findings: List[Finding] = []

    # SC-HYG-003: Missing .gitignore
    if root.is_dir() and not (root / ".gitignore").is_file():
        findings.append(
            Finding(
                rule_id="SC-HYG-003",
                module="hygiene",
                severity="MEDIUM",
                title_en="Missing .gitignore File at Repository Root",
                title_zh="项目根目录缺少 .gitignore 文件",
                description_en="No .gitignore file was found at the repository root. Temporary files, dependencies, and .env secrets can be committed accidentally.",
                description_zh="仓库根目录未发现 .gitignore 文件，极易误将 .env 密钥、依赖目录或临时缓存文件提交到版本库。",
                file_path=".gitignore",
                line=0,
                evidence="File not found: .gitignore",
                remediation_en="Create a .gitignore file excluding .env*, node_modules/, venv/, __pycache__/, and build artifacts.",
                remediation_zh="在项目根目录创建 .gitignore，排除 .env*、node_modules/、venv/、__pycache__/ 及构建产物。",
                before_code="# (No .gitignore present)",
                after_code=".env\n.env.*\n!.env.example\nnode_modules/\n__pycache__/\n.venv/\ndist/\nbuild/",
                cwe="CWE-200",
            )
        )

    for f in files:
        if f.content is None:
            continue
        ext = f.abs_path.suffix.lower()
        if ext in _DOC_EXTENSIONS or is_env_example_file(f.rel_path):
            continue

        non_code_mask = build_non_code_line_mask(f.lines, ext)
        allow_unquoted = _is_config_file(f)

        for idx, line in enumerate(f.lines):
            if non_code_mask[idx] or len(line) > MAX_LINE_LENGTH_COMPLEX_SCAN:
                continue
            stripped = line.strip()
            if not stripped:
                continue

            # SC-HYG-001: Debug switches left enabled
            if not has_inline_ignore(f.lines, idx, "SC-HYG-001"):
                if "==" not in stripped and "!=" not in stripped:
                    for pat in _DEBUG_PATTERNS:
                        if pat.search(line):
                            findings.append(
                                Finding(
                                    rule_id="SC-HYG-001",
                                    module="hygiene",
                                    severity="HIGH",
                                    title_en="Debug Mode Enabled in Code or Config",
                                    title_zh="上线代码中仍开启调试模式（DEBUG）",
                                    description_en="A hardcoded debug flag or development mode setting was detected. Debug mode can expose stack traces, interactive consoles, and environment variables in production.",
                                    description_zh="检测到硬编码的调试开关（如 DEBUG=True 或 NODE_ENV=development），上线后可能泄露报错堆栈、交互式调试终端或环境变量。",
                                    file_path=f.rel_path,
                                    line=idx + 1,
                                    evidence=redact_line(line),
                                    remediation_en="Default debug mode to False and control it via an explicit environment variable only in local development.",
                                    remediation_zh="将调试开关默认设为关闭（False/production），仅在本地开发通过环境变量按需开启。",
                                    before_code="DEBUG = True\napp.run(host='0.0.0.0', debug=True)",
                                    after_code='import os\nDEBUG = os.getenv("DEBUG", "false").lower() == "true"\napp.run(host="127.0.0.1", debug=DEBUG)',
                                    cwe="CWE-489",
                                )
                            )
                            break

            # SC-HYG-002: Hardcoded test/admin/backdoor password
            if not has_inline_ignore(f.lines, idx, "SC-HYG-002"):
                var_name = ""
                pwd_val = ""
                m_pwd: Optional[re.Match] = _PASSWORD_QUOTED_RE.search(line)
                if m_pwd is not None:
                    var_name = m_pwd.group(1)
                    pwd_val = m_pwd.group(2) if m_pwd.group(2) is not None else (m_pwd.group(3) or "")
                elif allow_unquoted:
                    m_unq = _PASSWORD_UNQUOTED_RE.search(line)
                    if m_unq is not None:
                        var_name, pwd_val = m_unq.group(1), m_unq.group(2)
                if var_name and pwd_val:
                    if (
                        not pwd_val.startswith(("$", "${", "{{"))
                        and not is_placeholder_value(pwd_val, line)
                        and not _looks_like_ui_message(pwd_val)
                    ):
                        findings.append(
                            Finding(
                                rule_id="SC-HYG-002",
                                module="hygiene",
                                severity="CRITICAL",
                                title_en="Hardcoded Password or Backdoor Credential",
                                title_zh="检测到硬编码万能密码或明文管理员密码",
                                description_en=(
                                    f"A hardcoded password literal was assigned or compared via '{var_name}'. "
                                    "Hardcoded credentials create an immediate authentication bypass backdoor."
                                ),
                                description_zh=(
                                    f"变量或条件 '{var_name}' 中存在写死的明文密码，相当于在系统中留了管理员后门，极易被直接登录接管。"
                                ),
                                file_path=f.rel_path,
                                line=idx + 1,
                                evidence=redact_line(line, secrets=[pwd_val]),
                                remediation_en="Remove all hardcoded passwords, store only strong salted password hashes (Argon2/bcrypt/scrypt), and inject bootstrap secrets via env vars.",
                                remediation_zh="删除所有硬编码密码，使用加盐哈希（Argon2/bcrypt/scrypt）校验用户密码，初始凭证通过环境变量注入。",
                                before_code='if password == "******":\n    grant_admin()',
                                after_code="from werkzeug.security import check_password_hash\nif check_password_hash(user.password_hash, password):\n    grant_admin()",
                                cwe="CWE-798",
                            )
                        )

            # SC-HYG-004: Sensitive variable logged to console/stdout
            if not has_inline_ignore(f.lines, idx, "SC-HYG-004"):
                if _SECRET_LOG_RE.search(line) and not _SAFE_LOG_STRING_ONLY_RE.match(line):
                    if _references_secret_variable_in_log(line):
                        findings.append(
                            Finding(
                                rule_id="SC-HYG-004",
                                module="hygiene",
                                severity="HIGH",
                                title_en="Sensitive Credential Printed or Logged",
                                title_zh="日志或控制台直接打印敏感密钥/密码",
                                description_en="A logging or print statement appears to output a password, API key, or token variable to stdout/logs.",
                                description_zh="检测到 print / console.log / logger 直接输出密码、密钥或令牌变量，会导致机密信息明文落入日志系统。",
                                file_path=f.rel_path,
                                line=idx + 1,
                                evidence=redact_line(line),
                                remediation_en="Remove secret values from log statements or mask them before logging.",
                                remediation_zh="禁止在日志中打印密钥、密码或令牌，必要时仅输出脱敏后的前几位或长度信息。",
                                before_code='print(f"Loaded key: {api_key}")',
                                after_code='print("API key loaded successfully.")',
                                cwe="CWE-532",
                            )
                        )

    return findings


def _looks_like_ui_message(val: str) -> bool:
    words = val.strip().split()
    if len(words) >= 3:
        return True
    low = val.lower()
    if low in ("password", "passwd", "secret", "enter password", "invalid password"):
        return True
    return False


def _references_secret_variable_in_log(line: str) -> bool:
    if re.search(r"\{[^}]*" + _SECRET_VAR_TOKEN + r"[^}]*\}", line, re.IGNORECASE):
        return True
    inner_match = re.search(r"\((.*)\)", line)
    if not inner_match:
        return False
    args_part = inner_match.group(1)
    without_plain_strings = re.sub(r"(?<!f)([\"'])(?:(?=(\\?))\2.)*?\1", "", args_part)
    return bool(re.search(r"(?i)\b" + _SECRET_VAR_TOKEN + r"\b", without_plain_strings))
