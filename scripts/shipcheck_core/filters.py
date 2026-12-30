"""Anti-false-positive filters: skip lists, .shipcheckignore, inline ignores, comments, placeholders."""

from __future__ import annotations

import ast
import fnmatch
import math
import re
from pathlib import Path
from typing import List, Optional, Sequence


DEFAULT_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "venv",
    ".venv",
    "virtualenv",
    "dist",
    "build",
    "__pycache__",
    ".next",
    ".nuxt",
    "vendor",
    "target",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
    "coverage",
    ".cache",
    "bower_components",
}

SKIP_MINIFIED_SUFFIXES = (
    ".min.js",
    ".min.css",
    ".bundle.js",
    ".chunk.js",
    ".js.map",
    ".css.map",
)

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".tiff",
    ".tif",
    ".mp3",
    ".mp4",
    ".mov",
    ".avi",
    ".mkv",
    ".wav",
    ".flac",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".class",
    ".jar",
    ".war",
    ".ear",
    ".pyc",
    ".pyo",
    ".pyd",
    ".o",
    ".a",
    ".lib",
    ".wasm",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".mdb",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".ds_store",
}

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_LINE_LENGTH_COMPLEX_SCAN = 4096

# Avoid greedily consuming '-->' or '*/' closing delimiters in inline ignore rules
_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//|/\*|<!--)\s*shipcheck-ignore(?:\s*:\s*((?:(?!-->|\*/)[A-Za-z0-9_,\-\s])+))?",
    re.IGNORECASE,
)
_NEXT_LINE_IGNORE_RE = re.compile(
    r"^\s*(?:#|//|/\*|<!--)\s*shipcheck-ignore-next-line(?:\s*:\s*((?:(?!-->|\*/)[A-Za-z0-9_,\-\s])+))?",
    re.IGNORECASE,
)

_PLACEHOLDER_SUBSTRINGS = (
    "your_api_key",
    "your-api-key",
    "your_key",
    "your-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "your_password",
    "your-password",
    "api_key_here",
    "secret_here",
    "token_here",
    "password_here",
    "insert_key",
    "insert_secret",
    "insert_token",
    "insert_your",
    "put_your",
    "enter_your",
    "paste_your",
    "replace_with",
    "replace_me",
    "replace-me",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "example",
    "sample",
    "dummy",
    "fake_",
    "fake-",
    "_fake",
    "-fake",
    "mock_",
    "mock-",
    "_mock",
    "redacted",
    "todo",
    "fixme",
    "xxxx",
    "yyyy",
    "zzzz",
    "not_a_real",
    "not-a-real",
    "test_only",
    "test-only",
    "my_secret_key",
    "my-secret-key",
    "foobar",
    "loremipsum",
)

_EXACT_PLACEHOLDERS = {
    "fake",
    "mock",
    "dummy",
    "test",
    "testing",
    "example",
    "sample",
    "changeme",
    "placeholder",
    "none",
    "null",
    "undefined",
    "true",
    "false",
    "empty",
    "unset",
    "secret",
    "password",
    "your_api_key",
    "your_api_key_here",
    "your_password",
    "your_token",
    "your_secret",
    "redacted",
    "<redacted>",
    "[redacted]",
}

_TEMPLATE_VALUE_RE = re.compile(
    r"(^\$\{.+\}$|^\{\{.+\}\}$|^<[^>]+>$|^\[[^\]]+\]$|^%[sd]$|^\{[A-Za-z0-9_.\-]+\}$|^\$[A-Z_][A-Z0-9_]*$)"
)
_REPEATED_RUN_RE = re.compile(r"(.)\1{5,}")
_SEQUENTIAL_DUMMY_RE = re.compile(r"(?:01234567|12345678|abcdefg|qwertyui)", re.IGNORECASE)


def is_minified_artifact(filename: str) -> bool:
    low = filename.lower()
    return any(low.endswith(sfx) for sfx in SKIP_MINIFIED_SUFFIXES)


def load_ignore_patterns(root: Path) -> List[str]:
    """Load glob ignore rules from <root>/.shipcheckignore if present."""
    ignore_file = root / ".shipcheckignore"
    if not ignore_file.is_file():
        return []
    patterns: List[str] = []
    try:
        raw = ignore_file.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        patterns.append(stripped.replace("\\", "/"))
    return patterns


def _expand_double_star_variants(pattern: str) -> List[str]:
    """Expand '/**/' and leading '**/' so zero-directory-depth matches work with fnmatch."""
    variants = [pattern]
    queue = [pattern]
    seen = {pattern}
    while queue:
        cur = queue.pop(0)
        candidates: List[str] = []
        if "/**/" in cur:
            candidates.append(cur.replace("/**/", "/", 1))
        if cur.startswith("**/"):
            candidates.append(cur[3:])
        for cand in candidates:
            if cand and cand not in seen:
                seen.add(cand)
                variants.append(cand)
                queue.append(cand)
    return variants


def is_ignored_path(rel_posix_path: str, patterns: Sequence[str], is_dir: bool = False) -> bool:
    """Check whether a relative POSIX path matches any .shipcheckignore glob."""
    if not patterns:
        return False
    norm = rel_posix_path.strip("/")
    parts = norm.split("/") if norm else []
    basename = parts[-1] if parts else ""

    for raw_pattern in patterns:
        pat = raw_pattern.strip()
        if not pat:
            continue
        dir_only = pat.endswith("/")
        clean_pat = pat.rstrip("/")
        if dir_only:
            if is_dir and (fnmatch.fnmatch(norm, clean_pat) or fnmatch.fnmatch(basename, clean_pat)):
                return True
            if norm.startswith(clean_pat + "/") or ("/" + clean_pat + "/") in ("/" + norm):
                return True
            for idx in range(len(parts)):
                prefix = "/".join(parts[: idx + 1])
                if fnmatch.fnmatch(prefix, clean_pat) or fnmatch.fnmatch(parts[idx], clean_pat):
                    if is_dir or idx < len(parts) - 1:
                        return True
            continue

        for variant in _expand_double_star_variants(clean_pat):
            if fnmatch.fnmatch(norm, variant) or fnmatch.fnmatch(basename, variant):
                return True
            if "/" not in variant and any(fnmatch.fnmatch(p, variant) for p in parts):
                return True
            if variant.endswith("/**"):
                base_prefix = variant[:-3]
                if norm == base_prefix or norm.startswith(base_prefix + "/"):
                    return True
    return False


def has_inline_ignore(
    lines: Sequence[str],
    line_index_zero: int,
    rule_id: Optional[str] = None,
) -> bool:
    """Return True if current line or preceding comment line has shipcheck-ignore."""
    if 0 <= line_index_zero < len(lines):
        m = _INLINE_IGNORE_RE.search(lines[line_index_zero])
        if m and _ignore_rule_matches(m.group(1), rule_id):
            return True
    if line_index_zero > 0 and line_index_zero - 1 < len(lines):
        prev = lines[line_index_zero - 1]
        m_prev = _NEXT_LINE_IGNORE_RE.search(prev)
        if m_prev and _ignore_rule_matches(m_prev.group(1), rule_id):
            return True
    return False


def _ignore_rule_matches(scope_text: Optional[str], rule_id: Optional[str]) -> bool:
    if not scope_text or not scope_text.strip() or not rule_id:
        return True
    scoped = [
        item.strip().rstrip("-").upper()
        for item in re.split(r"[,\s]+", scope_text.strip())
        if item.strip().rstrip("-")
    ]
    if not scoped:
        return True
    return rule_id.upper() in scoped


def build_non_code_line_mask(lines: Sequence[str], ext: str) -> List[bool]:
    """Return a boolean mask where True means the line is purely a comment or docstring.

    Prevents false positives in Python docstrings, JS/TS/Go/PHP /* ... */ blocks,
    and HTML <!-- ... --> comment blocks without suppressing active code lines.
    """
    n = len(lines)
    mask = [False] * n
    ext_low = ext.lower()

    if ext_low == ".py":
        source = "\n".join(lines)
        parsed_ok = False
        try:
            tree = ast.parse(source)
            parsed_ok = True
            for node in ast.walk(tree):
                # Standalone string expressions (module/class/func docstrings & comment-like triple strings)
                if (
                    isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    start = max(1, getattr(node, "lineno", 1))
                    end = getattr(node, "end_lineno", start) or start
                    for ln in range(start - 1, min(n, end)):
                        mask[ln] = True
        except SyntaxError:
            parsed_ok = False

        in_triple: Optional[str] = None
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                mask[idx] = True
                continue
            if not parsed_ok:
                # Fallback triple-quote docstring state machine for invalid Python snippets
                if in_triple is not None:
                    mask[idx] = True
                    if in_triple in stripped:
                        in_triple = None
                elif stripped.startswith('"""') or stripped.startswith("'''"):
                    delim = stripped[:3]
                    mask[idx] = True
                    if stripped.count(delim) == 1:
                        in_triple = delim
        return mask

    if ext_low in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".php", ".css", ".java", ".c", ".cpp"):
        in_block = False
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                mask[idx] = True
                continue
            if in_block:
                mask[idx] = True
                if "*/" in stripped:
                    after = stripped.split("*/", 1)[1].strip()
                    in_block = False
                    if after and not after.startswith(("//", "/*")):
                        mask[idx] = False
                        if _opens_unclosed_block_comment(after):
                            in_block = True
                continue
            if stripped.startswith("//") or (ext_low == ".php" and stripped.startswith("#")):
                mask[idx] = True
                continue
            if stripped.startswith("/*"):
                mask[idx] = True
                if "*/" not in stripped[2:]:
                    in_block = True
                else:
                    after = stripped.split("*/", 1)[1].strip()
                    if after and not after.startswith(("//", "/*")):
                        mask[idx] = False
                        if _opens_unclosed_block_comment(after):
                            in_block = True
                continue
            # Handle trailing block comments opened at end of a code line without being fooled by strings like "https://a.com/*"
            if "/*" in stripped and _opens_unclosed_block_comment(stripped):
                in_block = True
        return mask

    if ext_low in (".html", ".htm", ".vue", ".svelte", ".xml"):
        in_html_comment = False
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                mask[idx] = True
                continue
            if in_html_comment:
                mask[idx] = True
                if "-->" in stripped:
                    after = stripped.split("-->", 1)[1].strip()
                    in_html_comment = False
                    if after and not after.startswith("<!--"):
                        mask[idx] = False
                continue
            if stripped.startswith("<!--"):
                mask[idx] = True
                if "-->" not in stripped[4:]:
                    in_html_comment = True
                else:
                    after = stripped.split("-->", 1)[1].strip()
                    if after and not after.startswith("<!--"):
                        mask[idx] = False
        return mask

    # Shell, YAML, TOML, env, Dockerfile, etc.
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            mask[idx] = True
    return mask


def _opens_unclosed_block_comment(code_line: str) -> bool:
    """Return True if a JS/TS/Go/PHP line opens '/*' outside quotes without closing '*/'."""
    in_quote: Optional[str] = None
    in_comment = False
    i = 0
    n = len(code_line)
    while i < n:
        ch = code_line[i]
        nxt = code_line[i + 1] if i + 1 < n else ""
        if in_comment:
            if ch == "*" and nxt == "/":
                in_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "/" and nxt == "/":
            return False
        if ch == "/" and nxt == "*":
            in_comment = True
            i += 2
            continue
        i += 1
    return in_comment


def is_placeholder_value(value: str, context_line: str = "") -> bool:
    """Heuristically identify dummy, template, or example secret values."""
    if not value:
        return True
    cleaned = value.strip().strip("\"'`")
    if not cleaned:
        return True

    low = cleaned.lower()
    if low in _EXACT_PLACEHOLDERS:
        return True

    if _TEMPLATE_VALUE_RE.match(cleaned):
        return True

    for marker in _PLACEHOLDER_SUBSTRINGS:
        if marker in low:
            return True

    if _REPEATED_RUN_RE.search(cleaned):
        return True

    if len(cleaned) >= 12 and _SEQUENTIAL_DUMMY_RE.search(cleaned) and len(set(low)) <= 10:
        return True

    if len(cleaned) >= 6 and len(set(cleaned)) <= 2:
        return True

    ctx_low = context_line.lower()
    if any(
        hint in ctx_low
        for hint in (
            "os.getenv(",
            "os.environ.get(",
            "os.environ[",
            "process.env.",
            "process.env[",
            "env.get(",
            "getenv(",
        )
    ):
        if low in ("", "none", "null", "default", "dev", "local"):
            return True

    return False


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def count_char_classes(text: str) -> int:
    """Return number of distinct character classes (lower, upper, digit, symbol)."""
    classes = 0
    if any("a" <= c <= "z" for c in text):
        classes += 1
    if any("A" <= c <= "Z" for c in text):
        classes += 1
    if any("0" <= c <= "9" for c in text):
        classes += 1
    if any(not c.isalnum() for c in text):
        classes += 1
    return classes


def is_env_example_file(rel_posix_path: str) -> bool:
    """Return True if path is a template/example env file (safe to commit)."""
    name = rel_posix_path.rsplit("/", 1)[-1].lower()
    return any(
        name.endswith(suffix)
        for suffix in (".example", ".sample", ".template", ".dist", ".defaults")
    )
