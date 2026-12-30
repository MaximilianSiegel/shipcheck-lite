"""Cross-platform repository walker with UTF-8 BOM, UTF-16, and Python 3.8+ I/O helpers."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Set, Tuple

from shipcheck_core.filters import (
    BINARY_EXTENSIONS,
    DEFAULT_SKIP_DIRS,
    MAX_TEXT_FILE_BYTES,
    is_ignored_path,
    is_minified_artifact,
    load_ignore_patterns,
)
from shipcheck_core.models import FileInfo


_UTF16_HEURISTIC_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".yml", ".yaml",
    ".toml", ".ini", ".conf", ".cfg", ".env", ".txt", ".md", ".sh", ".bash",
    ".go", ".php", ".html", ".htm", ".vue", ".svelte", ".xml", ".sql", ".ps1",
}


def write_utf8_lf(path: Path, content: str) -> None:
    """Write UTF-8 (no BOM) text with LF newlines, 100% compatible with Python 3.8+."""
    if path.exists() and path.is_dir():
        raise IsADirectoryError(f"Output path is an existing directory, not a file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _guess_bomless_utf16(chunk: bytes) -> Optional[str]:
    """Heuristically detect BOM-less UTF-16LE/UTF-16BE ASCII-heavy source text."""
    usable = len(chunk) - (len(chunk) % 2)
    if usable < 6:
        return None
    pairs = usable // 2
    even_zeros = sum(1 for i in range(0, usable, 2) if chunk[i] == 0)
    odd_zeros = sum(1 for i in range(1, usable, 2) if chunk[i] == 0)
    if (odd_zeros / pairs) >= 0.70 and (even_zeros / pairs) <= 0.10:
        return "utf-16-le"
    if (even_zeros / pairs) >= 0.70 and (odd_zeros / pairs) <= 0.10:
        return "utf-16-be"
    return None


def _detect_encoding_and_binary(path: Path) -> Tuple[bool, str]:
    """Return (is_binary, encoding). Recognizes UTF-16 (with or without BOM) before NUL check."""
    ext = path.suffix.lower()
    name_low = path.name.lower()
    if ext in BINARY_EXTENSIONS or name_low in BINARY_EXTENSIONS:
        return True, "utf-8-sig"
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True, "utf-8-sig"

    if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False, "utf-16"
    if b"\x00" in chunk:
        if ext in _UTF16_HEURISTIC_EXTS or name_low == "dockerfile" or name_low.startswith(".env"):
            guessed = _guess_bomless_utf16(chunk)
            if guessed:
                return False, guessed
        return True, "utf-8-sig"
    return False, "utf-8-sig"


def collect_files(target_root: Path) -> Tuple[List[FileInfo], int, List[str]]:
    """Walk target_root and return (collected_files, skipped_count, detected_stacks)."""
    root = target_root.resolve()
    ignore_patterns = load_ignore_patterns(root)

    if root.is_file():
        files: List[FileInfo] = []
        info, skipped = _inspect_single_file(root, root.parent)
        if info is not None:
            files.append(info)
        return files, skipped, detect_stacks(files)

    collected: List[FileInfo] = []
    skipped_count = 0

    for dirpath, dirnames, filenames in os.walk(str(root), topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            if dname in DEFAULT_SKIP_DIRS:
                skipped_count += 1
                continue
            full_d = current_dir / dname
            rel_d = full_d.relative_to(root).as_posix()
            if is_ignored_path(rel_d, ignore_patterns, is_dir=True):
                skipped_count += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_f = current_dir / fname
            if full_f.is_symlink():
                skipped_count += 1
                continue
            if is_minified_artifact(fname):
                skipped_count += 1
                continue
            rel_f = full_f.relative_to(root).as_posix()
            if is_ignored_path(rel_f, ignore_patterns, is_dir=False):
                skipped_count += 1
                continue
            info, was_skipped = _inspect_single_file(full_f, root)
            if info is not None:
                collected.append(info)
            skipped_count += was_skipped

    return collected, skipped_count, detect_stacks(collected)


def _inspect_single_file(full_f: Path, root: Path) -> Tuple[Optional[FileInfo], int]:
    try:
        stat = full_f.stat()
    except OSError:
        return None, 1

    rel_f = full_f.relative_to(root).as_posix()
    size_bytes = stat.st_size
    too_large = size_bytes > MAX_TEXT_FILE_BYTES

    if too_large:
        is_bin = full_f.suffix.lower() in BINARY_EXTENSIONS
        enc = "utf-8-sig"
    else:
        is_bin, enc = _detect_encoding_and_binary(full_f)

    content: Optional[str] = None
    lines: List[str] = []
    skipped_text = 0

    if not is_bin and not too_large:
        try:
            content = full_f.read_text(encoding=enc, errors="replace")
            if content.startswith("\ufeff"):
                content = content.lstrip("\ufeff")
            lines = content.splitlines()
        except OSError:
            skipped_text = 1
    else:
        skipped_text = 1

    return (
        FileInfo(
            abs_path=full_f,
            rel_path=rel_f,
            size_bytes=size_bytes,
            is_binary=is_bin,
            too_large_for_text=too_large,
            content=content,
            lines=lines,
        ),
        skipped_text,
    )


def detect_stacks(files: List[FileInfo]) -> List[str]:
    """Detect technology stacks present in the repository (used for tailored templates)."""
    stacks: Set[str] = set()
    for f in files:
        name = f.abs_path.name.lower()
        ext = f.abs_path.suffix.lower()
        if ext == ".py" or name in ("requirements.txt", "pyproject.toml", "setup.py", "pipfile"):
            stacks.add("python")
        if ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs") or name == "package.json":
            stacks.add("node")
        if ext == ".go" or name == "go.mod":
            stacks.add("go")
        if ext == ".rs" or name == "cargo.toml":
            stacks.add("rust")
        if ext == ".php" or name == "composer.json":
            stacks.add("php")
        if name.startswith("dockerfile") or "docker-compose" in name or name in ("compose.yml", "compose.yaml"):
            stacks.add("docker")
    return sorted(stacks)
