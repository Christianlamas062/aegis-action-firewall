"""Agensi.io commercial packager with AST and anti-credential-leak audit for `aegis-action-firewall`."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys
import zipfile

FORBIDDEN_CALLS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "os.system", "os.popen", "__import__"}
)
FORBIDDEN_MODULES: frozenset[str] = frozenset({"subprocess", "pickle"})

ROOT_DELIVERABLES: frozenset[str] = frozenset(
    {
        "LICENSE",
        "README.md",
        "SKILL.md",
        "mcp_config.example.json",
        "pyproject.toml",
        ".env.example",
        ".gitignore",
    }
)
ALLOWED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        ".secrets/vault.example.json",
        "config/policies.yaml",
    }
)
DELIVERABLE_DIRS: tuple[str, ...] = ("src", "tests", "scripts", "docs")
EXCLUDED_RELATIVE_PATHS: frozenset[str] = frozenset({"scripts/build_agensi_zip.py"})

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".agent",
        ".secrets",
        "data",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "dist",
        "build",
    }
)
EXCLUDED_FILES: frozenset[str] = frozenset({".env", ".DS_Store", "MARKETPLACE.md", "vault.json"})
EXCLUDED_SUFFIXES: tuple[str, ...] = (
    ".pyc",
    ".pyo",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".jsonl",
    ".enc",
)

_REAL_SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("GOOGLE_OAUTH_ACCESS", r"\bya29\.[A-Za-z0-9\-._~+/=]{12,}"),
    ("GOOGLE_OAUTH_REFRESH", r"\b1//[A-Za-z0-9\-._~+/=]{12,}"),
    ("GOOGLE_CLIENT_SECRET", r"\bGOCSPX-[A-Za-z0-9\-._]{10,}"),
    ("PEM_PRIVATE_KEY_BODY", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}"),
)


def run_ast_security_audit(project_root: Path) -> list[str]:
    """Scan all `.py` files under src, tests, and scripts for restricted AST nodes."""
    hits: list[str] = []
    for folder_name in DELIVERABLE_DIRS:
        folder = project_root / folder_name
        if not folder.exists():
            continue
        for py_file in sorted(folder.rglob("*.py")):
            if any(part in EXCLUDED_DIRS or part.endswith(".egg-info") for part in py_file.parts):
                continue
            rel = py_file.relative_to(project_root).as_posix()
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        if root_mod in FORBIDDEN_MODULES:
                            hits.append(f"{rel}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    root_mod = (node.module or "").split(".")[0]
                    if root_mod in FORBIDDEN_MODULES:
                        hits.append(f"{rel}:{node.lineno}: from {node.module}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                        hits.append(f"{rel}:{node.lineno}: {node.func.id}()")
                    elif isinstance(node.func, ast.Attribute) and isinstance(
                        node.func.value, ast.Name
                    ):
                        full = f"{node.func.value.id}.{node.func.attr}"
                        if full in FORBIDDEN_CALLS or node.func.value.id in FORBIDDEN_MODULES:
                            hits.append(f"{rel}:{node.lineno}: {full}()")
    return hits


def run_credential_leak_audit(project_root: Path, files: list[Path]) -> list[str]:
    """Verify no excluded secret paths or live credential literals are included in the bundle."""
    leaks: list[str] = []
    for rel in files:
        posix = rel.as_posix()
        if posix.startswith(".secrets/") and posix != ".secrets/vault.example.json":
            leaks.append(f"Forbidden secret file staged for archive: {posix}")
            continue
        if rel.name == ".env" or rel.suffix.lower() in EXCLUDED_SUFFIXES:
            leaks.append(f"Forbidden environment/database artifact staged: {posix}")
            continue

        # Scan runtime/source/config/docs files (skip intentional regex test fixture strings in tests/)
        if posix.startswith("tests/"):
            continue
        full_path = project_root / rel
        try:
            text = full_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for rule_name, pattern in _REAL_SECRET_PATTERNS:
            if re.search(pattern, text):
                leaks.append(f"{posix}: matched {rule_name}")
    return leaks


def run_local_path_audit(project_root: Path, files: list[Path]) -> list[str]:
    """Ensure buyer-facing docs and config templates contain zero machine-specific absolute paths."""
    local_hits: list[str] = []
    targets = {"README.md", "SKILL.md", "mcp_config.example.json"}
    path_pattern = r"(?:(?<![A-Za-z])[A-Za-z]:[\\/](?!/)|/(?:Users|home)/)"
    for rel in files:
        posix = rel.as_posix()
        if posix not in targets:
            continue
        text = (project_root / rel).read_text(encoding="utf-8")
        for idx, line in enumerate(text.splitlines(), 1):
            if re.search(path_pattern, line):
                local_hits.append(f"{posix}:{idx}: {line.strip()[:120]}")
    return local_hits


def _should_exclude(rel_path: Path) -> bool:
    posix = rel_path.as_posix()
    if posix in ALLOWED_EXACT_PATHS:
        return False
    if posix in EXCLUDED_RELATIVE_PATHS:
        return True
    if rel_path.name in EXCLUDED_FILES:
        return True
    for part in rel_path.parts:
        if part in EXCLUDED_DIRS or part.endswith(".egg-info"):
            return True
    if rel_path.suffix.lower() in EXCLUDED_SUFFIXES or rel_path.name.endswith((".db-wal", ".db-shm")):
        return True
    return False


def build_agensi_bundle() -> Path:
    """Audit AST & credentials, then package clean deliverables into Agensi ZIP archive."""
    project_root = Path(__file__).resolve().parents[1]
    ast_hits = run_ast_security_audit(project_root)
    print(f"AST_RESTRICTED_HITS: {ast_hits}")
    if ast_hits:
        sys.exit(1)

    included_files: list[Path] = []
    for root_name in sorted(ROOT_DELIVERABLES | ALLOWED_EXACT_PATHS):
        candidate = project_root / root_name
        if candidate.is_file():
            included_files.append(candidate.relative_to(project_root))

    for dir_name in DELIVERABLE_DIRS:
        sub = project_root / dir_name
        if not sub.exists():
            continue
        for candidate in sorted(sub.rglob("*")):
            if not candidate.is_file():
                continue
            rel = candidate.relative_to(project_root)
            if _should_exclude(rel):
                continue
            included_files.append(rel)

    included_files = sorted(set(included_files), key=lambda p: p.as_posix())
    cred_leaks = run_credential_leak_audit(project_root, included_files)
    print(f"CREDENTIAL_LEAK_HITS: {cred_leaks}")
    if cred_leaks:
        sys.exit(1)

    local_path_hits = run_local_path_audit(project_root, included_files)
    print(f"LOCAL_PATH_HITS: {local_path_hits}")
    if local_path_hits:
        sys.exit(1)

    dist_dir = project_root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dist_dir / "aegis-action-firewall-v0.1.0-agensi.zip"

    with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in included_files:
            zf.write(project_root / rel, arcname=rel.as_posix())

    size_bytes = archive_path.stat().st_size
    size_kb = size_bytes / 1024.0
    print(
        f"Created Agensi bundle: {archive_path.relative_to(project_root).as_posix()} "
        f"({len(included_files)} files, {size_bytes} bytes / {size_kb:.2f} KB)"
    )
    print("Included files:")
    for rel in included_files:
        print(f"  - {rel.as_posix()}")
    return archive_path


if __name__ == "__main__":
    build_agensi_bundle()
