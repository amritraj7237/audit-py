"""Shared pieces: the Finding type and reading the files of a project."""
import ast
import os
from dataclasses import dataclass
from pathlib import Path

SKIPPED_FOLDERS = {".git", ".venv", "venv", "node_modules", "site-packages", "__pycache__", ".tox", "build", "dist"}


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    problem: str
    fix: str
    ids: tuple = ()  # vulnerability ids


def files(root):
    """Every file of the project in a stable order, without installed packages."""
    found = []
    for folder, subfolders, names in os.walk(root):
        subfolders[:] = [s for s in subfolders if s not in SKIPPED_FOLDERS]
        found += [Path(folder, name) for name in names]
    return sorted(found)


def relative(path, root):
    return path.relative_to(root).as_posix()


def read(path):
    return path.read_text(encoding="utf-8-sig", errors="replace")


def parse(text):
    """The syntax tree, or None when the code cannot be parsed."""
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError):
        return None


def last_name(node):
    """The rightmost name of an expression: login_required for auth.login_required()."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""
