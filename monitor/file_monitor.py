"""File integrity monitor.

Walks every configured ``WATCH_DIR``, hashes eligible files, and compares
against a persisted baseline (``data/baseline.json``). On each scan it
returns three lists: created, modified, deleted.

The baseline is updated automatically after each scan so subsequent runs
detect *new* changes only.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from config import (
    BASELINE_PATH,
    FIM_INCLUDE_EXTENSIONS,
    FIM_MAX_FILE_BYTES,
    WATCH_DIRS,
)


def _hash_file(path: Path) -> str | None:
    try:
        if path.stat().st_size > FIM_MAX_FILE_BYTES:
            return None
    except OSError:
        return None

    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65_536), b""):
                h.update(chunk)
    except (OSError, PermissionError):
        return None
    return h.hexdigest()


def _iter_files(root: Path):
    if not root.exists():
        return
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if FIM_INCLUDE_EXTENSIONS and p.suffix.lower() not in FIM_INCLUDE_EXTENSIONS:
            continue
        yield p


def _load_baseline() -> dict[str, str]:
    if not Path(BASELINE_PATH).exists():
        return {}
    try:
        with open(BASELINE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save_baseline(baseline: dict[str, str]) -> None:
    Path(BASELINE_PATH).parent.mkdir(parents=True, exist_ok=True)
    with open(BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump(baseline, f)


def scan() -> dict[str, list[dict[str, Any]]]:
    """Run one FIM pass. Returns dict with keys created, modified, deleted."""
    baseline = _load_baseline()
    current: dict[str, str] = {}

    for root in WATCH_DIRS:
        for path in _iter_files(Path(root)):
            digest = _hash_file(path)
            if digest is None:
                continue
            current[str(path)] = digest

    created: list[dict[str, Any]] = []
    modified: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []

    for path, digest in current.items():
        if path not in baseline:
            # On first run, baseline is empty — don't flood the alert
            # log treating every existing file as "created". Only mark
            # as created if we already had a baseline.
            if baseline:
                created.append({"path": path, "sha256": digest})
        elif baseline[path] != digest:
            modified.append({
                "path": path,
                "sha256": digest,
                "previous_sha256": baseline[path],
            })

    if baseline:
        for path, digest in baseline.items():
            if path not in current:
                deleted.append({"path": path, "sha256": digest})

    _save_baseline(current)
    return {"created": created, "modified": modified, "deleted": deleted}
