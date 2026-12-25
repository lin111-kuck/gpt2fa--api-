#!/usr/bin/env python3
"""Git-backed sanitized change ledger + restricted (0600) snapshot storage."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .io_utils import append_jsonl, sanitize_dict, save_json_atomic

CST = timezone(timedelta(hours=8))
DEFAULT_LEDGER_DIR = Path(os.environ.get("SUB2API_OPS_LEDGER_DIR", "/var/lib/sub2api-ops-ledger"))
DEFAULT_BACKUP_DIR = Path(os.environ.get("SUB2API_OPS_BACKUP_DIR", "/var/lib/sub2api-ops-backups"))


def _git(ledger_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(ledger_dir), *args],
        capture_output=True,
        text=True,
        timeout=15,
    )


def ensure_ledger_repo(ledger_dir: Path) -> None:
    ledger_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ledger_dir, 0o700)
    if not (ledger_dir / ".git").is_dir():
        subprocess.run(["git", "init", str(ledger_dir)], capture_output=True, text=True, check=True, timeout=15)
        _git(ledger_dir, "config", "user.name", "Sub2API Ops Ledger")
        _git(ledger_dir, "config", "user.email", "sub2api-ops@localhost")
        gi = ledger_dir / ".gitignore"
        gi.write_text("*backup*.json\n*.key\n*.env\n", encoding="utf-8")
        os.chmod(gi, 0o600)
        _git(ledger_dir, "add", ".gitignore")
        _git(ledger_dir, "commit", "-m", "chore: initialize sub2api-ops ledger")


def record_change(
    actor: str,
    action: str,
    summary_zh: str,
    items: list[dict[str, Any]],
    backup_data: dict[str, Any] | None = None,
    ledger_dir: Path | None = None,
    backup_dir: Path | None = None,
) -> dict[str, str]:
    """Record a sanitized mutation commit in Git ledger and save optional sensitive backup in 0600 vault."""
    ldir = ledger_dir or DEFAULT_LEDGER_DIR
    bdir = backup_dir or DEFAULT_BACKUP_DIR
    now = datetime.now(CST)
    digest = hashlib.sha256(
        json.dumps({"actor": actor, "action": action, "items": sanitize_dict(items), "ts": now.isoformat()}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:8]
    safe_actor = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in actor)
    change_id = f"{now:%Y%m%d-%H%M%S}-{safe_actor}-{digest}"

    backup_file_str = ""
    if backup_data is not None:
        vault = bdir / change_id
        vault.mkdir(parents=True, exist_ok=True)
        os.chmod(vault, 0o700)
        bpath = vault / "backup.json"
        save_json_atomic(bpath, backup_data, mode=0o600)
        backup_file_str = str(bpath)

    ensure_ledger_repo(ldir)
    month_dir = ldir / "changes" / f"{now:%Y-%m}"
    month_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(month_dir, 0o700)

    manifest = {
        "change_id": change_id,
        "timestamp_cst": now.isoformat(),
        "actor": actor,
        "action": action,
        "summary_zh": str(summary_zh)[:200],
        "item_count": len(items),
        "backup_file": backup_file_str,
        "items": sanitize_dict(items),
    }
    mpath = month_dir / f"{change_id}.json"
    save_json_atomic(mpath, manifest, mode=0o600)

    history_row = {
        "change_id": change_id,
        "timestamp_cst": manifest["timestamp_cst"],
        "actor": actor,
        "action": action,
        "summary_zh": manifest["summary_zh"],
        "item_count": len(items),
        "manifest_rel": str(mpath.relative_to(ldir)).replace("\\", "/"),
        "backup_file": backup_file_str,
    }
    append_jsonl(ldir / "HISTORY.jsonl", history_row, mode=0o600)

    rel_manifest = str(mpath.relative_to(ldir)).replace("\\", "/")
    _git(ldir, "add", rel_manifest, "HISTORY.jsonl")
    commit_msg = f"[{actor}] {action}: {manifest['summary_zh']} ({change_id})"
    c_proc = _git(ldir, "commit", "-m", commit_msg)
    sha = ""
    if c_proc.returncode == 0:
        rev = _git(ldir, "rev-parse", "--short", "HEAD")
        if rev.returncode == 0:
            sha = rev.stdout.strip()

    return {
        "change_id": change_id,
        "commit_sha": sha,
        "manifest_path": str(mpath),
        "backup_path": backup_file_str,
    }


def list_changes(limit: int = 20, ledger_dir: Path | None = None) -> list[dict[str, Any]]:
    ldir = ledger_dir or DEFAULT_LEDGER_DIR
    hpath = ldir / "HISTORY.jsonl"
    if not hpath.is_file():
        return []
    rows = []
    for line in hpath.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return list(reversed(rows[-max(1, limit) :]))


def show_change(change_id: str, ledger_dir: Path | None = None) -> dict[str, Any]:
    ldir = ledger_dir or DEFAULT_LEDGER_DIR
    matches = list((ldir / "changes").glob(f"*/{change_id}.json"))
    if not matches:
        raise FileNotFoundError(f"change_id not found: {change_id}")
    return json.loads(matches[0].read_text(encoding="utf-8"))
