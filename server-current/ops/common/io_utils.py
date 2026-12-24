#!/usr/bin/env python3
"""Shared config, atomic JSON I/O, JSONL append, and secret redaction helpers."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

REDACT_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{8,}|x-api-key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._-]+|refresh_token[\"']?\s*[:=]\s*[\"']?[^\"'\s,}]+)",
    re.IGNORECASE,
)

SENSITIVE_KEY_TOKENS = (
    "password",
    "secret",
    "token",
    "ciphertext",
    "credential",
    "api_key",
    "apikey",
    "otp_url",
    "totp",
)


def load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def load_ops_env() -> dict[str, str]:
    """Load unified /etc/sub2api-ops/secrets.env first, falling back to legacy /opt/sub2api-check/.env."""
    candidates = [
        Path(os.environ.get("SUB2API_OPS_ENV", "/etc/sub2api-ops/secrets.env")),
        Path("/opt/sub2api-check/.env"),
    ]
    merged: dict[str, str] = {}
    for p in reversed(candidates):
        if p.is_file():
            merged.update(load_env_file(p))
    return merged


def load_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def append_jsonl(path: Path, row: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
        f.flush()


def redact_secrets(text: str | None, limit: int = 200) -> str:
    if not text:
        return ""
    cleaned = REDACT_RE.sub("[REDACTED]", re.sub(r"[\r\n\t]+", " ", text).strip())
    if limit > 0 and len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


def sanitize_dict(obj: Any) -> Any:
    """Recursively strip or redact any credential/secret fields before writing to Git ledger."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(tok in kl for tok in SENSITIVE_KEY_TOKENS):
                out[k] = "[REDACTED]"
            else:
                out[k] = sanitize_dict(v)
        return out
    if isinstance(obj, list):
        return [sanitize_dict(x) for x in obj]
    if isinstance(obj, str):
        return redact_secrets(obj, limit=400)
    return obj
