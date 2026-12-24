#!/usr/bin/env python3
"""Ephemeral isolated OpenCode CLI runner shared across Sub2API Ops modules."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .io_utils import load_ops_env

DEFAULT_OPENCODE_BIN = Path("/root/.opencode/bin/opencode")


def extract_opencode_text(raw_stdout: str) -> str:
    chunks: list[str] = []
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict):
            part = ev.get("part") if isinstance(ev.get("part"), dict) else None
            if ev.get("type") == "text" and part and isinstance(part.get("text"), str):
                chunks.append(part["text"])
            elif isinstance(ev.get("text"), str):
                chunks.append(ev["text"])
    return "\n".join(chunks).strip()


def run_opencode(
    prompt: str,
    runner_dir: Path,
    model: str = "sub2api-local/gpt-6.1-terra",
    fallback_model: str | None = "opencode/hy4-flash-free",
    timeout_sec: int = 75,
    env_vars: dict[str, str] | None = None,
) -> tuple[str, str]:
    opencode_bin = Path(os.environ.get("OPENCODE_BIN", str(DEFAULT_OPENCODE_BIN)))
    if not opencode_bin.is_file():
        raise FileNotFoundError(f"opencode binary missing: {opencode_bin}")

    env = os.environ.copy()
    env.update(env_vars if env_vars is not None else load_ops_env())
    env["PATH"] = f"/root/.opencode/bin:{env.get('PATH', '')}"
    env.setdefault("XDG_CACHE_HOME", "/root/.cache")
    env.setdefault("XDG_CONFIG_HOME", "/root/.config")

    models = [model] + ([fallback_model] if fallback_model else [])
    last_err = ""
    for m in models:
        tmp_data = Path(tempfile.mkdtemp(prefix="opencode-ops-", dir="/tmp"))
        try:
            env["XDG_DATA_HOME"] = str(tmp_data)
            cmd = [str(opencode_bin), "run", "--format", "json", "--pure", "--dir", str(runner_dir), "-m", m]
            if "free" in m:
                cmd.extend(["--variant", "minimal"])
            cmd.append(prompt)
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_sec, env=env)
            if proc.returncode == 0:
                text = extract_opencode_text(proc.stdout)
                if text:
                    return m, text
                last_err = f"{m}:empty_text"
            else:
                last_err = f"{m}:rc={proc.returncode}:{(proc.stderr or proc.stdout)[:160]}"
        except Exception as exc:
            last_err = f"{m}:{type(exc).__name__}:{str(exc)[:120]}"
        finally:
            shutil.rmtree(tmp_data, ignore_errors=True)

    raise RuntimeError(f"opencode_all_failed:{last_err}")
