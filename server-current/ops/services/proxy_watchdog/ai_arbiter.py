#!/usr/bin/env python3
"""Fresh-context single-turn OpenCode AI arbiter (ephemeral XDG_DATA_HOME per call)."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from common_ops import load_env_file

RUNNER_DIR = Path(__file__).resolve().parent / "opencode-runner"
ENV_PATH = Path(os.environ.get("SUB2API_OPS_ENV", "/etc/sub2api-ops/secrets.env"))
if not ENV_PATH.is_file():
    ENV_PATH = Path("/opt/sub2api-check/.env")


def _extract_opencode_text(raw_stdout: str) -> str:
    texts: list[str] = []
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(ev, dict):
            part = ev.get("part") if isinstance(ev.get("part"), dict) else None
            if ev.get("type") == "text" and part and isinstance(part.get("text"), str):
                texts.append(part["text"])
            elif isinstance(ev.get("text"), str):
                texts.append(ev["text"])
    return "\n".join(texts).strip()


def _parse_verdict_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if m:
        cleaned = m.group(1)
    else:
        m2 = re.search(r"(\{.*\})", cleaned, re.DOTALL)
        if m2:
            cleaned = m2.group(1)
    data = json.loads(cleaned)
    decision = str(data.get("decision") or "").upper()
    if decision not in {"APPROVE_ALL", "APPROVE_SUBSET", "HOLD"}:
        raise ValueError(f"invalid_ai_decision:{decision}")
    approved = data.get("approved_target_proxy_ids")
    if approved is None:
        approved = []
    if not isinstance(approved, list):
        raise ValueError("approved_target_proxy_ids_not_list")
    approved_ints = [int(x) for x in approved if isinstance(x, (int, float, str)) and str(x).isdigit()]
    reason = str(data.get("reason_zh") or "AI 已完成裁决").strip()[:160]
    return {
        "decision": decision,
        "approved_target_proxy_ids": approved_ints,
        "reason_zh": reason,
    }


def arbitrate(context_payload: dict[str, Any], model: str = "sub2api-local/gpt-6.1-terra", timeout_sec: int = 60) -> dict[str, Any]:
    env_vars = load_env_file(ENV_PATH)
    env = os.environ.copy()
    env.update(env_vars)
    env["PATH"] = f"/root/.opencode/bin:{env.get('PATH', '')}"
    env.setdefault("XDG_CACHE_HOME", "/root/.cache")
    env.setdefault("XDG_CONFIG_HOME", "/root/.config")

    prompt = (
        "请作为 Sub2API 代理掉线故障裁决官，在全新独立上下文中审查以下实测故障证据、候选健康代理及确定性负载均衡预案，"
        "严格按照系统指令只输出 JSON 裁决结果：\n\n"
        + json.dumps(context_payload, ensure_ascii=False, indent=2)
    )

    tmp_data_dir = Path(tempfile.mkdtemp(prefix="opencode-wd-arb-", dir="/tmp"))
    try:
        env["XDG_DATA_HOME"] = str(tmp_data_dir)
        cmd = [
            "/root/.opencode/bin/opencode",
            "run",
            "--format",
            "json",
            "--pure",
            "--dir",
            str(RUNNER_DIR),
            "-m",
            model,
            prompt,
        ]
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"opencode_rc_{proc.returncode}:{(proc.stderr or proc.stdout)[:240]}")
        text = _extract_opencode_text(proc.stdout)
        if not text:
            raise RuntimeError("opencode_empty_text_output")
        verdict = _parse_verdict_json(text)
        verdict["model"] = model
        verdict["fresh_context"] = True
        return verdict
    finally:
        shutil.rmtree(tmp_data_dir, ignore_errors=True)
