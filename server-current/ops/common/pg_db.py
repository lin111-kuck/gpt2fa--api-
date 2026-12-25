#!/usr/bin/env python3
"""Shared PostgreSQL query and Docker container inspection helpers."""
from __future__ import annotations

import json
import subprocess
from typing import Any


def docker_inspect_env(container: str = "sub2api") -> dict[str, str]:
    out = subprocess.check_output(["docker", "inspect", container], text=True, timeout=10)
    info = json.loads(out)[0]
    return dict(s.split("=", 1) for s in info["Config"]["Env"] if "=" in s)


def pg_query_json(sql: str, readonly: bool = True, timeout_sec: int = 20) -> Any:
    if readonly:
        wrapped = (
            "BEGIN READ ONLY; SET LOCAL statement_timeout='12s';\n"
            f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql.rstrip(';')}) t;\n"
            "COMMIT;\n"
        )
    else:
        wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql.rstrip(';')}) t;\n"
    cmd = [
        "docker",
        "exec",
        "-i",
        "postgres15",
        "sh",
        "-c",
        'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atq',
    ]
    p = subprocess.run(cmd, input=wrapped, capture_output=True, text=True, timeout=timeout_sec)
    if p.returncode != 0:
        raise RuntimeError(f"pg_query_failed:{p.returncode}:{p.stderr.strip()[:160]}")
    raw = p.stdout.strip() or "[]"
    return json.loads(raw)


def pg_exec_sql(statements: str, timeout_sec: int = 20) -> str:
    cmd = [
        "docker",
        "exec",
        "-i",
        "postgres15",
        "sh",
        "-c",
        'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atq',
    ]
    p = subprocess.run(cmd, input=statements, capture_output=True, text=True, timeout=timeout_sec)
    if p.returncode != 0:
        raise RuntimeError(f"pg_exec_failed:{p.returncode}:{p.stderr.strip()[:160]}")
    return p.stdout.strip()
