#!/usr/bin/env python3
"""Shared DB read-only query, Redis in-flight lease read, and Sub2API Admin API client."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def pg_query_json(sql: str) -> Any:
    wrapped = (
        "BEGIN READ ONLY; SET LOCAL statement_timeout='12s';\n"
        f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;\n"
        "COMMIT;\n"
    )
    cmd = [
        "docker",
        "exec",
        "-i",
        "postgres15",
        "sh",
        "-c",
        'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atq',
    ]
    p = subprocess.run(cmd, input=wrapped, capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError(f"pg_query_failed:{p.returncode}:{p.stderr.strip()[:120]}")
    raw = p.stdout.strip() or "[]"
    return json.loads(raw)


def _docker_inspect_env(container: str = "sub2api") -> tuple[dict[str, Any], dict[str, str]]:
    out = subprocess.check_output(["docker", "inspect", container], text=True, timeout=10)
    info = json.loads(out)[0]
    env = dict(s.split("=", 1) for s in info["Config"]["Env"] if "=" in s)
    return info, env


class RedisRO:
    """Read-only RESP2 client checking in-flight account concurrency and wait leases."""

    def __init__(self) -> None:
        _, e = _docker_inspect_env("sub2api")
        host = e.get("REDIS_HOST", "redis7")
        if host in ("redis7", "redis"):
            info, _ = _docker_inspect_env("redis7")
            nets = info["NetworkSettings"]["Networks"]
            host = next(x["IPAddress"] for x in nets.values() if x.get("IPAddress"))
        port = int(e.get("REDIS_PORT", "6379"))
        self.sock = socket.create_connection((host, port), timeout=5)
        self.file = self.sock.makefile("rb")
        if e.get("REDIS_PASSWORD"):
            args = ["AUTH"]
            if e.get("REDIS_USERNAME"):
                args.append(e["REDIS_USERNAME"])
            args.append(e["REDIS_PASSWORD"])
            self.command(*args)
        self.command("SELECT", e.get("REDIS_DB", "0"))

    def _read(self) -> Any:
        line = self.file.readline()
        if not line:
            raise RuntimeError("redis_eof")
        prefix = line[:1]
        value = line[1:-2]
        if prefix == b"+":
            return value.decode("utf-8", errors="replace")
        if prefix == b"-":
            raise RuntimeError(f"redis_err:{value.decode('utf-8', errors='replace')[:80]}")
        if prefix == b":":
            return int(value)
        if prefix == b"$":
            n = int(value)
            if n < 0:
                return None
            res = self.file.read(n)
            self.file.read(2)
            return res.decode("utf-8", errors="replace")
        if prefix == b"*":
            return [self._read() for _ in range(int(value))]
        raise RuntimeError("redis_protocol_error")

    def command(self, *args: Any) -> Any:
        vals = [str(a).encode("utf-8") for a in args]
        msg = (
            f"*{len(vals)}\r\n".encode("ascii")
            + b"".join(f"${len(v)}\r\n".encode("ascii") + v + b"\r\n" for v in vals)
        )
        self.sock.sendall(msg)
        return self._read()

    def close(self) -> None:
        try:
            self.file.close()
        finally:
            self.sock.close()


def active_busy_accounts(account_ids: list[int]) -> dict[int, int]:
    if not account_ids:
        return {}
    client = RedisRO()
    try:
        lua = (
            "local out={} for _,id in ipairs(ARGV) do "
            "local n=redis.call('ZCARD','concurrency:account:'..id)+redis.call('ZCARD','concurrency:live:account:'..id) "
            "local w=tonumber(redis.call('GET','wait:account:'..id) or '0') "
            "if n>0 or w>0 then table.insert(out,id) table.insert(out,n+w) end end return out"
        )
        res = client.command("EVAL_RO", lua, 0, *[str(i) for i in account_ids])
        return {int(res[i]): int(res[i + 1]) for i in range(0, len(res), 2)}
    finally:
        client.close()


class Sub2ApiAdmin:
    """In-memory admin session against local Sub2API HTTP API; zero secret logging."""

    def __init__(self, base: str = "http://127.0.0.1:8080/api/v1") -> None:
        self.base = base.rstrip("/")
        _, env = _docker_inspect_env("sub2api")
        login = self._raw_call(
            "POST",
            "/auth/login",
            {"email": env["ADMIN_EMAIL"], "password": env["ADMIN_PASSWORD"]},
            token=None,
        )
        self.token = login["data"]["access_token"]

    def _raw_call(
        self, method: str, path: str, payload: dict[str, Any] | None = None, token: str | None = "__USE_SELF__"
    ) -> dict[str, Any]:
        headers = {"Connection": "close"}
        tok = self.token if token == "__USE_SELF__" else token
        if tok:
            headers["Authorization"] = "Bearer " + tok
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read(8 * 1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"admin_http_{exc.code}") from None
        if not isinstance(body, dict) or body.get("code", 0) != 0:
            raise RuntimeError("admin_api_rejected")
        return body

    def get_account(self, account_id: int) -> dict[str, Any]:
        return self._raw_call("GET", f"/admin/accounts/{int(account_id)}")["data"]

    def update_account(self, account_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        return self._raw_call("PUT", f"/admin/accounts/{int(account_id)}", fields)

    def set_schedulable(self, account_id: int, schedulable: bool) -> dict[str, Any]:
        return self._raw_call(
            "POST",
            f"/admin/accounts/{int(account_id)}/schedulable",
            {"schedulable": bool(schedulable)},
        )

    def bulk_update_proxy(self, account_ids: list[int], proxy_id: int) -> dict[str, Any]:
        return self._raw_call(
            "POST",
            "/admin/accounts/bulk-update",
            {"account_ids": [int(i) for i in account_ids], "proxy_id": int(proxy_id)},
        )

    def get_proxy(self, proxy_id: int) -> dict[str, Any]:
        return self._raw_call("GET", f"/admin/proxies/{int(proxy_id)}")["data"]

    def update_proxy(self, proxy_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        return self._raw_call("PUT", f"/admin/proxies/{int(proxy_id)}", fields)
