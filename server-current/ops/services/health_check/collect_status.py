#!/usr/bin/env python3
"""Read-only Sub2API health & account telemetry collector (zero credentials)."""
from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))

from common.quarantine import (
    load_no_report_group_filter,
    load_quarantine_group_filter,
    sql_account_not_in_report_excluded_groups,
)

CORE_CONTAINERS = {"sub2api", "sub2api-prism", "postgres15", "redis7", "nginx-proxy", "excel-sub2api", "cliproxy-cpa"}
REDACT_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{10,}|x-api-key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def check_http_health(url: str = "http://127.0.0.1:8080/health") -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read(512).decode("utf-8", errors="replace").strip()
            ms = round((time.monotonic() - t0) * 1000, 1)
            return {"ok": resp.status == 200, "status_code": resp.status, "latency_ms": ms, "body": body}
    except urllib.error.HTTPError as e:
        ms = round((time.monotonic() - t0) * 1000, 1)
        return {"ok": False, "status_code": e.code, "latency_ms": ms, "error": str(e.reason)}
    except Exception as e:
        ms = round((time.monotonic() - t0) * 1000, 1)
        return {"ok": False, "status_code": None, "latency_ms": ms, "error": type(e).__name__}


def check_containers() -> dict[str, Any]:
    rc, out, _ = run_cmd(
        ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"]
    )
    if rc != 0:
        return {"core": [], "core_all_running": False}
    core = []
    seen_core = set()
    for line in out.strip().splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        name, state, status = parts
        if name in CORE_CONTAINERS:
            core.append({"name": name, "state": state, "status": status})
            seen_core.add(name)
    down_containers = [
        f"{c['name']}({c['state']})" for c in core if c["state"] != "running"
    ]
    for req_name in sorted({"sub2api", "postgres15", "redis7"} - seen_core):
        down_containers.append(f"{req_name}(missing)")
    unhealthy_containers = [
        f"{c['name']}(unhealthy)"
        for c in core
        if c["state"] == "running" and "unhealthy" in c["status"].lower()
    ]
    core_all_running = not down_containers and not unhealthy_containers
    return {
        "core": core,
        "core_all_running": core_all_running,
        "down_containers": down_containers,
        "unhealthy_containers": unhealthy_containers,
    }


def pg_query_json(sql: str) -> Any:
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    cmd = [
        "docker",
        "exec",
        "-i",
        "postgres15",
        "sh",
        "-c",
        'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -t -A',
    ]
    p = subprocess.run(cmd, input=wrapped, capture_output=True, text=True, timeout=15)
    if p.returncode != 0:
        raise RuntimeError(f"psql_failed:{p.returncode}:{p.stderr.strip()[:120]}")
    raw = p.stdout.strip() or "[]"
    return json.loads(raw)


def redact(text: str | None, limit: int = 120) -> str | None:
    if not text:
        return None
    cleaned = REDACT_RE.sub("[REDACTED]", text.replace("\n", " ").strip())
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def collect_db() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    q_ids, q_names = load_quarantine_group_filter()
    nr_ids, nr_names = load_no_report_group_filter()
    acct_not_q = sql_account_not_in_report_excluded_groups(
        "accounts",
        quarantine_ids=q_ids,
        quarantine_names=q_names,
        no_report_ids=nr_ids,
        no_report_names=nr_names,
    )
    a_not_q = sql_account_not_in_report_excluded_groups(
        "a",
        quarantine_ids=q_ids,
        quarantine_names=q_names,
        no_report_ids=nr_ids,
        no_report_names=nr_names,
    )

    summary_rows = pg_query_json(
        f"""
        SELECT platform, type, status, schedulable, COUNT(*)::int AS count
        FROM accounts
        WHERE deleted_at IS NULL
          AND {acct_not_q}
        GROUP BY platform, type, status, schedulable
        ORDER BY platform, type, count DESC
        """
    )

    all_abnormal = pg_query_json(
        f"""
        SELECT
            a.id,
            a.name,
            a.platform,
            a.type,
            a.status,
            a.schedulable,
            a.proxy_id,
            p.status AS proxy_status,
            a.error_message,
            a.temp_unschedulable_reason,
            a.rate_limit_reset_at,
            a.expires_at
        FROM accounts a
        LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
        WHERE a.deleted_at IS NULL
          AND {a_not_q}
          AND (
            a.status <> 'active'
            OR a.schedulable IS FALSE
            OR (a.temp_unschedulable_until IS NOT NULL AND a.temp_unschedulable_until > NOW())
            OR (a.overload_until IS NOT NULL AND a.overload_until > NOW())
            OR (a.rate_limit_reset_at IS NOT NULL AND a.rate_limit_reset_at > NOW())
            OR (a.expires_at IS NOT NULL AND a.expires_at < NOW() + INTERVAL '3 days')
            OR (a.proxy_id IS NOT NULL AND (p.id IS NULL OR p.status <> 'active'))
          )
        ORDER BY
            CASE
                WHEN a.status <> 'active' AND a.schedulable IS TRUE THEN 0
                WHEN a.status = 'active' AND a.schedulable IS TRUE AND a.proxy_id IS NOT NULL AND (p.id IS NULL OR p.status <> 'active') THEN 1
                WHEN a.status <> 'active' THEN 2
                ELSE 3
            END,
            a.platform,
            a.id
        """
    )

    for row in all_abnormal:
        row["error_message"] = redact(row.get("error_message"))
        row["temp_unschedulable_reason"] = redact(row.get("temp_unschedulable_reason"))

    grouped_counter: dict[tuple[str, str, str, bool, str], list[int]] = {}
    for row in all_abnormal:
        reason = (row.get("error_message") or row.get("temp_unschedulable_reason") or "none/paused")[:65]
        key = (
            str(row.get("platform")),
            str(row.get("type")),
            str(row.get("status")),
            bool(row.get("schedulable")),
            reason,
        )
        grouped_counter.setdefault(key, []).append(int(row["id"]))

    abnormal_grouped = [
        {
            "platform": k[0],
            "type": k[1],
            "status": k[2],
            "schedulable": k[3],
            "reason": k[4],
            "count": len(ids),
            "sample_ids": ids[:5],
        }
        for k, ids in sorted(grouped_counter.items(), key=lambda kv: -len(kv[1]))
    ]

    proxy_summary = pg_query_json(
        f"""
        SELECT
            p.protocol,
            p.status,
            COUNT(*)::int AS proxy_count,
            COALESCE(SUM(ac.cnt), 0)::int AS bound_active_accounts
        FROM proxies p
        LEFT JOIN (
            SELECT proxy_id, COUNT(*)::int AS cnt
            FROM accounts
            WHERE deleted_at IS NULL AND status = 'active' AND schedulable IS TRUE AND {acct_not_q}
            GROUP BY proxy_id
        ) ac ON ac.proxy_id = p.id
        WHERE p.deleted_at IS NULL
        GROUP BY p.protocol, p.status
        ORDER BY p.protocol, p.status
        """
    )

    in_active_group = (
        "EXISTS (SELECT 1 FROM account_groups ag "
        "JOIN groups g ON g.id = ag.group_id "
        "WHERE ag.account_id = accounts.id AND g.deleted_at IS NULL AND g.status = 'active')"
    )
    totals = pg_query_json(
        f"""
        SELECT
            COUNT(*)::int AS total_accounts,
            COUNT(*) FILTER (WHERE {in_active_group} AND status = 'active' AND schedulable IS TRUE)::int AS active_schedulable_total,
            COUNT(*) FILTER (
                WHERE {in_active_group}
                  AND status = 'active' AND schedulable IS TRUE
                  AND (rate_limit_reset_at IS NULL OR rate_limit_reset_at <= NOW())
                  AND (temp_unschedulable_until IS NULL OR temp_unschedulable_until <= NOW())
                  AND (overload_until IS NULL OR overload_until <= NOW())
            )::int AS healthy_schedulable,
            COUNT(*) FILTER (
                WHERE {in_active_group}
                  AND status = 'active' AND schedulable IS TRUE
                  AND rate_limit_reset_at IS NOT NULL AND rate_limit_reset_at > NOW()
            )::int AS currently_rate_limited,
            COUNT(*) FILTER (
                WHERE {in_active_group}
                  AND status = 'active' AND schedulable IS TRUE
                  AND (rate_limit_reset_at IS NULL OR rate_limit_reset_at <= NOW())
                  AND (
                    (temp_unschedulable_until IS NOT NULL AND temp_unschedulable_until > NOW())
                    OR (overload_until IS NOT NULL AND overload_until > NOW())
                  )
            )::int AS temp_unschedulable,
            COUNT(*) FILTER (WHERE NOT ({in_active_group}))::int AS degraded_unassigned,
            COUNT(*) FILTER (WHERE {in_active_group} AND status = 'active' AND schedulable IS FALSE)::int AS active_paused,
            COUNT(*) FILTER (WHERE {in_active_group} AND status <> 'active')::int AS non_active_error,
            COUNT(*) FILTER (WHERE {in_active_group} AND status <> 'active' AND schedulable IS TRUE)::int AS error_but_schedulable
        FROM accounts
        WHERE deleted_at IS NULL
          AND type = 'oauth'
          AND {acct_not_q}
        """
    )

    compact_db = {
        "totals": totals[0] if totals else {},
        "by_platform_status": summary_rows,
        "proxy_summary": proxy_summary,
        "abnormal_grouped_top12": abnormal_grouped[:12],
        "priority_abnormal_top6": [
            {k: r[k] for k in ("id", "name", "platform", "type", "status", "schedulable", "proxy_status", "error_message", "expires_at") if r.get(k) is not None}
            for r in all_abnormal[:6]
        ],
        "total_abnormal_or_attention_rows": len(all_abnormal),
    }
    return compact_db, all_abnormal


def recent_container_errors() -> list[str]:
    rc, out, err = run_cmd(["docker", "logs", "--since", "1h", "--tail", "400", "sub2api"], timeout=10)
    combined = (out or "") + "\n" + (err or "")
    lines = []
    for line in combined.splitlines():
        low = line.lower()
        if any(k in low for k in ('"level":"error"', "level=error", "fatal", "panic", "account_deactivated", "unauthorized", "502 bad gateway", "503 ")):
            lines.append(redact(line, limit=180) or "")
    return lines[-10:]


def main() -> None:
    compact_db, all_abnormal = collect_db()
    with open("/var/log/sub2api-check/latest_abnormal_full.json", "w", encoding="utf-8") as f:
        json.dump(all_abnormal, f, ensure_ascii=False, indent=2)
    payload = {
        "checked_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "http_health": check_http_health(),
        "containers": check_containers(),
        "database": compact_db,
        "recent_sub2api_error_logs": recent_container_errors(),
    }
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
