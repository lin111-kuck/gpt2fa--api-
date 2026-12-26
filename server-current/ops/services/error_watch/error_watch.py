#!/usr/bin/env python3
"""1-minute Sub2API service error burst detector + isolated AI root-cause QQ notifier."""
from __future__ import annotations

import argparse
import datetime as dt
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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
    load_report_excluded_group_filter,
    sql_account_not_in_report_excluded_groups,
    sql_group_id_not_excluded,
    sql_group_not_quarantined,
)
from common.vip_relogin_queue import (
    DEFAULT_VIP_QUEUE_PATH,
    enqueue_vip_relogin,
    list_vip_relogin_items,
    remove_vip_relogin_ids,
)
from services.error_watch import vip_account_watch as vip_watch

WORKDIR = Path(__file__).resolve().parent
CONFIG_PATH = next(
    (p for p in (Path("/etc/sub2api-ops/error_watch.json"), Path("/opt/sub2api-error-watch/config.json"), WORKDIR / "config.json") if p.is_file()),
    WORKDIR / "config.json",
)
ENV_PATH = Path(os.environ.get("SUB2API_OPS_ENV", "/etc/sub2api-ops/secrets.env"))
if not ENV_PATH.is_file():
    ENV_PATH = Path("/opt/sub2api-check/.env")
RUNNER_DIR = WORKDIR / "opencode-runner"
LOGDIR = Path("/var/log/sub2api-error-watch")
STATE_PATH = LOGDIR / "state.json"
CONTEXT_PATH = LOGDIR / "latest_context.json"
WATCH_LOG = LOGDIR / "watch.log"
OPENCODE_LOG = LOGDIR / "opencode.log"
PROXY_WATCHDOG_STATE_PATH = Path("/var/log/sub2api-proxy-watchdog/state.json")
LOCK_PATH = Path("/run/sub2api-error-watch.lock")
DAILY_RELOGIN_LOCK_PATH = Path("/run/sub2api-daily-relogin.lock")
VIP_RELOGIN_SERVICE = "sub2api-vip-relogin.service"
ALLOWED_GROUP_ID = 1108970818
CST = dt.timezone(dt.timedelta(hours=8))

SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@-]{1,120}$")
DIAG_LOG_KEYWORDS = (
    '"level":"error"',
    "level=error",
    "gateway.model_capacity_diagnosis",
    "openai.account_select_failed",
    "openai.upstream_failover_switching",
    "token revoked",
    "quota_auto_pause",
    "model_not_supported",
    "routing configuration",
    "fatal",
    "panic",
    "deadlock",
    "connection refused",
    "connection reset",
    "unexpected eof",
    "deadline exceeded",
    "oom",
    "502 ",
    "503 ",
)

REDACT_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{8,}|x-api-key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9._-]+|refresh_token[\"']?\s*[:=]\s*[\"']?[^\"'\s,}]+)",
    re.IGNORECASE,
)


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json_atomic(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def append_log(line: str) -> None:
    LOGDIR.mkdir(parents=True, exist_ok=True)
    with open(WATCH_LOG, "a", encoding="utf-8") as f:
        f.write(line.rstrip() + "\n")
    try:
        os.chmod(WATCH_LOG, 0o600)
    except Exception:
        pass


def load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def redact(text: str | None, limit: int = 160) -> str | None:
    if not text:
        return None
    cleaned = REDACT_RE.sub("[REDACTED]", re.sub(r"[\r\n\t]+", " ", text).strip())
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def pg_query_json(sql: str) -> Any:
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    cmd = [
        "docker",
        "exec",
        "-i",
        "postgres15",
        "sh",
        "-c",
        'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -t -A',
    ]
    p = subprocess.run(cmd, input=wrapped, capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError(f"psql_failed:{p.returncode}:{p.stderr.strip()[:160]}")
    raw = p.stdout.strip() or "[]"
    return json.loads(raw)


# High-confidence service / upstream failure predicate:
# Excludes retries that succeeded (status_code=200), client-owned errors,
# AND single-user 400/404/426 rule collisions (e.g., old session sticky / banned model by 1 user).
BASE_CANDIDATE_PREDICATE = """
(
  e.status_code >= 500
  OR e.status_code IN (400, 401, 403, 404, 426, 429)
  OR e.status_code IS NULL
)
AND e.status_code IS DISTINCT FROM 200
AND NOT (e.error_owner = 'client' AND e.status_code IN (400, 401, 403, 404, 426))
"""

# Inside SQL CTE with filtered candidate rows:
# 400/404/426 only count as true service failures when >= 2 distinct users hit the same signature.
SINGLE_OR_MULTI_SELECT = """
base_err AS (
  SELECT e.*
  FROM ops_error_logs e
  WHERE e.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{ctx_min} minutes'
    AND e.created_at <= TIMESTAMPTZ '{ref_iso}'
    AND {err_group_ok}
    AND (
      (e.status_code >= 500 OR e.status_code IN (400, 401, 403, 404, 426, 429) OR e.status_code IS NULL)
      AND e.status_code IS DISTINCT FROM 200
      AND NOT (e.error_owner = 'client' AND e.status_code IN (400, 401, 403, 404, 426))
    )
),
sig_user_counts AS (
  SELECT
    coalesce(platform, '') AS p_plat,
    coalesce(group_id, 0) AS p_gid,
    coalesce(status_code, 0) AS p_sc,
    left(coalesce(error_message, ''), 60) AS p_msg,
    COUNT(DISTINCT user_id) FILTER (WHERE user_id IS NOT NULL)::int AS sig_users
  FROM base_err
  GROUP BY 1,2,3,4
),
filtered AS (
  SELECT b.*, coalesce(su.sig_users, 0) AS sig_users
  FROM base_err b
  JOIN sig_user_counts su
    ON su.p_plat = coalesce(b.platform, '')
   AND su.p_gid = coalesce(b.group_id, 0)
   AND su.p_sc = coalesce(b.status_code, 0)
   AND su.p_msg = left(coalesce(b.error_message, ''), 60)
),
svc_filtered AS (
  SELECT * FROM filtered
  WHERE NOT (status_code IN (400, 404, 426) AND sig_users < 2)
)
"""


def collect_metrics(cfg: dict[str, Any], ref_utc: dt.datetime) -> dict[str, Any]:
    ref_iso = ref_utc.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    w_min = int(cfg.get("window_minutes", 5))
    ctx_min = int(cfg.get("context_minutes", 10))
    acct_min = int(cfg.get("account_change_lookback_minutes", 20))

    q_ids, q_names = load_quarantine_group_filter(cfg)
    nr_ids, nr_names = load_no_report_group_filter(cfg)
    rep_ids, rep_names = load_report_excluded_group_filter(cfg)
    err_group_ok = sql_group_id_not_excluded("e.group_id", rep_ids, rep_names)
    usage_group_ok = sql_group_id_not_excluded("u.group_id", rep_ids, rep_names)
    g_not_q = sql_group_not_quarantined("g", rep_ids, rep_names)
    a_not_q = sql_account_not_in_report_excluded_groups(
        "accounts",
        quarantine_ids=q_ids,
        quarantine_names=q_names,
        no_report_ids=nr_ids,
        no_report_names=nr_names,
    )

    cte_w = SINGLE_OR_MULTI_SELECT.format(ref_iso=ref_iso, ctx_min=w_min, err_group_ok=err_group_ok)
    win_rows = pg_query_json(
        f"""
        WITH {cte_w},
        err_aux AS (
          SELECT
            COUNT(*) FILTER (WHERE e.status_code = 200)::int AS recovered_retries,
            COUNT(*) FILTER (WHERE e.error_owner = 'client' AND e.status_code IN (400, 401, 403, 404, 426))::int AS client_rejects
          FROM ops_error_logs e
          WHERE e.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{w_min} minutes'
            AND e.created_at <= TIMESTAMPTZ '{ref_iso}'
            AND {err_group_ok}
        ),
        svc_cnt AS (
          SELECT
            COUNT(*)::int AS service_failures,
            COUNT(*) FILTER (WHERE status_code >= 500)::int AS http_5xx,
            COUNT(*) FILTER (WHERE status_code = 429)::int AS http_429
          FROM svc_filtered
        ),
        ok AS (
          SELECT COUNT(*)::int AS ok_requests
          FROM usage_logs u
          WHERE u.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{w_min} minutes'
            AND u.created_at <= TIMESTAMPTZ '{ref_iso}'
            AND {usage_group_ok}
        )
        SELECT
          svc_cnt.service_failures,
          err_aux.recovered_retries,
          err_aux.client_rejects,
          (SELECT COUNT(*)::int FROM filtered WHERE status_code IN (400, 404, 426) AND sig_users < 2) AS single_user_rule_rejects,
          svc_cnt.http_5xx,
          svc_cnt.http_429,
          ok.ok_requests,
          (ok.ok_requests + svc_cnt.service_failures)::int AS total_reqs,
          ROUND(
            (svc_cnt.service_failures::numeric / GREATEST(ok.ok_requests + svc_cnt.service_failures, 1)) * 100.0,
            2
          )::float AS error_rate_pct
        FROM err_aux, svc_cnt, ok
        """
    )
    window_stats = win_rows[0] if win_rows else {
        "service_failures": 0, "recovered_retries": 0, "client_rejects": 0, "single_user_rule_rejects": 0,
        "http_5xx": 0, "http_429": 0, "ok_requests": 0, "total_reqs": 0, "error_rate_pct": 0.0,
    }

    p0_rows_raw = pg_query_json(
        f"""
        SELECT id, rule_id, severity, status, title, metric_value, threshold_value, dimensions,
               to_char(fired_at AT TIME ZONE 'Asia/Shanghai', 'HH24:MI:SS') AS fired_cst
        FROM ops_alert_events
        WHERE severity IN ('P0', 'P1')
          AND fired_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '2 minutes'
          AND fired_at <= TIMESTAMPTZ '{ref_iso}'
        ORDER BY id DESC
        LIMIT 10
        """
    )
    rep_id_set = set(rep_ids)
    rep_name_set = set(rep_names)
    p0_rows: list[dict[str, Any]] = []
    for row in p0_rows_raw:
        dims = row.get("dimensions") if isinstance(row.get("dimensions"), dict) else {}
        dgid = dims.get("group_id")
        dgname = str(dims.get("group_name") or "").strip()
        if (dgid is not None and int(dgid) in rep_id_set) or (dgname and dgname in rep_name_set):
            continue
        cleaned_row = {k: v for k, v in row.items() if k != "dimensions"}
        p0_rows.append(cleaned_row)
        if len(p0_rows) >= 5:
            break

    cte_ctx = SINGLE_OR_MULTI_SELECT.format(ref_iso=ref_iso, ctx_min=ctx_min, err_group_ok=err_group_ok)
    sig_rows = pg_query_json(
        f"""
        WITH {cte_ctx}
        SELECT
          coalesce(e.platform, '-') AS platform,
          e.status_code,
          e.upstream_status_code,
          e.error_phase,
          e.error_type,
          e.error_owner,
          e.group_id,
          g.name AS group_name,
          coalesce(e.model, '') AS model,
          COUNT(*)::int AS count,
          COUNT(DISTINCT e.user_id) FILTER (WHERE e.user_id IS NOT NULL)::int AS user_count,
          MIN(to_char(e.created_at AT TIME ZONE 'Asia/Shanghai', 'HH24:MI:SS')) AS first_seen_cst,
          MAX(to_char(e.created_at AT TIME ZONE 'Asia/Shanghai', 'HH24:MI:SS')) AS last_seen_cst,
          left(regexp_replace(coalesce(e.error_message, ''), E'[\r\n\t]+', ' ', 'g'), 140) AS error_message,
          left(regexp_replace(coalesce(e.upstream_error_message, ''), E'[\r\n\t]+', ' ', 'g'), 140) AS upstream_error_message,
          COALESCE(array_agg(DISTINCT e.account_id) FILTER (WHERE e.account_id IS NOT NULL), ARRAY[]::bigint[]) AS account_ids
        FROM svc_filtered e
        LEFT JOIN groups g ON g.id = e.group_id
        GROUP BY 1,2,3,4,5,6,7,8,9,14,15
        ORDER BY count DESC, last_seen_cst DESC
        LIMIT 12
        """
    )
    for row in sig_rows:
        row["error_message"] = redact(row.get("error_message"), 140)
        row["upstream_error_message"] = redact(row.get("upstream_error_message"), 140)
        accts = row.get("account_ids") or []
        row["account_ids"] = accts[:10]

    trend_rows = pg_query_json(
        f"""
        WITH {cte_ctx}
        SELECT
          to_char(date_trunc('minute', created_at AT TIME ZONE 'Asia/Shanghai'), 'HH24:MI') AS min_cst,
          COUNT(*)::int AS service_failures
        FROM svc_filtered
        GROUP BY 1
        ORDER BY 1 ASC
        """
    )

    involved_gids = [int(r["group_id"]) for r in sig_rows if r.get("group_id") is not None]
    gid_filter = f"g.id IN ({','.join(str(x) for x in sorted(set(involved_gids)))}) OR" if involved_gids else ""
    group_rows = pg_query_json(
        f"""
        WITH stats AS (
          SELECT
            g.id,
            g.name,
            g.platform,
            g.status,
            COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL)::int AS total_accts,
            COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE)::int AS active_sched,
            COUNT(ag.account_id) FILTER (
              WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= TIMESTAMPTZ '{ref_iso}')
                AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= TIMESTAMPTZ '{ref_iso}')
                AND (a.overload_until IS NULL OR a.overload_until <= TIMESTAMPTZ '{ref_iso}')
            )::int AS usable_now
          FROM groups g
          LEFT JOIN account_groups ag ON ag.group_id = g.id
          LEFT JOIN accounts a ON a.id = ag.account_id
          WHERE g.deleted_at IS NULL AND g.status = 'active' AND {g_not_q}
          GROUP BY g.id, g.name, g.platform, g.status
        )
        SELECT * FROM stats
        WHERE ({gid_filter.replace('g.id', 'id')} usable_now = 0)
        ORDER BY usable_now ASC, id ASC
        LIMIT 20
        """
    )

    acct_rows = pg_query_json(
        f"""
        SELECT
          id,
          platform,
          type,
          status,
          schedulable,
          proxy_id,
          to_char(updated_at AT TIME ZONE 'Asia/Shanghai', 'HH24:MI:SS') AS updated_cst,
          to_char(rate_limit_reset_at AT TIME ZONE 'Asia/Shanghai', 'MM-DD HH24:MI') AS rl_reset_cst,
          left(regexp_replace(coalesce(error_message, ''), E'[\\r\\n\\t]+', ' ', 'g'), 140) AS error_message
        FROM accounts
        WHERE deleted_at IS NULL
          AND {a_not_q}
          AND updated_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{acct_min} minutes'
          AND updated_at <= TIMESTAMPTZ '{ref_iso}'
          AND (
            status <> 'active'
            OR schedulable IS FALSE
            OR (rate_limit_reset_at IS NOT NULL AND rate_limit_reset_at > TIMESTAMPTZ '{ref_iso}')
          )
        ORDER BY updated_at DESC
        LIMIT 15
        """
    )
    for row in acct_rows:
        row["error_message"] = redact(row.get("error_message"), 140)

    # Detailed pool breakdown for groups directly hit by errors
    affected_group_diagnostics: list[dict[str, Any]] = []
    if involved_gids:
        gids_csv = ",".join(str(x) for x in sorted(set(involved_gids)))
        affected_group_diagnostics = pg_query_json(
            f"""
            SELECT
              g.id AS group_id,
              g.name AS group_name,
              g.platform,
              COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL)::int AS total_accts,
              COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE)::int AS active_sched,
              COUNT(ag.account_id) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= TIMESTAMPTZ '{ref_iso}')
                  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= TIMESTAMPTZ '{ref_iso}')
                  AND (a.overload_until IS NULL OR a.overload_until <= TIMESTAMPTZ '{ref_iso}')
              )::int AS usable_now,
              COUNT(ag.account_id) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND a.rate_limit_reset_at IS NOT NULL AND a.rate_limit_reset_at > TIMESTAMPTZ '{ref_iso}'
              )::int AS rate_limited_now,
              MIN(to_char(a.rate_limit_reset_at AT TIME ZONE 'Asia/Shanghai', 'MM-DD HH24:MI')) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND a.rate_limit_reset_at IS NOT NULL AND a.rate_limit_reset_at > TIMESTAMPTZ '{ref_iso}'
              ) AS earliest_rl_reset_cst,
              COUNT(ag.account_id) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND a.temp_unschedulable_until IS NOT NULL AND a.temp_unschedulable_until > TIMESTAMPTZ '{ref_iso}'
              )::int AS temp_unsched_now,
              COUNT(ag.account_id) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND a.overload_until IS NOT NULL AND a.overload_until > TIMESTAMPTZ '{ref_iso}'
              )::int AS overloaded_now,
              COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL AND a.status='error')::int AS status_error_cnt,
              COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL AND a.status='error' AND a.schedulable IS TRUE)::int AS status_error_still_sched_cnt,
              COUNT(ag.account_id) FILTER (
                WHERE a.deleted_at IS NULL AND a.status='active' AND a.schedulable IS TRUE
                  AND a.credentials ? 'model_mapping'
                  AND jsonb_typeof(a.credentials->'model_mapping') = 'object'
                  AND a.credentials->'model_mapping' <> '{{}}'::jsonb
              )::int AS with_model_mapping_cnt
            FROM groups g
            LEFT JOIN account_groups ag ON ag.group_id = g.id
            LEFT JOIN accounts a ON a.id = ag.account_id
            WHERE g.deleted_at IS NULL AND g.id IN ({gids_csv}) AND {g_not_q}
            GROUP BY g.id, g.name, g.platform
            ORDER BY usable_now ASC, g.id ASC
            """
        )

    # Check if requested models in top signatures are missing from active accounts' explicit model_mapping whitelists
    model_whitelist_gaps: list[dict[str, Any]] = []
    seen_gm: set[tuple[int, str]] = set()
    for row in sig_rows:
        gid = row.get("group_id")
        model = str(row.get("model") or "").strip()
        if gid is None or not model or not SAFE_MODEL_RE.match(model):
            continue
        pair = (int(gid), model)
        if pair in seen_gm:
            continue
        seen_gm.add(pair)
        if len(seen_gm) > 6:
            break
        try:
            gap_rows = pg_query_json(
                f"""
                SELECT
                  {int(gid)}::int AS group_id,
                  '{model}' AS model,
                  COUNT(*) FILTER (WHERE a.status='active' AND a.schedulable IS TRUE)::int AS active_sched_cnt,
                  COUNT(*) FILTER (
                    WHERE a.status='active' AND a.schedulable IS TRUE
                      AND a.credentials ? 'model_mapping'
                      AND jsonb_typeof(a.credentials->'model_mapping') = 'object'
                      AND a.credentials->'model_mapping' <> '{{}}'::jsonb
                      AND NOT ((a.credentials->'model_mapping') ? '{model}')
                  )::int AS missing_model_mapping_cnt,
                  COUNT(*) FILTER (
                    WHERE a.status='active' AND a.schedulable IS TRUE
                      AND (
                        NOT (a.credentials ? 'model_mapping')
                        OR jsonb_typeof(a.credentials->'model_mapping') <> 'object'
                        OR a.credentials->'model_mapping' = '{{}}'::jsonb
                        OR ((a.credentials->'model_mapping') ? '{model}')
                      )
                      AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= TIMESTAMPTZ '{ref_iso}')
                      AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= TIMESTAMPTZ '{ref_iso}')
                      AND (a.overload_until IS NULL OR a.overload_until <= TIMESTAMPTZ '{ref_iso}')
                  )::int AS usable_supporting_model_cnt
                FROM account_groups ag
                JOIN accounts a ON a.id = ag.account_id
                WHERE ag.group_id = {int(gid)}
                  AND a.deleted_at IS NULL
                """
            )
            if gap_rows:
                model_whitelist_gaps.append(gap_rows[0])
        except Exception:
            pass

    # Cross-reference involved accounts with proxy watchdog state (read-only)
    proxy_health_summary = collect_proxy_health_summary(sig_rows, acct_rows)

    # Docker diagnostic logs (ERROR + key WARN capacity/failover lines) & container uptime in live mode
    docker_err_tail: list[str] = []
    container_status: dict[str, Any] = {}
    if abs((dt.datetime.now(dt.timezone.utc) - ref_utc).total_seconds()) < 180:
        try:
            p = subprocess.run(
                ["docker", "logs", "--since", f"{ctx_min}m", "--tail", "600", "sub2api"],
                capture_output=True, text=True, timeout=10,
            )
            seen_lines: dict[str, int] = {}
            ordered_lines: list[str] = []
            for ln in ((p.stdout or "") + "\n" + (p.stderr or "")).splitlines():
                low = ln.lower()
                if any(k in low for k in DIAG_LOG_KEYWORDS):
                    cleaned = redact(ln, 240)
                    if not cleaned:
                        continue
                    norm_key = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "<TS>", cleaned)[:140]
                    if norm_key not in seen_lines:
                        seen_lines[norm_key] = 1
                        ordered_lines.append((norm_key, cleaned))
                    else:
                        seen_lines[norm_key] += 1
            for norm_key, sample in ordered_lines[-18:]:
                cnt = seen_lines[norm_key]
                docker_err_tail.append(f"(x{cnt}) {sample}" if cnt > 1 else sample)
        except Exception:
            pass

        try:
            p_ins = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Status}}|{{.State.StartedAt}}|{{.RestartCount}}", "sub2api"],
                capture_output=True, text=True, timeout=5,
            )
            if p_ins.returncode == 0 and "|" in (p_ins.stdout or ""):
                st, started_raw, restarts = p_ins.stdout.strip().split("|", 2)
                uptime_sec = None
                try:
                    started_iso = re.sub(r"\.\d+Z$", "Z", started_raw).replace("Z", "+00:00")
                    uptime_sec = max(0, int((ref_utc - dt.datetime.fromisoformat(started_iso)).total_seconds()))
                except Exception:
                    pass
                container_status = {
                    "status": st,
                    "started_at": started_raw,
                    "restart_count": int(restarts) if restarts.isdigit() else restarts,
                    "uptime_seconds": uptime_sec,
                    "restarted_recently": bool(uptime_sec is not None and uptime_sec <= ctx_min * 60),
                }
        except Exception:
            pass

    return {
        "checked_at_cst": ref_utc.astimezone(CST).strftime("%Y-%m-%d %H:%M:%S CST"),
        "window_minutes": w_min,
        "context_minutes": ctx_min,
        "window_5m": window_stats,
        "trend_per_minute": trend_rows,
        "top_error_signatures": sig_rows,
        "affected_or_empty_groups": group_rows,
        "affected_group_diagnostics": affected_group_diagnostics,
        "model_whitelist_gaps": model_whitelist_gaps,
        "recent_account_state_changes": acct_rows,
        "proxy_health_summary": proxy_health_summary,
        "recent_ops_alerts": p0_rows,
        "container_status": container_status,
        "recent_sub2api_log_errors": docker_err_tail,
    }


def collect_proxy_health_summary(
    sig_rows: list[dict[str, Any]],
    acct_rows: list[dict[str, Any]],
    state_path: Path | None = None,
) -> dict[str, Any]:
    """Read proxy_watchdog state (read-only) to correlate burst errors with offline/verifying proxies."""
    st = load_json(state_path or PROXY_WATCHDOG_STATE_PATH, {})
    proxies_map = st.get("proxies") if isinstance(st, dict) else None
    if not isinstance(proxies_map, dict) or not proxies_map:
        return {}
    offline_ids = sorted(
        int(k) for k, v in proxies_map.items()
        if isinstance(v, dict) and v.get("state") == "offline"
    )
    verifying_ids = sorted(
        int(k) for k, v in proxies_map.items()
        if isinstance(v, dict) and v.get("phase") == "verifying"
    )
    involved_proxy_ids: set[int] = set()
    for a in acct_rows:
        if a.get("proxy_id") is not None:
            involved_proxy_ids.add(int(a["proxy_id"]))
    involved_proxy_details: list[dict[str, Any]] = []
    for pid in sorted(involved_proxy_ids)[:12]:
        rec = proxies_map.get(str(pid))
        if isinstance(rec, dict):
            involved_proxy_details.append({
                "proxy_id": pid,
                "name": str(rec.get("name") or "")[:24],
                "state": rec.get("state"),
                "phase": rec.get("phase"),
                "exit_ip": rec.get("last_known_exit_ip"),
                "openai_latency_ms": rec.get("last_openai_latency_ms"),
            })
    return {
        "offline_proxy_count": len(offline_ids),
        "verifying_proxy_count": len(verifying_ids),
        "offline_proxy_ids_sample": offline_ids[:10],
        "verifying_proxy_ids_sample": verifying_ids[:10],
        "involved_proxies": involved_proxy_details,
    }


def dominant_signature(ctx: dict[str, Any]) -> str:
    sigs = ctx.get("top_error_signatures") or []
    if not sigs:
        return "none"
    top = sigs[0]
    return f"{top.get('platform')}:{top.get('status_code')}:{top.get('group_id')}:{top.get('error_type')}:{(top.get('error_message') or '')[:40]}"


def evaluate_trigger(cfg: dict[str, Any], ctx: dict[str, Any], state: dict[str, Any], now_ts: int) -> tuple[bool, bool, str]:
    """Return (should_alert, should_recover, reason)."""
    w = ctx["window_5m"]
    fails = int(w.get("service_failures", 0))
    rate = float(w.get("error_rate_pct", 0.0))
    alerts = ctx.get("recent_ops_alerts") or []
    has_new_p0 = any(
        a.get("severity") == "P0" and int(a.get("id", 0)) > int(state.get("last_p0_event_id", 0))
        for a in alerts
    )

    count_hit = fails >= int(cfg.get("burst_count_threshold", 12))
    rate_hit = fails >= int(cfg.get("burst_rate_min_fails", 8)) and rate >= float(cfg.get("burst_rate_pct_threshold", 20.0))
    p0_hit = has_new_p0 and fails >= int(cfg.get("p0_event_min_fails", 6))

    is_burst = count_hit or rate_hit or p0_hit
    if is_burst:
        reasons = []
        if count_hit:
            reasons.append(f"fails={fails}>={cfg.get('burst_count_threshold', 12)}")
        if rate_hit:
            reasons.append(f"rate={rate}%>={cfg.get('burst_rate_pct_threshold', 20.0)}%")
        if p0_hit:
            reasons.append("ops_P0")
        reason_str = ",".join(reasons)

        last_ts = int(state.get("last_alert_ts", 0))
        cooldown_sec = int(cfg.get("cooldown_minutes", 10)) * 60
        last_fails = int(state.get("last_alert_fails", 0))
        cur_sig = dominant_signature(ctx)
        prev_sig = state.get("last_dominant_sig", "")

        escalated_volume = fails >= int(cfg.get("escalation_min_fails", 25)) and fails >= max(1, int(last_fails * float(cfg.get("escalation_multiplier", 2.0))))
        new_sig = bool(state.get("in_burst")) and prev_sig and cur_sig != prev_sig and fails >= int(cfg.get("burst_count_threshold", 12))

        if not state.get("in_burst") or (now_ts - last_ts) >= cooldown_sec or escalated_volume or new_sig:
            tag = "escalation" if (state.get("in_burst") and (now_ts - last_ts) < cooldown_sec) else "burst"
            return True, False, f"{tag}({reason_str})"
        return False, False, f"in_cooldown(fails={fails},rem={cooldown_sec - (now_ts - last_ts)}s)"

    # Not currently bursting -> check recovery transition
    if state.get("in_burst"):
        clear_th = int(cfg.get("recovery_clear_threshold", 3))
        if fails <= clear_th:
            streak = int(state.get("clear_streak", 0)) + 1
            if streak >= int(cfg.get("recovery_clear_consecutive", 2)):
                return False, True, f"recovered(fails={fails})"
            return False, False, f"clearing(fails={fails},streak={streak})"
        return False, False, f"sub_threshold_wait(fails={fails})"

    return False, False, f"normal(fails={fails},rate={rate}%)"


def extract_opencode_text(stdout_text: str) -> str:
    chunks: list[str] = []
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if ev.get("type") == "text":
            txt = (ev.get("part") or {}).get("text")
            if txt:
                chunks.append(txt)
    return "\n".join(chunks).strip()


def run_ai_analysis(cfg: dict[str, Any], ctx: dict[str, Any], env_map: dict[str, str]) -> tuple[str, str]:
    prompt = (
        "请严格按照 AI_ANALYSIS_RULES.md 的深度根因分析规范，先综合分析下面 JSON 中的全部监控证据"
        "（报错签名、分钟趋势、受影响分组账号池明细、模型白名单缺口、最近异常账号、代理健康状态、容器状态、Sub2API 诊断日志），"
        "用清晰易懂的大白话给出详细的根因分析与处置建议，准备直接播报到运维 QQ 群：\n"
        + json.dumps(ctx, ensure_ascii=False, separators=(",", ":"))
    )
    models: list[tuple[str, list[str]]] = [
        (str(cfg.get("primary_model", "sub2api-local/gpt-6.1-terra")), []),
        (str(cfg.get("fallback_model", "opencode/hy4-flash-free")), ["--variant", "minimal"]),
    ]
    timeout_sec = int(cfg.get("ai_timeout_seconds", 75))

    for model_name, extra_flags in models:
        if not model_name:
            continue
        tmp_data = Path(tempfile.mkdtemp(prefix="opencode-errwatch-"))
        try:
            sub_env = os.environ.copy()
            sub_env["PATH"] = "/root/.opencode/bin:/usr/local/bin:/usr/bin:/bin"
            sub_env["HOME"] = "/root"
            sub_env["XDG_CACHE_HOME"] = sub_env.get("XDG_CACHE_HOME", "/root/.cache")
            sub_env["XDG_DATA_HOME"] = str(tmp_data)
            if env_map.get("SUB2API_CHECK_API_KEY"):
                sub_env["SUB2API_CHECK_API_KEY"] = env_map["SUB2API_CHECK_API_KEY"]

            cmd = [
                "opencode", "run", "--format", "json", "--pure",
                "--dir", str(RUNNER_DIR), "-m", model_name, *extra_flags, prompt,
            ]
            p = subprocess.run(
                cmd, input="", capture_output=True, text=True, timeout=timeout_sec, env=sub_env
            )
            LOGDIR.mkdir(parents=True, exist_ok=True)
            with open(OPENCODE_LOG, "a", encoding="utf-8") as lf:
                lf.write(f"=== {ctx['checked_at_cst']} model={model_name} rc={p.returncode} ===\n")
                if p.stderr:
                    lf.write(p.stderr[:1200] + "\n")
            if p.returncode == 0:
                txt = extract_opencode_text(p.stdout)
                if txt:
                    return txt[:2600], model_name
        except subprocess.TimeoutExpired:
            with open(OPENCODE_LOG, "a", encoding="utf-8") as lf:
                lf.write(f"=== {ctx['checked_at_cst']} model={model_name} TIMEOUT ===\n")
        except Exception as exc:
            with open(OPENCODE_LOG, "a", encoding="utf-8") as lf:
                lf.write(f"=== {ctx['checked_at_cst']} model={model_name} ERR={type(exc).__name__} ===\n")
        finally:
            shutil.rmtree(tmp_data, ignore_errors=True)

    return format_fallback_alert(ctx), "deterministic-fallback"


def translate_err_plain(msg: str) -> str:
    low = (msg or "").lower()
    if "routing configuration unavailable" in low:
        return "路由配置暂时不可用（常见于服务重启/重载或分组可用账号池瞬间归零）"
    if "no selected group" in low:
        return "分组下已经没有可用的健康账号了"
    if "access forbidden" in low or "contact administrator" in low:
        return "上游账号被封禁或停权，接口拒绝访问"
    if "token revoked" in low or "invalid_grant" in low:
        return "OAuth 令牌已失效(401)，需要重登或关闭调度"
    if "insufficient" in low or "balance" in low or "quota" in low:
        return "上游账号欠费/额度耗尽"
    if "too many requests" in low or "rate limit" in low or "usage limit" in low:
        return "上游请求太快或配额触顶触发限流"
    if "first seen here" in low:
        return "上游不认旧对话，只允许从该渠道新开对话"
    if "only allows claude code" in low:
        return "上游仅限 Claude Code 客户端访问"
    if "prohibited" in low or "not supported" in low:
        return "请求了上游禁止或账号模型白名单未同步的模型"
    if "overloaded" in low or "temporarily unavailable" in low or "eof" in low or "interrupted" in low:
        return "上游服务器过载或网络断连抖动"
    return msg[:60] if msg else "未知上游故障"


def format_fallback_alert(ctx: dict[str, Any]) -> str:
    w = ctx["window_5m"]
    sigs = ctx.get("top_error_signatures") or []
    top_lines = []
    for s in sigs[:3]:
        grp = f"{s.get('group_name')}(#{s.get('group_id')})" if s.get("group_id") else s.get("platform")
        plain = translate_err_plain(s.get("upstream_error_message") or s.get("error_message") or "")
        accts = ",".join(f"#{x}" for x in (s.get("account_ids") or [])[:5])
        acct_str = f"，涉及账号 {accts}" if accts else ""
        model_str = f" 模型 {s.get('model')}" if s.get("model") else ""
        top_lines.append(f"{s.get('platform')} 分组「{grp}」{model_str} 报错 {s.get('count')} 次（影响 {s.get('user_count')} 位用户{acct_str}）：{plain}")
    diag_notes = []
    for g in (ctx.get("affected_group_diagnostics") or [])[:3]:
        diag_notes.append(
            f"分组「{g.get('group_name')}(#{g.get('group_id')})」可用 {g.get('usable_now')}/{g.get('active_sched')}，"
            f"限流 {g.get('rate_limited_now')}、临时不可调度 {g.get('temp_unsched_now')}、异常号 {g.get('status_error_cnt')}"
        )
    gap_notes = []
    for gm in (ctx.get("model_whitelist_gaps") or [])[:3]:
        if int(gm.get("missing_model_mapping_cnt") or 0) > 0:
            gap_notes.append(
                f"分组#{gm.get('group_id')} 请求 {gm.get('model')} 时有 {gm.get('missing_model_mapping_cnt')} 个活跃号漏配模型白名单"
                f"（当前支持该模型的可用号仅 {gm.get('usable_supporting_model_cnt')} 个）"
            )
    empty_groups = [f"{g.get('name')}(#{g.get('id')})" for g in (ctx.get("affected_or_empty_groups") or []) if g.get("usable_now", 1) == 0]
    acct_notes = []
    for a in (ctx.get("recent_account_state_changes") or [])[:4]:
        acct_notes.append(f"账号#{a.get('id')}({translate_err_plain(a.get('error_message') or '限流/暂停')})")
    cs = ctx.get("container_status") or {}
    phs = ctx.get("proxy_health_summary") or {}
    ts_short = ctx["checked_at_cst"].replace(" CST", "")
    lines = [
        f"[Sub2API 突发报错深度分析] {ts_short} (AI超时规则兜底)",
        f"1. 现象与影响: 最近{ctx['window_minutes']}分钟有 {w['service_failures']} 次请求真失败（共 {w['total_reqs']} 次请求，失败率 {w['error_rate_pct']}%）",
        "2. 报错拆解: " + ("；".join(top_lines) if top_lines else "短期内服务异常激增"),
    ]
    if diag_notes:
        lines.append("3. 分组池状态: " + "；".join(diag_notes))
    if gap_notes:
        lines.append("4. 模型白名单缺口: " + "；".join(gap_notes))
    if cs.get("restarted_recently"):
        lines.append(f"5. 容器状态: sub2api 容器刚刚重启（已运行 {cs.get('uptime_seconds')} 秒，累计重启 {cs.get('restart_count')} 次）")
    if phs.get("offline_proxy_count"):
        lines.append(f"6. 代理状态: 当前离线代理 {phs['offline_proxy_count']} 个（验证中 {phs.get('verifying_proxy_count', 0)} 个）")
    if empty_groups:
        lines.append("空号预警: 以下分组当前已无可用账号 → " + "、".join(empty_groups[:4]))
    elif acct_notes:
        lines.append("刚变异常的号: " + "；".join(acct_notes))
    return "\n".join(lines)[:1800]


def send_qq(message: str, env_map: dict[str, str], target_gid: int) -> tuple[bool, str]:
    url = env_map.get("QQ_ONEBOT_URL", "").strip()
    token = env_map.get("QQ_ONEBOT_TOKEN", "").strip()
    env_gid = env_map.get("QQ_TARGET_GROUP_ID", str(ALLOWED_GROUP_ID)).strip()
    if int(target_gid) != ALLOWED_GROUP_ID or int(env_gid) != ALLOWED_GROUP_ID:
        return False, f"refused_unauthorized_group:{target_gid}"
    if not url or not token:
        return False, "missing_qq_onebot_config"

    payload = json.dumps({"group_id": ALLOWED_GROUP_ID, "message": message[:3000]}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read(8192).decode("utf-8", errors="replace"))
            if resp.status == 200 and body.get("retcode") == 0:
                return True, f"sent_msg_id={(body.get('data') or {}).get('message_id')}"
            return False, f"onebot_rejected:status={resp.status},retcode={body.get('retcode')}"
    except urllib.error.HTTPError as exc:
        return False, f"onebot_http_{exc.code}"
    except Exception as exc:
        return False, f"onebot_err:{type(exc).__name__}"


DEFAULT_LOW_USABLE_GROUPS: tuple[int, ...] = (6, 15)


def _sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _build_watched_groups_predicate(raw_groups: Any) -> str:
    if raw_groups is None:
        raw_groups = list(DEFAULT_LOW_USABLE_GROUPS)
    g_ids: list[int] = []
    g_names: list[str] = []
    for item in raw_groups:
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            g_ids.append(item)
        elif isinstance(item, str):
            s = item.strip()
            if not s:
                continue
            if s.isdigit():
                g_ids.append(int(s))
            else:
                g_names.append(s)
    clauses: list[str] = []
    if g_ids:
        clauses.append(f"g.id IN ({','.join(str(x) for x in sorted(set(g_ids)))})")
    if g_names:
        clauses.append(f"g.name IN ({','.join(_sql_quote(x) for x in sorted(set(g_names)))})")
    return " OR ".join(clauses)


def collect_watched_groups(cfg: dict[str, Any], ref_utc: dt.datetime) -> list[dict[str, Any]]:
    pred = _build_watched_groups_predicate(cfg.get("low_group_usable_groups"))
    if not pred:
        return []
    ref_iso = ref_utc.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return pg_query_json(
        f"""
        SELECT
          g.id AS group_id,
          g.name AS group_name,
          g.platform,
          COUNT(ag.account_id) FILTER (WHERE a.deleted_at IS NULL)::int AS total_accts,
          COUNT(ag.account_id) FILTER (
            WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable IS TRUE
              AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= TIMESTAMPTZ '{ref_iso}')
              AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= TIMESTAMPTZ '{ref_iso}')
              AND (a.overload_until IS NULL OR a.overload_until <= TIMESTAMPTZ '{ref_iso}')
          )::int AS usable_now,
          COUNT(ag.account_id) FILTER (
            WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable IS TRUE
              AND a.rate_limit_reset_at IS NOT NULL AND a.rate_limit_reset_at > TIMESTAMPTZ '{ref_iso}'
          )::int AS rate_limited_now,
          COUNT(ag.account_id) FILTER (
            WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable IS TRUE
              AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= TIMESTAMPTZ '{ref_iso}')
              AND (
                (a.temp_unschedulable_until IS NOT NULL AND a.temp_unschedulable_until > TIMESTAMPTZ '{ref_iso}')
                OR (a.overload_until IS NOT NULL AND a.overload_until > TIMESTAMPTZ '{ref_iso}')
              )
          )::int AS temp_unsched_now,
          COUNT(ag.account_id) FILTER (
            WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable IS FALSE
          )::int AS paused_now,
          COUNT(ag.account_id) FILTER (
            WHERE a.deleted_at IS NULL AND a.status <> 'active'
          )::int AS error_now,
          to_char(
            MIN(a.rate_limit_reset_at) FILTER (
              WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable IS TRUE
                AND a.rate_limit_reset_at > TIMESTAMPTZ '{ref_iso}'
            ) AT TIME ZONE 'Asia/Shanghai',
            'MM-DD HH24:MI'
          ) AS earliest_rl_reset_cst
        FROM groups g
        LEFT JOIN account_groups ag ON ag.group_id = g.id
        LEFT JOIN accounts a ON a.id = ag.account_id
        WHERE g.deleted_at IS NULL
          AND g.status = 'active'
          AND ({pred})
        GROUP BY g.id, g.name, g.platform
        ORDER BY g.id ASC
        """
    )


def evaluate_low_group_usable(
    cfg: dict[str, Any],
    groups: list[dict[str, Any]],
    state: dict[str, Any],
    now_ts: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]], bool]:
    threshold = int(cfg.get("low_group_usable_threshold", 50))
    recovery_threshold = max(threshold, int(cfg.get("low_group_usable_recovery_threshold", threshold + 5)))
    recovery_consecutive = max(1, int(cfg.get("low_group_usable_recovery_consecutive", 2)))
    cooldown_sec = max(60, int(cfg.get("low_group_usable_cooldown_minutes", 30)) * 60)
    notify_recovery = bool(cfg.get("low_group_usable_notify_recovery", True))

    prev_map = state.get("low_group_usable")
    if not isinstance(prev_map, dict):
        prev_map = {}
    new_map: dict[str, dict[str, Any]] = {}
    for k, v in prev_map.items():
        if isinstance(v, dict):
            new_map[str(k)] = dict(v)

    to_alert: list[dict[str, Any]] = []
    to_recover: list[dict[str, Any]] = []
    changed = False

    for g in groups:
        gid_key = str(g.get("group_id"))
        usable = int(g.get("usable_now") or 0)
        entry = dict(new_map.get(gid_key) or {"in_alert": False, "last_alert_ts": 0, "recover_streak": 0})
        in_alert = bool(entry.get("in_alert", False))
        last_alert_ts = int(entry.get("last_alert_ts", 0) or 0)
        recover_streak = int(entry.get("recover_streak", 0) or 0)
        prev_entry = dict(entry)

        if usable < threshold:
            entry["recover_streak"] = 0
            if not in_alert or (now_ts - last_alert_ts) >= cooldown_sec:
                to_alert.append(g)
                entry["in_alert"] = True
                entry["last_alert_ts"] = now_ts
        elif in_alert:
            if usable >= recovery_threshold:
                recover_streak += 1
                if recover_streak >= recovery_consecutive:
                    if notify_recovery:
                        to_recover.append(g)
                    entry["in_alert"] = False
                    entry["recover_streak"] = 0
                else:
                    entry["recover_streak"] = recover_streak
            else:
                entry["recover_streak"] = 0
        else:
            entry["recover_streak"] = 0

        entry["last_usable"] = usable
        entry["name"] = str(g.get("group_name") or "")
        new_map[gid_key] = entry
        if entry != prev_entry:
            changed = True

    return to_alert, to_recover, new_map, changed


def _format_group_usable_line(g: dict[str, Any], include_reset: bool) -> str:
    details = [f"限流 {int(g.get('rate_limited_now') or 0)}"]
    temp_cnt = int(g.get("temp_unsched_now") or 0)
    if temp_cnt > 0:
        details.append(f"临时不可调度 {temp_cnt}")
    details.append(f"暂停 {int(g.get('paused_now') or 0)}")
    details.append(f"失效 {int(g.get('error_now') or 0)}")
    detail_str = "｜".join(details)
    if include_reset and g.get("earliest_rl_reset_cst"):
        detail_str += f"，最早解封 {g['earliest_rl_reset_cst']}"
    return (
        f"- 「{g.get('group_name')}」(#{g.get('group_id')}): "
        f"可用 {int(g.get('usable_now') or 0)} / 总量 {int(g.get('total_accts') or 0)}（{detail_str}）"
    )


def format_low_group_usable_alert(groups: list[dict[str, Any]], threshold: int, ts_short: str) -> str:
    lines = [
        f"[Sub2API 分组可用账号不足提醒] {ts_short}",
        f"触发条件: 重点分组可用账号 < {threshold}",
        "异常分组:",
    ]
    for g in groups:
        lines.append(_format_group_usable_line(g, include_reset=True))
    lines.append("处理建议: 请关注限流解封节奏或补充可用账号，避免高峰期可用池打空。")
    return "\n".join(lines)[:1500]


def format_low_group_usable_recovery(groups: list[dict[str, Any]], recovery_threshold: int, ts_short: str) -> str:
    lines = [
        f"[Sub2API 分组可用账号已恢复] {ts_short}",
        f"恢复条件: 可用账号已回升至 >= {recovery_threshold}",
        "恢复分组:",
    ]
    for g in groups:
        lines.append(_format_group_usable_line(g, include_reset=False))
    return "\n".join(lines)[:1500]


def run_low_group_usable_check(
    cfg: dict[str, Any],
    state: dict[str, Any],
    ref_utc: dt.datetime,
    now_ts: int,
    env_map: dict[str, str],
    dry_run: bool,
) -> dict[str, Any]:
    if not bool(cfg.get("low_group_usable_enabled", True)):
        return {"enabled": False, "action": "disabled"}

    groups = collect_watched_groups(cfg, ref_utc)
    if not groups:
        return {"enabled": True, "action": "no_groups"}

    threshold = int(cfg.get("low_group_usable_threshold", 50))
    recovery_threshold = max(threshold, int(cfg.get("low_group_usable_recovery_threshold", threshold + 5)))
    to_alert, to_recover, new_map, state_changed = evaluate_low_group_usable(cfg, groups, state, now_ts)
    ts_short = ref_utc.astimezone(CST).strftime("%Y-%m-%d %H:%M:%S")
    target_gid = int(cfg.get("qq_target_group_id", ALLOWED_GROUP_ID))

    if dry_run:
        return {
            "enabled": True,
            "action": "dry_run",
            "groups": [
                {"group_id": g.get("group_id"), "group_name": g.get("group_name"), "usable_now": g.get("usable_now"), "total_accts": g.get("total_accts")}
                for g in groups
            ],
            "alert_group_ids": [g.get("group_id") for g in to_alert],
            "recover_group_ids": [g.get("group_id") for g in to_recover],
            "alert_preview": format_low_group_usable_alert(to_alert, threshold, ts_short) if to_alert else "",
            "recover_preview": format_low_group_usable_recovery(to_recover, recovery_threshold, ts_short) if to_recover else "",
        }

    actions: list[str] = []
    send_failed = False
    if to_alert:
        msg = format_low_group_usable_alert(to_alert, threshold, ts_short)
        ok, qq_res = send_qq(msg, env_map, target_gid)
        append_log(f"[{ts_short} CST] LOW_GROUP_USABLE groups={[g.get('group_id') for g in to_alert]} qq_ok={ok} ({qq_res})")
        if ok:
            actions.append("alerted")
        else:
            send_failed = True
    if to_recover:
        msg = format_low_group_usable_recovery(to_recover, recovery_threshold, ts_short)
        ok, qq_res = send_qq(msg, env_map, target_gid)
        append_log(f"[{ts_short} CST] GROUP_USABLE_RECOVERED groups={[g.get('group_id') for g in to_recover]} qq_ok={ok} ({qq_res})")
        if ok:
            actions.append("recovered")
        else:
            send_failed = True

    if state_changed and not send_failed:
        state["low_group_usable"] = new_map
        save_json_atomic(STATE_PATH, state, 0o600)
    elif send_failed:
        # Keep non-transition metadata intact without swallowing alert/recovery retry on next tick
        return {"enabled": True, "action": "qq_send_failed", "alert_group_ids": [g.get("group_id") for g in to_alert]}

    return {
        "enabled": True,
        "action": "+".join(actions) if actions else "ok",
        "alert_group_ids": [g.get("group_id") for g in to_alert],
        "recover_group_ids": [g.get("group_id") for g in to_recover],
    }


def is_daily_relogin_lock_held(lock_path: Path = DAILY_RELOGIN_LOCK_PATH) -> bool:
    """Return True if daily_relogin (full batch or VIP fast-lane) currently holds its lock."""
    if fcntl is None or not lock_path.exists():
        return False
    try:
        fd = os.open(str(lock_path), os.O_RDONLY)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(fd)


def trigger_vip_relogin_service(service_name: str = VIP_RELOGIN_SERVICE) -> tuple[bool, str]:
    """Start the detached oneshot VIP relogin systemd unit without blocking error_watch."""
    try:
        st = subprocess.run(
            ["systemctl", "is-active", service_name],
            text=True,
            capture_output=True,
            timeout=5,
        )
        if st.stdout.strip() in ("active", "activating"):
            return True, "already_active"
        proc = subprocess.run(
            ["systemctl", "start", "--no-block", service_name],
            text=True,
            capture_output=True,
            timeout=10,
        )
        if proc.returncode == 0:
            return True, "started"
        return False, (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()[:120]
    except Exception as exc:
        return False, f"{type(exc).__name__}:{str(exc)[:100]}"


def _build_vip_auto_relogin_note(
    alerts: list[dict[str, Any]],
    due_items: list[dict[str, Any]],
    skipped_items: list[dict[str, Any]],
    dispatch_mode: str,
) -> str:
    alerted_biz_ids = {
        int(ev["account_id"])
        for ev in alerts
        if ev.get("scope") == "account"
        and ev.get("category") == "Business"
        and any(f.get("fault_kind") == "error" for f in (ev.get("faults") or []))
    }
    if not alerted_biz_ids:
        return ""
    parts: list[str] = []
    due_in_alert = [int(d["account_id"]) for d in due_items if int(d["account_id"]) in alerted_biz_ids]
    if due_in_alert:
        ids_str = "、".join(f"#{i}" for i in due_in_alert)
        if dispatch_mode == "preempt_queued":
            parts.append(f"已将 {ids_str} 加入优先插队队列（当前全量补登运行中，将在下一槽位优先补登）")
        elif dispatch_mode == "started":
            parts.append(f"已立即触发 Business 401 自动补登（{ids_str}），完成后群内播报结果")
        else:
            parts.append(f"已登记 Business 401 自动补登（{ids_str}）")
    missing_in_alert = [
        int(s["account_id"])
        for s in skipped_items
        if s.get("reason") == "credentials_missing" and int(s["account_id"]) in alerted_biz_ids
    ]
    if missing_in_alert:
        parts.append("、".join(f"#{i}" for i in missing_in_alert) + " 未配置本地重登凭据，需人工补登")
    cap_in_alert = [
        int(s["account_id"])
        for s in skipped_items
        if s.get("reason") == "daily_cap_reached" and int(s["account_id"]) in alerted_biz_ids
    ]
    if cap_in_alert:
        parts.append("、".join(f"#{i}" for i in cap_in_alert) + " 已达 24h 自动补登上限，暂停自动重试以防风控")
    return "；".join(parts)


def run_vip_account_watch(
    cfg: dict[str, Any],
    state: dict[str, Any],
    ref_utc: dt.datetime,
    now_ts: int,
    env_map: dict[str, str],
    dry_run: bool,
) -> dict[str, Any]:
    if not bool(cfg.get("vip_watch_enabled", True)):
        return {"enabled": False, "action": "disabled"}

    accounts = vip_watch.collect_vip_accounts(cfg, ref_utc, pg_query_json)
    is_live = abs((dt.datetime.now(dt.timezone.utc) - ref_utc).total_seconds()) < 180
    siwc_status = vip_watch.collect_siwc_gateway_status(cfg) if is_live else None
    summary = vip_watch.summarize_vip_health(accounts, siwc_status, cfg, now_ts)
    prev_vip_state = state.get("vip_account_watch")
    alerts, recoveries, new_vip_state, state_changed, baseline_seeded_now = vip_watch.evaluate_vip_watch(
        cfg, accounts, siwc_status, prev_vip_state, now_ts
    )
    ts_short = ref_utc.astimezone(CST).strftime("%Y-%m-%d %H:%M:%S")
    target_gid = int(cfg.get("qq_target_group_id", ALLOWED_GROUP_ID))

    # Plan Business 401 instant auto-relogin (never touches non-Business, non-401, banned, or missing-cred accounts)
    mailbox_emails = vip_watch.load_relogin_mailbox_emails()
    relogin_qstate = load_json(vip_watch.DEFAULT_RELOGIN_QUEUE_STATE_PATH, {})
    pending_items = list_vip_relogin_items(queue_path=DEFAULT_VIP_QUEUE_PATH) if is_live else []
    # Prune queued IDs whose account is no longer in error status
    err_ids_now = {int(a["id"]) for a in accounts if str(a.get("status") or "").lower() == "error"}
    stale_q_ids = [int(it["account_id"]) for it in pending_items if int(it["account_id"]) not in err_ids_now]
    if stale_q_ids and is_live and not dry_run:
        remove_vip_relogin_ids(stale_q_ids, queue_path=DEFAULT_VIP_QUEUE_PATH)
        pending_items = [it for it in pending_items if int(it["account_id"]) in err_ids_now]
    pending_ids = {int(it["account_id"]) for it in pending_items}

    due_relogin, new_auto_state, skipped_relogin = vip_watch.plan_vip_auto_relogin(
        cfg,
        accounts,
        prev_vip_state,
        now_ts=now_ts,
        mailbox_emails=mailbox_emails,
        relogin_queue_state=relogin_qstate,
        pending_queue_ids=pending_ids,
    )
    if new_auto_state != ((prev_vip_state or {}).get("auto_relogin") or {}):
        state_changed = True
    new_vip_state["auto_relogin"] = new_auto_state

    if dry_run:
        note_preview = _build_vip_auto_relogin_note(alerts, due_relogin, skipped_relogin, "started")
        return {
            "enabled": True,
            "action": "dry_run",
            "baseline_seeded_now": baseline_seeded_now,
            "summary": summary,
            "alert_count": len(alerts),
            "recovery_count": len(recoveries),
            "auto_relogin_due_ids": [d["account_id"] for d in due_relogin],
            "auto_relogin_skipped": skipped_relogin,
            "pending_queue_ids": sorted(pending_ids),
            "alert_preview": vip_watch.format_vip_alert_message(alerts, summary, ts_short, auto_relogin_note=note_preview) if alerts else "",
            "recovery_preview": vip_watch.format_vip_recovery_message(recoveries, summary, ts_short) if recoveries else "",
        }

    actions: list[str] = []
    dispatch_mode = ""
    if is_live and bool(cfg.get("vip_watch_auto_relogin_enabled", True)):
        if due_relogin:
            enqueue_vip_relogin(due_relogin, queue_path=DEFAULT_VIP_QUEUE_PATH, now_ts=float(now_ts))
            pending_ids.update(int(d["account_id"]) for d in due_relogin)
        if pending_ids:
            if is_daily_relogin_lock_held():
                dispatch_mode = "preempt_queued"
                if due_relogin:
                    append_log(
                        f"[{ts_short} CST] VIP_AUTO_RELOGIN_PREEMPT_QUEUED ids={[d['account_id'] for d in due_relogin]}"
                    )
                    actions.append("auto_relogin_preempt_queued")
            else:
                ok_trig, trig_detail = trigger_vip_relogin_service()
                dispatch_mode = "started" if ok_trig else "trigger_failed"
                append_log(
                    f"[{ts_short} CST] VIP_AUTO_RELOGIN_DISPATCH ids={sorted(pending_ids)} ok={ok_trig} ({trig_detail})"
                )
                actions.append("auto_relogin_started" if ok_trig else "auto_relogin_trigger_failed")

    send_failed = False
    if alerts:
        auto_note = _build_vip_auto_relogin_note(alerts, due_relogin, skipped_relogin, dispatch_mode)
        msg = vip_watch.format_vip_alert_message(alerts, summary, ts_short, auto_relogin_note=auto_note)
        ok, qq_res = send_qq(msg, env_map, target_gid)
        append_log(
            f"[{ts_short} CST] VIP_ALERT count={len(alerts)} "
            f"biz={summary['business_healthy']}/{summary['business_total']} "
            f"fj={summary['fenjue_healthy']}/{summary['fenjue_total']} "
            f"siwc={summary['siwc_pool_healthy']}/{summary['siwc_pool_total']} qq_ok={ok} ({qq_res})"
        )
        if ok:
            actions.append("alerted")
        else:
            send_failed = True
    if recoveries:
        msg = vip_watch.format_vip_recovery_message(recoveries, summary, ts_short)
        ok, qq_res = send_qq(msg, env_map, target_gid)
        append_log(f"[{ts_short} CST] VIP_RECOVERED count={len(recoveries)} qq_ok={ok} ({qq_res})")
        if ok:
            actions.append("recovered")
        else:
            send_failed = True

    if send_failed:
        # Still persist auto_relogin trigger timestamps if we already enqueued/dispatched
        if due_relogin:
            persisted_vip = dict(prev_vip_state) if isinstance(prev_vip_state, dict) else {}
            persisted_vip["auto_relogin"] = new_auto_state
            state["vip_account_watch"] = persisted_vip
            save_json_atomic(STATE_PATH, state, 0o600)
        return {"enabled": True, "action": "qq_send_failed", "alert_count": len(alerts), "recovery_count": len(recoveries)}

    if baseline_seeded_now or state_changed:
        state["vip_account_watch"] = new_vip_state
        save_json_atomic(STATE_PATH, state, 0o600)
        if baseline_seeded_now:
            append_log(
                f"[{ts_short} CST] VIP_BASELINE_SEEDED "
                f"biz={summary['business_healthy']}/{summary['business_total']} "
                f"fj={summary['fenjue_healthy']}/{summary['fenjue_total']} "
                f"siwc={summary['siwc_pool_healthy']}/{summary['siwc_pool_total']}"
            )
            actions.append("baseline_seeded")

    return {
        "enabled": True,
        "action": "+".join(actions) if actions else "ok",
        "summary": summary,
        "alert_count": len(alerts),
        "recovery_count": len(recoveries),
        "auto_relogin_due_ids": [d["account_id"] for d in due_relogin],
        "dispatch_mode": dispatch_mode,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Sub2API Error Burst Monitor")
    parser.add_argument("--dry-run", action="store_true", help="Analyze without mutating state or sending QQ")
    parser.add_argument("--at", type=str, default=None, help="Historical ISO timestamp to replay (e.g. 2026-12-02T18:02:00+08:00)")
    parser.add_argument("--force-ai", action="store_true", help="Force running AI analysis in dry-run even below threshold")
    args = parser.parse_args()

    cfg = load_json(CONFIG_PATH, {})
    if not cfg.get("enabled", True) and not args.dry_run:
        return 0

    lock_f = open(LOCK_PATH, "w")
    if fcntl is not None:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            append_log(f"[{dt.datetime.now(CST).isoformat(timespec='seconds')}] skipped_lock_busy")
            return 0

    try:
        ref_utc = dt.datetime.fromisoformat(args.at).astimezone(dt.timezone.utc) if args.at else dt.datetime.now(dt.timezone.utc)
        now_ts = int(ref_utc.timestamp())
        env_map = load_env_file(ENV_PATH)
        state = load_json(STATE_PATH, {
            "in_burst": False, "last_alert_ts": 0, "last_alert_fails": 0,
            "last_dominant_sig": "", "clear_streak": 0, "last_p0_event_id": 0,
        })

        ctx = collect_metrics(cfg, ref_utc)
        should_alert, should_recover, reason = evaluate_trigger(cfg, ctx, state, now_ts)

        if args.dry_run:
            print(f"[DRY-RUN] trigger={should_alert} recover={should_recover} reason={reason}")
            print("Window:", json.dumps(ctx["window_5m"], ensure_ascii=False))
            lg_res = run_low_group_usable_check(cfg, state, ref_utc, now_ts, env_map, dry_run=True)
            print("LowGroupUsable:", json.dumps(lg_res, ensure_ascii=False))
            vip_res = run_vip_account_watch(cfg, state, ref_utc, now_ts, env_map, dry_run=True)
            print("VipAccountWatch:", json.dumps(vip_res, ensure_ascii=False))
            if should_alert or args.force_ai:
                txt, model_used = run_ai_analysis(cfg, ctx, env_map)
                print(f"\n--- AI OUTPUT ({model_used}) ---\n{txt}")
            return 0

        if should_alert:
            save_json_atomic(CONTEXT_PATH, ctx, 0o600)
            alert_text, model_used = run_ai_analysis(cfg, ctx, env_map)
            ok, qq_res = send_qq(alert_text, env_map, int(cfg.get("qq_target_group_id", ALLOWED_GROUP_ID)))
            alerts = ctx.get("recent_ops_alerts") or []
            max_p0 = max([int(a.get("id", 0)) for a in alerts] + [int(state.get("last_p0_event_id", 0))])
            state.update({
                "in_burst": True,
                "last_alert_ts": now_ts,
                "last_alert_fails": int(ctx["window_5m"]["service_failures"]),
                "last_dominant_sig": dominant_signature(ctx),
                "clear_streak": 0,
                "last_p0_event_id": max_p0,
                "last_model": model_used,
            })
            save_json_atomic(STATE_PATH, state, 0o600)
            append_log(f"[{ctx['checked_at_cst']}] ALERT reason={reason} model={model_used} qq_ok={ok} ({qq_res})")
        elif should_recover:
            w = ctx["window_5m"]
            rec_msg = (
                f"[Sub2API 报错已恢复正常] {ctx['checked_at_cst'].replace(' CST', '')}\n"
                f"最近{ctx['window_minutes']}分钟恢复平稳，仅失败 {w['service_failures']} 次（共 {w['total_reqs']} 次请求，失败率 {w['error_rate_pct']}%）"
            )
            ok, qq_res = send_qq(rec_msg, env_map, int(cfg.get("qq_target_group_id", ALLOWED_GROUP_ID)))
            state.update({"in_burst": False, "clear_streak": 0})
            save_json_atomic(STATE_PATH, state, 0o600)
            append_log(f"[{ctx['checked_at_cst']}] RECOVERED reason={reason} qq_ok={ok} ({qq_res})")
        else:
            # State maintenance for cooldown/clearing without sending QQ
            w = ctx["window_5m"]
            if state.get("in_burst"):
                if int(w.get("service_failures", 0)) <= int(cfg.get("recovery_clear_threshold", 3)):
                    state["clear_streak"] = int(state.get("clear_streak", 0)) + 1
                else:
                    state["clear_streak"] = 0
                save_json_atomic(STATE_PATH, state, 0o600)
            elif not STATE_PATH.exists():
                save_json_atomic(STATE_PATH, state, 0o600)
            append_log(f"[{ctx['checked_at_cst']}] OK {reason}")

        try:
            run_low_group_usable_check(cfg, state, ref_utc, now_ts, env_map, dry_run=False)
        except Exception as exc:
            append_log(f"[{ctx['checked_at_cst']}] LOW_GROUP_USABLE_ERR {type(exc).__name__}:{str(exc)[:120]}")
        try:
            run_vip_account_watch(cfg, state, ref_utc, now_ts, env_map, dry_run=False)
        except Exception as exc:
            append_log(f"[{ctx['checked_at_cst']}] VIP_WATCH_ERR {type(exc).__name__}:{str(exc)[:120]}")
        return 0
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
        lock_f.close()


if __name__ == "__main__":
    raise SystemExit(main())
