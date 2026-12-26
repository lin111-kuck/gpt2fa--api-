#!/usr/bin/env python3
"""1-minute VIP account watcher (Business OAuth accounts + 焚诀 / siwc-gateway pool).

Detects and immediately alerts via QQ group on:
- Account crash / auth failure (status != active, e.g. 401 Token revoked, 403, disabled)
- Degradation (降智: account_quality_states / scheduled_test_results state_degraded / unexpected group drop)
- Temporary unschedulable / overload cooldown
- Rate limit / quota exhaustion (optional, clearly tagged separately from crash)
- Pool-mode API-key upstream failures (401/403, No available SIWC account, sustained 5xx burst)
- Underlying siwc-gateway health & per-slot status (gateway_down, refresh_failed, ineligible, usage_limit, etc.)
"""
from __future__ import annotations

import datetime as dt
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from common.io_utils import redact_secrets
from common.quarantine import load_quarantine_group_filter, sql_account_not_in_quarantine_groups

CST = dt.timezone(dt.timedelta(hours=8))

DEFAULT_VIP_PLAN_PATTERNS: tuple[str, ...] = ("business",)
DEFAULT_VIP_ACCOUNT_IDS: tuple[int, ...] = (2041,)
DEFAULT_VIP_NAME_PATTERNS: tuple[str, ...] = ("焚诀",)
DEFAULT_SIWC_STATUS_URL = "http://127.0.0.1:18329/admin/status"
DEFAULT_SIWC_HEALTH_URL = "http://127.0.0.1:18329/healthz"
DEFAULT_SIWC_CONFIG_PATH = "/opt/siwc-gateway/config.json"
DEFAULT_RELOGIN_CFG_PATH = Path("/etc/sub2api-login/relogin.json")
DEFAULT_RELOGIN_QUEUE_STATE_PATH = Path("/var/log/sub2api-daily-relogin/relogin-queue-state.json")

FAULT_SEVERITY_ORDER = ("error", "degraded", "api_burst", "temp_unsched", "rate_limited")

VIP_RELOGIN_401_MARKERS: tuple[str, ...] = (
    "401",
    "token revoked",
    "invalid_grant",
    "invalidated oauth",
    "unauthorized",
    "refresh_token_reused",
    "invalid_token",
    "token expired",
)
VIP_RELOGIN_BAN_MARKERS: tuple[str, ...] = (
    "account_deactivated",
    "account_disabled",
    "user_deactivated",
    "user_disabled",
    "account_suspended",
    "account_deleted",
    "deleted_account",
    "account_terminated",
    "user_suspended",
    "organization_disabled",
)

SIWC_REASON_ZH: dict[str, str] = {
    "refresh_failed": "Token 刷新失败(疑似401失效)",
    "ineligible": "订阅共享资格失效(ineligible)",
    "usage_limit": "SIWC 额度已打满(usage_limit)",
    "rate_limited": "SIWC 触发限流(429)",
    "transport_error": "上游 5xx / 代理传输异常",
}


def _sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _parse_iso_ts(val: Any) -> float | None:
    if not val or not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return dt.datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def _fmt_iso_cst(val: Any) -> str:
    ts = _parse_iso_ts(val)
    if ts is None:
        return ""
    return dt.datetime.fromtimestamp(ts, tz=CST).strftime("%m-%d %H:%M")


def _clean_text(val: Any, limit: int = 160) -> str:
    if not val:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(val)).strip()
    return redact_secrets(s, limit=limit)


def build_vip_match_predicate(cfg: dict[str, Any], alias: str = "a") -> str:
    clauses: list[str] = []

    raw_ids = cfg.get("vip_watch_account_ids", list(DEFAULT_VIP_ACCOUNT_IDS))
    ids = sorted({int(x) for x in (raw_ids or []) if isinstance(x, int) and not isinstance(x, bool) or (isinstance(x, str) and x.strip().isdigit())})
    if ids:
        clauses.append(f"{alias}.id IN ({','.join(str(x) for x in ids)})")

    raw_plans = cfg.get("vip_watch_plan_patterns", list(DEFAULT_VIP_PLAN_PATTERNS))
    for pat in (raw_plans or []):
        s = str(pat or "").strip()
        if not s:
            continue
        q = _sql_quote(f"%{s}%")
        clauses.append(
            f"(coalesce({alias}.credentials->>'plan_type', '') ILIKE {q} "
            f"OR coalesce({alias}.credentials->>'chatgpt_plan_type', '') ILIKE {q})"
        )

    raw_names = cfg.get("vip_watch_name_patterns", list(DEFAULT_VIP_NAME_PATTERNS))
    for pat in (raw_names or []):
        s = str(pat or "").strip()
        if not s:
            continue
        q = _sql_quote(f"%{s}%")
        clauses.append(f"({alias}.name ILIKE {q})")

    return " OR ".join(clauses)


def classify_vip_category(acct: dict[str, Any], cfg: dict[str, Any]) -> str:
    name = str(acct.get("name") or "")
    aid = int(acct.get("id") or 0)
    plan = f"{acct.get('plan_type') or ''} {acct.get('chatgpt_plan_type') or ''}".lower()

    raw_ids = cfg.get("vip_watch_account_ids", list(DEFAULT_VIP_ACCOUNT_IDS))
    explicit_ids = {int(x) for x in (raw_ids or []) if isinstance(x, int) and not isinstance(x, bool) or (isinstance(x, str) and x.strip().isdigit())}
    raw_names = [str(x).strip().lower() for x in (cfg.get("vip_watch_name_patterns", list(DEFAULT_VIP_NAME_PATTERNS)) or []) if str(x).strip()]
    if aid in explicit_ids or any(p in name.lower() for p in raw_names):
        return "焚诀"
    raw_plans = [str(x).strip().lower() for x in (cfg.get("vip_watch_plan_patterns", list(DEFAULT_VIP_PLAN_PATTERNS)) or []) if str(x).strip()]
    if any(p in plan for p in raw_plans):
        return "Business"
    return "重点号"


def collect_vip_accounts(
    cfg: dict[str, Any],
    ref_utc: dt.datetime,
    pg_query_fn: Callable[[str], Any],
) -> list[dict[str, Any]]:
    match_pred = build_vip_match_predicate(cfg, alias="a")
    if not match_pred:
        return []

    q_ids, q_names = load_quarantine_group_filter(cfg)
    not_quarantined = sql_account_not_in_quarantine_groups("a", q_ids, q_names)
    ref_iso = ref_utc.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    err_min = max(1, int(cfg.get("vip_watch_error_lookback_minutes", 3)))
    deg_min = max(15, int(cfg.get("vip_watch_degrade_result_lookback_minutes", 120)))

    rows = pg_query_fn(
        f"""
        SELECT
          a.id,
          a.name,
          a.platform,
          a.type,
          a.status,
          a.schedulable,
          a.proxy_id,
          coalesce(a.credentials->>'plan_type', '') AS plan_type,
          coalesce(a.credentials->>'chatgpt_plan_type', '') AS chatgpt_plan_type,
          coalesce(a.credentials->>'email', '') AS email,
          ((a.credentials->>'pool_mode') = 'true') AS pool_mode,
          (rc.account_id IS NOT NULL) AS has_reauth_cfg,
          coalesce(rc.login_email, '') AS reauth_login_email,
          rc.updated_at AS reauth_updated_at,
          (coalesce(rc.password_ciphertext, '') <> '') AS has_pw,
          (coalesce(rc.totp_secret_ciphertext, '') <> '') AS has_totp,
          (coalesce(rc.otp_url_ciphertext, '') <> '') AS has_otp_url,
          left(regexp_replace(coalesce(a.error_message, ''), E'[\\r\\n\\t]+', ' ', 'g'), 180) AS error_message,
          left(regexp_replace(coalesce(a.temp_unschedulable_reason, ''), E'[\\r\\n\\t]+', ' ', 'g'), 160) AS temp_unschedulable_reason,
          a.temp_unschedulable_until,
          a.overload_until,
          a.rate_limit_reset_at,
          to_char(a.updated_at AT TIME ZONE 'Asia/Shanghai', 'MM-DD HH24:MI:SS') AS updated_cst,
          COALESCE(
            (SELECT array_agg(g.id ORDER BY g.id)
             FROM account_groups ag JOIN groups g ON g.id = ag.group_id
             WHERE ag.account_id = a.id AND g.deleted_at IS NULL AND g.status = 'active'),
            ARRAY[]::bigint[]
          ) AS active_group_ids,
          COALESCE(
            (SELECT array_agg(g.name ORDER BY g.id)
             FROM account_groups ag JOIN groups g ON g.id = ag.group_id
             WHERE ag.account_id = a.id AND g.deleted_at IS NULL AND g.status = 'active'),
            ARRAY[]::text[]
          ) AS active_group_names,
          EXISTS (
            SELECT 1 FROM scheduled_test_plans p
            JOIN account_quality_states q ON q.plan_id = p.id
            WHERE p.account_id = a.id
          ) AS quality_degraded,
          (SELECT q.state->>'action'
           FROM scheduled_test_plans p
           JOIN account_quality_states q ON q.plan_id = p.id
           WHERE p.account_id = a.id
           ORDER BY p.id DESC LIMIT 1) AS quality_state_action,
          (SELECT q.state->>'retest_after'
           FROM scheduled_test_plans p
           JOIN account_quality_states q ON q.plan_id = p.id
           WHERE p.account_id = a.id
           ORDER BY p.id DESC LIMIT 1) AS quality_retest_after,
          (SELECT json_build_object(
              'id', r.id,
              'status', r.status,
              'error_message', coalesce(r.error_message, ''),
              'quality_action', coalesce(r.quality_action, ''),
              'verdict', coalesce(r.quality_judgment->>'verdict', ''),
              'reason', left(coalesce(r.quality_judgment->>'reason', ''), 160),
              'ts_cst', to_char(r.created_at AT TIME ZONE 'Asia/Shanghai', 'MM-DD HH24:MI:SS')
           )
           FROM scheduled_test_results r
           JOIN scheduled_test_plans p ON p.id = r.plan_id
           WHERE p.account_id = a.id
             AND r.status <> 'skipped'
             AND coalesce(r.quality_action, '') <> 'inconclusive'
             AND r.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{deg_min} minutes'
             AND r.created_at <= TIMESTAMPTZ '{ref_iso}'
           ORDER BY r.created_at DESC
           LIMIT 1) AS latest_quality_result,
          (SELECT json_build_object(
              'auth_err_cnt', COUNT(*) FILTER (
                WHERE (e.status_code IN (401, 403) OR e.upstream_status_code IN (401, 403))
                  AND NOT (e.error_owner = 'client' AND e.status_code IN (400, 401, 403))
              )::int,
              'auth_sample', left(regexp_replace(COALESCE(
                MAX(coalesce(NULLIF(e.upstream_error_message, ''), e.error_message)) FILTER (
                  WHERE (e.status_code IN (401, 403) OR e.upstream_status_code IN (401, 403))
                    AND NOT (e.error_owner = 'client' AND e.status_code IN (400, 401, 403))
                ), ''
              ), E'[\\r\\n\\t]+', ' ', 'g'), 140),
              'pool_unavail_cnt', COUNT(*) FILTER (
                WHERE coalesce(e.error_message, '') ILIKE '%No available SIWC account%'
                   OR coalesce(e.upstream_error_message, '') ILIKE '%No available SIWC account%'
                   OR coalesce(e.error_message, '') ILIKE '%connection refused%'
                   OR coalesce(e.error_message, '') ILIKE '%lookup siwc-gateway%'
              )::int,
              'pool_unavail_sample', left(regexp_replace(COALESCE(
                MAX(coalesce(NULLIF(e.upstream_error_message, ''), e.error_message)) FILTER (
                  WHERE coalesce(e.error_message, '') ILIKE '%No available SIWC account%'
                     OR coalesce(e.upstream_error_message, '') ILIKE '%No available SIWC account%'
                     OR coalesce(e.error_message, '') ILIKE '%connection refused%'
                     OR coalesce(e.error_message, '') ILIKE '%lookup siwc-gateway%'
                ), ''
              ), E'[\\r\\n\\t]+', ' ', 'g'), 140),
              'err_5xx_cnt', COUNT(*) FILTER (
                WHERE e.status_code >= 500
              )::int,
              'err_5xx_sample', left(regexp_replace(COALESCE(
                MAX(coalesce(NULLIF(e.upstream_error_message, ''), e.error_message)) FILTER (WHERE e.status_code >= 500), ''
              ), E'[\\r\\n\\t]+', ' ', 'g'), 140)
           )
           FROM ops_error_logs e
           WHERE e.account_id = a.id
             AND e.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{err_min} minutes'
             AND e.created_at <= TIMESTAMPTZ '{ref_iso}') AS recent_err_stats,
          (SELECT COUNT(*)::int
           FROM usage_logs u
           WHERE u.account_id = a.id
             AND u.created_at > TIMESTAMPTZ '{ref_iso}' - INTERVAL '{err_min} minutes'
             AND u.created_at <= TIMESTAMPTZ '{ref_iso}') AS recent_ok_cnt
        FROM accounts a
        LEFT JOIN openai_oauth_reauth_configs rc ON rc.account_id = a.id
        WHERE a.deleted_at IS NULL
          AND {not_quarantined}
          AND ({match_pred})
        ORDER BY a.id ASC
        """
    )

    for row in rows:
        row["error_message"] = _clean_text(row.get("error_message"), 180)
        row["temp_unschedulable_reason"] = _clean_text(row.get("temp_unschedulable_reason"), 160)
        lqr = row.get("latest_quality_result")
        if isinstance(lqr, dict):
            lqr["error_message"] = _clean_text(lqr.get("error_message"), 120)
            lqr["reason"] = _clean_text(lqr.get("reason"), 160)
        res = row.get("recent_err_stats")
        if isinstance(res, dict):
            res["auth_sample"] = _clean_text(res.get("auth_sample"), 140)
            res["pool_unavail_sample"] = _clean_text(res.get("pool_unavail_sample"), 140)
            res["err_5xx_sample"] = _clean_text(res.get("err_5xx_sample"), 140)
    return rows


def _read_siwc_api_key(config_path: str) -> str:
    if not config_path:
        return ""
    p = Path(config_path)
    if not p.is_file():
        return ""
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        keys = data.get("api_keys")
        if isinstance(keys, list):
            for k in keys:
                if isinstance(k, str) and k.strip():
                    return k.strip()
    except Exception:
        return ""
    return ""


def collect_siwc_gateway_status(cfg: dict[str, Any]) -> dict[str, Any] | None:
    if not bool(cfg.get("vip_watch_siwc_enabled", True)):
        return None

    status_url = str(cfg.get("vip_watch_siwc_status_url", DEFAULT_SIWC_STATUS_URL)).strip()
    health_url = str(cfg.get("vip_watch_siwc_health_url", DEFAULT_SIWC_HEALTH_URL)).strip()
    config_path = str(cfg.get("vip_watch_siwc_config_path", DEFAULT_SIWC_CONFIG_PATH)).strip()
    timeout_sec = max(2, int(cfg.get("vip_watch_siwc_timeout_seconds", 5)))

    api_key = _read_siwc_api_key(config_path)
    attempts: list[tuple[str, dict[str, str], bool]] = []
    if api_key and status_url:
        attempts.append((status_url, {"Authorization": f"Bearer {api_key}"}, True))
    if health_url:
        attempts.append((health_url, {}, False))

    last_err = "no_endpoint_configured"
    last_http = 0
    for url, headers, is_admin in attempts:
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                raw = resp.read(65536).decode("utf-8", errors="replace")
                data = json.loads(raw)
                accounts_out: list[dict[str, Any]] = []
                if is_admin and isinstance(data.get("accounts"), list):
                    for a in data["accounts"]:
                        if not isinstance(a, dict):
                            continue
                        today = ((a.get("usage") or {}).get("today") or {}) if isinstance(a.get("usage"), dict) else {}
                        accounts_out.append({
                            "id": str(a.get("id") or ""),
                            "label": str(a.get("label") or ""),
                            "plan_type": str(a.get("plan_type") or ""),
                            "status": str(a.get("status") or "unknown"),
                            "cooldown_remaining_ms": int(a.get("cooldown_remaining_ms") or 0),
                            "cooldown_until": a.get("cooldown_until"),
                            "in_flight": int(a.get("in_flight") or 0),
                            "last_error": _clean_text(a.get("last_error"), 140),
                            "last_error_at": a.get("last_error_at"),
                            "today_requests": int(today.get("requests") or 0),
                            "today_est_cost_usd": float(today.get("est_cost_usd") or 0.0),
                        })
                pool = data.get("pool") if isinstance(data.get("pool"), dict) else {}
                return {
                    "reachable": True,
                    "http_status": int(resp.status),
                    "source": "admin_status" if is_admin else "healthz",
                    "gateway_status": str(data.get("status") or "unknown"),
                    "pool": {
                        "total": int(pool.get("total") or 0),
                        "healthy": int(pool.get("healthy") or 0),
                        "ineligible": int(pool.get("ineligible") or 0),
                        "rate_limited": int(pool.get("rate_limited") or 0),
                        "usage_limit": int(pool.get("usage_limit") or 0),
                        "refresh_failed": int(pool.get("refresh_failed") or 0),
                        "transport_error": int(pool.get("transport_error") or 0),
                    },
                    "accounts": accounts_out,
                    "error": "",
                }
        except urllib.error.HTTPError as exc:
            last_http = int(exc.code)
            last_err = f"http_{exc.code}"
            if is_admin and exc.code in (401, 403, 404):
                continue
        except urllib.error.URLError as exc:
            last_err = _clean_text(f"url_error:{exc.reason}", 120)
        except Exception as exc:
            last_err = _clean_text(f"{type(exc).__name__}:{exc}", 120)

    return {
        "reachable": False,
        "http_status": last_http,
        "source": "failed",
        "gateway_status": "unreachable",
        "pool": {},
        "accounts": [],
        "error": last_err,
    }


def _extract_account_faults(
    acct: dict[str, Any],
    prev_entry: dict[str, Any] | None,
    cfg: dict[str, Any],
    now_ts: int,
) -> dict[str, dict[str, str]]:
    """Return active fault map {fault_kind: {tag, sig, detail}} for one watched account."""
    faults: dict[str, dict[str, str]] = {}

    status = str(acct.get("status") or "active").lower()
    err_msg = _clean_text(acct.get("error_message"), 160)
    if status != "active":
        low = err_msg.lower()
        if "401" in low or "token revoked" in low or "invalid_grant" in low or "invalidated oauth" in low or "unauthorized" in low:
            tag = "401失效/崩溃"
        elif "403" in low or "deactivated" in low or "disabled" in low or "forbidden" in low:
            tag = "403封禁/停权"
        else:
            tag = f"账号异常({status})"
        detail = err_msg or f"账号状态变为 {status}"
        faults["error"] = {
            "tag": tag,
            "sig": f"{status}:{detail[:100]}",
            "detail": detail,
        }

    # Degradation (降智) detection: 3 complementary signals
    lqr = acct.get("latest_quality_result") if isinstance(acct.get("latest_quality_result"), dict) else {}
    lqr_verdict = str(lqr.get("verdict") or "").lower()
    lqr_action = str(lqr.get("quality_action") or "").lower()
    lqr_err = str(lqr.get("error_message") or "").lower()
    lqr_reason = _clean_text(lqr.get("reason"), 140)
    active_groups = list(acct.get("active_group_ids") or [])
    prev_had_groups = bool((prev_entry or {}).get("had_active_groups", False))
    prev_degraded = "degraded" in ((prev_entry or {}).get("active_faults") or {})

    is_quality_degraded = bool(acct.get("quality_degraded"))
    is_probe_degraded = (
        lqr_verdict == "incorrect"
        or lqr_err == "state_degraded"
        or lqr_action == "groups_removed"
    )
    # Only treat empty active groups as degradation if the account previously belonged to active groups
    # (and is still active / not manually paused) or was already degraded
    is_group_dropped = (
        len(active_groups) == 0
        and status == "active"
        and bool(acct.get("schedulable"))
        and (prev_had_groups or prev_degraded)
    )

    if is_quality_degraded or is_probe_degraded or is_group_dropped:
        parts: list[str] = []
        if lqr_reason:
            parts.append(lqr_reason)
        elif is_quality_degraded:
            parts.append("已被 Sub2API 质量探测判定降智并移出主分组")
        elif is_group_dropped:
            parts.append("活跃主分组已清空（疑似触发降智移组）")
        retest_cst = _fmt_iso_cst(acct.get("quality_retest_after"))
        if retest_cst:
            parts.append(f"下次复测 {retest_cst}")
        detail = "；".join(parts)
        faults["degraded"] = {
            "tag": "降智",
            "sig": "degraded",
            "detail": detail,
        }

    # Temporary unschedulable / overload cooldown
    temp_ts = _parse_iso_ts(acct.get("temp_unschedulable_until"))
    ov_ts = _parse_iso_ts(acct.get("overload_until"))
    if (temp_ts is not None and temp_ts > now_ts) or (ov_ts is not None and ov_ts > now_ts):
        reason = _clean_text(acct.get("temp_unschedulable_reason"), 140)
        until_str = _fmt_iso_cst(acct.get("temp_unschedulable_until") if (temp_ts and temp_ts > now_ts) else acct.get("overload_until"))
        detail = reason or "账号处于临时不可调度/过载冷却"
        if until_str:
            detail += f"（解除时间 {until_str}）"
        faults["temp_unsched"] = {
            "tag": "临时冷却",
            "sig": f"temp:{(reason or 'cooldown')[:80]}",
            "detail": detail,
        }

    # Rate limit / 5h or 7d quota exhaustion (optional, clearly distinguished from crash)
    if bool(cfg.get("vip_watch_notify_rate_limit", True)):
        rl_ts = _parse_iso_ts(acct.get("rate_limit_reset_at"))
        if rl_ts is not None and rl_ts > now_ts:
            reset_cst = _fmt_iso_cst(acct.get("rate_limit_reset_at"))
            faults["rate_limited"] = {
                "tag": "配额限流",
                "sig": f"rl:{reset_cst}",
                "detail": f"触发限流/配额耗尽（预计解封 {reset_cst}）",
            }

    # For pool_mode / apikey watched accounts (e.g. #2041 焚诀), also inspect recent ops_error_logs
    if acct.get("pool_mode") or str(acct.get("type") or "").lower() == "apikey":
        stats = acct.get("recent_err_stats") if isinstance(acct.get("recent_err_stats"), dict) else {}
        auth_cnt = int(stats.get("auth_err_cnt") or 0)
        pool_cnt = int(stats.get("pool_unavail_cnt") or 0)
        cnt_5xx = int(stats.get("err_5xx_cnt") or 0)
        ok_cnt = int(acct.get("recent_ok_cnt") or 0)
        burst_th = max(1, int(cfg.get("vip_watch_burst_5xx_threshold", 5)))
        win_min = max(1, int(cfg.get("vip_watch_error_lookback_minutes", 3)))

        if auth_cnt > 0:
            sample = _clean_text(stats.get("auth_sample"), 120) or "上游返回 401/403"
            faults["api_burst"] = {
                "tag": "上游401/403报错",
                "sig": f"auth:{sample[:60]}",
                "detail": f"近{win_min}分钟出现 {auth_cnt} 次 401/403 报错：{sample}",
            }
        elif pool_cnt > 0:
            sample = _clean_text(stats.get("pool_unavail_sample"), 120) or "SIWC 池无可用账号或网关不可达"
            faults["api_burst"] = {
                "tag": "SIWC不可用",
                "sig": f"pool_unavail:{sample[:60]}",
                "detail": f"近{win_min}分钟出现 {pool_cnt} 次池不可用/断连：{sample}",
            }
        elif cnt_5xx >= burst_th and (ok_cnt == 0 or (cnt_5xx / max(cnt_5xx + ok_cnt, 1)) >= 0.20):
            sample = _clean_text(stats.get("err_5xx_sample"), 120) or "上游 5xx 突发"
            rate_pct = round(cnt_5xx * 100.0 / max(cnt_5xx + ok_cnt, 1), 1)
            faults["api_burst"] = {
                "tag": "高频5xx异常",
                "sig": f"5xx:{sample[:60]}",
                "detail": f"近{win_min}分钟出现 {cnt_5xx} 次 5xx（成功 {ok_cnt} 次，失败率 {rate_pct}%）：{sample}",
            }

    return faults


def _extract_siwc_faults(siwc_status: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    if not isinstance(siwc_status, dict):
        return {}
    faults: dict[str, dict[str, str]] = {}

    if not siwc_status.get("reachable"):
        err = _clean_text(siwc_status.get("error"), 120) or "连接失败"
        faults["gateway_down"] = {
            "tag": "网关不可达",
            "sig": f"down:{err[:60]}",
            "detail": f"siwc-gateway 探测失败：{err}",
        }
        return faults

    pool = siwc_status.get("pool") if isinstance(siwc_status.get("pool"), dict) else {}
    total = int(pool.get("total") or 0)
    healthy = int(pool.get("healthy") or 0)
    gw_st = str(siwc_status.get("gateway_status") or "unknown")
    accounts = siwc_status.get("accounts") if isinstance(siwc_status.get("accounts"), list) else []

    unhealthy_slots = [a for a in accounts if isinstance(a, dict) and str(a.get("status") or "unknown") != "healthy"]

    if total == 0 or ((healthy == 0 or gw_st != "ok") and not unhealthy_slots):
        bad_parts = []
        for k, zh in SIWC_REASON_ZH.items():
            v = int(pool.get(k) or 0)
            if v > 0:
                bad_parts.append(f"{zh}×{v}")
        detail = f"siwc-gateway 状态={gw_st}，池健康 {healthy}/{total}"
        if bad_parts:
            detail += "（" + "、".join(bad_parts) + "）"
        faults["pool_unhealthy"] = {
            "tag": "SIWC池无健康号" if healthy == 0 else "SIWC池降级",
            "sig": f"pool:{gw_st}:{healthy}/{total}:{','.join(bad_parts)}",
            "detail": detail,
        }

    for acc in unhealthy_slots:
        st = str(acc.get("status") or "unknown")
        sid = str(acc.get("id") or "unknown")
        label = str(acc.get("label") or sid)
        zh = SIWC_REASON_ZH.get(st, f"异常({st})")
        rem_s = int(acc.get("cooldown_remaining_ms") or 0) // 1000
        err = _clean_text(acc.get("last_error"), 120)
        pool_prefix = f"全池已无健康号({healthy}/{total})，" if healthy == 0 else f"池健康 {healthy}/{total}，"
        detail = f"{pool_prefix}槽位「{label}」({sid}) {zh}"
        if rem_s > 0:
            detail += f"，冷却剩余 {rem_s}s"
        if err:
            detail += f"；最近错误: {err}"
        faults[f"slot:{sid}"] = {
            "tag": zh,
            "sig": f"slot:{sid}:{st}:{err[:60]}",
            "detail": detail,
        }

    return faults


def evaluate_vip_watch(
    cfg: dict[str, Any],
    accounts: list[dict[str, Any]],
    siwc_status: dict[str, Any] | None,
    prev_state: dict[str, Any] | None,
    now_ts: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], bool, bool]:
    """Evaluate watched accounts + siwc-gateway state transitions.

    Returns (alert_events, recovery_events, new_state, state_changed, baseline_just_seeded).
    """
    prev = dict(prev_state) if isinstance(prev_state, dict) else {}
    baseline_seeded = bool(prev.get("baseline_seeded", False))
    prev_accounts: dict[str, Any] = dict(prev.get("accounts") or {})
    prev_siwc: dict[str, Any] = dict(prev.get("siwc") or {})

    repeat_sec = max(0, int(cfg.get("vip_watch_repeat_reminder_minutes", 0))) * 60
    notify_recovery = bool(cfg.get("vip_watch_notify_recovery", True))

    alert_events: list[dict[str, Any]] = []
    recovery_events: list[dict[str, Any]] = []
    new_accounts: dict[str, Any] = {}

    for acct in accounts:
        aid_key = str(acct["id"])
        category = classify_vip_category(acct, cfg)
        old_entry = prev_accounts.get(aid_key) if isinstance(prev_accounts.get(aid_key), dict) else None
        old_faults: dict[str, Any] = dict((old_entry or {}).get("active_faults") or {})
        cur_faults = _extract_account_faults(acct, old_entry, cfg, now_ts)

        new_faults_state: dict[str, Any] = {}
        acct_alerts: list[dict[str, Any]] = []
        acct_recoveries: list[dict[str, Any]] = []

        for fkind in FAULT_SEVERITY_ORDER:
            if fkind not in cur_faults:
                continue
            finfo = cur_faults[fkind]
            prev_f = old_faults.get(fkind) if isinstance(old_faults.get(fkind), dict) else None
            sig = finfo["sig"]
            is_new = prev_f is None
            sig_changed = (not is_new) and prev_f.get("sig") != sig
            last_alert_ts = int((prev_f or {}).get("last_alert_ts") or 0)
            repeat_due = (not is_new) and repeat_sec > 0 and last_alert_ts > 0 and (now_ts - last_alert_ts) >= repeat_sec

            should_alert = baseline_seeded and (is_new or sig_changed or repeat_due)
            if should_alert:
                acct_alerts.append({
                    "fault_kind": fkind,
                    "tag": finfo["tag"],
                    "detail": finfo["detail"],
                    "transition": "new" if is_new else ("changed" if sig_changed else "reminder"),
                })

            new_faults_state[fkind] = {
                "tag": finfo["tag"],
                "sig": sig,
                "first_seen_ts": int((prev_f or {}).get("first_seen_ts") or now_ts),
                "last_alert_ts": now_ts if should_alert else last_alert_ts,
                "notified": bool((prev_f or {}).get("notified")) or should_alert,
            }

        if baseline_seeded and notify_recovery:
            for old_kind, prev_f in old_faults.items():
                if old_kind not in cur_faults and isinstance(prev_f, dict):
                    acct_recoveries.append({
                        "fault_kind": old_kind,
                        "tag": str(prev_f.get("tag") or old_kind),
                    })

        if acct_alerts:
            alert_events.append({
                "scope": "account",
                "category": category,
                "account_id": int(acct["id"]),
                "name": str(acct.get("name") or ""),
                "type": str(acct.get("type") or ""),
                "status": str(acct.get("status") or ""),
                "schedulable": bool(acct.get("schedulable")),
                "active_group_names": list(acct.get("active_group_names") or []),
                "faults": acct_alerts,
            })

        if acct_recoveries and not cur_faults:
            recovery_events.append({
                "scope": "account",
                "category": category,
                "account_id": int(acct["id"]),
                "name": str(acct.get("name") or ""),
                "cleared_tags": [r["tag"] for r in acct_recoveries],
                "active_group_names": list(acct.get("active_group_names") or []),
            })
        elif acct_recoveries and cur_faults:
            # Notify specifically when a critical fault (error or degraded) cleared even if rate_limited remains
            critical_cleared = [r["tag"] for r in acct_recoveries if r["fault_kind"] in ("error", "degraded", "api_burst")]
            if critical_cleared:
                recovery_events.append({
                    "scope": "account",
                    "category": category,
                    "account_id": int(acct["id"]),
                    "name": str(acct.get("name") or ""),
                    "cleared_tags": critical_cleared,
                    "remaining_tags": [cur_faults[k]["tag"] for k in FAULT_SEVERITY_ORDER if k in cur_faults],
                    "active_group_names": list(acct.get("active_group_names") or []),
                })

        had_groups_now = len(acct.get("active_group_ids") or []) > 0
        had_groups_sticky = had_groups_now or (bool((old_entry or {}).get("had_active_groups")) and "degraded" in cur_faults)
        new_accounts[aid_key] = {
            "category": category,
            "name": str(acct.get("name") or ""),
            "status": str(acct.get("status") or ""),
            "had_active_groups": had_groups_sticky,
            "active_faults": new_faults_state,
        }

    # Evaluate siwc-gateway (underlying pool of #2041 焚诀)
    new_siwc_faults: dict[str, Any] = {}
    if siwc_status is not None:
        old_siwc_faults: dict[str, Any] = dict(prev_siwc.get("active_faults") or {})
        cur_siwc_faults = _extract_siwc_faults(siwc_status)
        siwc_alerts: list[dict[str, Any]] = []
        siwc_recoveries: list[str] = []

        for fkind, finfo in cur_siwc_faults.items():
            prev_f = old_siwc_faults.get(fkind) if isinstance(old_siwc_faults.get(fkind), dict) else None
            sig = finfo["sig"]
            is_new = prev_f is None
            sig_changed = (not is_new) and prev_f.get("sig") != sig
            last_alert_ts = int((prev_f or {}).get("last_alert_ts") or 0)
            repeat_due = (not is_new) and repeat_sec > 0 and last_alert_ts > 0 and (now_ts - last_alert_ts) >= repeat_sec
            should_alert = baseline_seeded and (is_new or sig_changed or repeat_due)
            if should_alert:
                siwc_alerts.append({
                    "fault_kind": fkind,
                    "tag": finfo["tag"],
                    "detail": finfo["detail"],
                    "transition": "new" if is_new else ("changed" if sig_changed else "reminder"),
                })
            new_siwc_faults[fkind] = {
                "tag": finfo["tag"],
                "sig": sig,
                "first_seen_ts": int((prev_f or {}).get("first_seen_ts") or now_ts),
                "last_alert_ts": now_ts if should_alert else last_alert_ts,
                "notified": bool((prev_f or {}).get("notified")) or should_alert,
            }

        if baseline_seeded and notify_recovery:
            for old_kind, prev_f in old_siwc_faults.items():
                if old_kind not in cur_siwc_faults and isinstance(prev_f, dict):
                    siwc_recoveries.append(str(prev_f.get("tag") or old_kind))

        if siwc_alerts:
            pool = siwc_status.get("pool") if isinstance(siwc_status.get("pool"), dict) else {}
            alert_events.append({
                "scope": "siwc_gateway",
                "category": "焚诀/SIWC网关",
                "reachable": bool(siwc_status.get("reachable")),
                "pool": pool,
                "faults": siwc_alerts,
            })
        if siwc_recoveries and not cur_siwc_faults:
            pool = siwc_status.get("pool") if isinstance(siwc_status.get("pool"), dict) else {}
            recovery_events.append({
                "scope": "siwc_gateway",
                "category": "焚诀/SIWC网关",
                "cleared_tags": siwc_recoveries,
                "pool": pool,
            })

    new_siwc_state = {
        "reachable": bool(siwc_status.get("reachable")) if isinstance(siwc_status, dict) else None,
        "pool": (siwc_status.get("pool") if isinstance(siwc_status, dict) else {}) or {},
        "active_faults": new_siwc_faults,
    }
    new_state = {
        "baseline_seeded": True,
        "accounts": new_accounts,
        "siwc": new_siwc_state,
        "last_check_ts": now_ts,
    }

    # Check meaningful state diff (ignoring last_check_ts and auto_relogin, which is diffed separately)
    prev_cmp = {k: v for k, v in prev.items() if k not in ("last_check_ts", "auto_relogin")}
    new_cmp = {k: v for k, v in new_state.items() if k not in ("last_check_ts", "auto_relogin")}
    state_changed = prev_cmp != new_cmp
    return alert_events, recovery_events, new_state, state_changed, (not baseline_seeded)


def summarize_vip_health(
    accounts: list[dict[str, Any]],
    siwc_status: dict[str, Any] | None,
    cfg: dict[str, Any],
    now_ts: int,
) -> dict[str, Any]:
    biz_total = 0
    biz_healthy = 0
    biz_error = 0
    biz_degraded = 0
    biz_rl = 0
    fj_healthy = 0
    fj_total = 0
    for acct in accounts:
        cat = classify_vip_category(acct, cfg)
        faults = _extract_account_faults(acct, None, cfg, now_ts)
        is_usable = (
            str(acct.get("status") or "") == "active"
            and bool(acct.get("schedulable"))
            and "error" not in faults
            and "degraded" not in faults
            and "temp_unsched" not in faults
            and "rate_limited" not in faults
            and "api_burst" not in faults
        )
        if cat == "Business":
            biz_total += 1
            if is_usable:
                biz_healthy += 1
            if "error" in faults:
                biz_error += 1
            if "degraded" in faults:
                biz_degraded += 1
            if "rate_limited" in faults and "error" not in faults:
                biz_rl += 1
        elif cat == "焚诀":
            fj_total += 1
            if is_usable:
                fj_healthy += 1

    siwc_pool = (siwc_status or {}).get("pool") if isinstance(siwc_status, dict) else {}
    return {
        "business_total": biz_total,
        "business_healthy": biz_healthy,
        "business_error": biz_error,
        "business_degraded": biz_degraded,
        "business_rate_limited": biz_rl,
        "fenjue_total": fj_total,
        "fenjue_healthy": fj_healthy,
        "siwc_reachable": bool((siwc_status or {}).get("reachable")) if siwc_status is not None else None,
        "siwc_pool_healthy": int((siwc_pool or {}).get("healthy") or 0),
        "siwc_pool_total": int((siwc_pool or {}).get("total") or 0),
    }


def load_relogin_mailbox_emails(relogin_cfg_path: Path = DEFAULT_RELOGIN_CFG_PATH) -> set[str]:
    """Return lowercase emails that have an https mailbox URL configured (never exposes URLs)."""
    if not relogin_cfg_path.is_file():
        return set()
    try:
        data = json.loads(relogin_cfg_path.read_text(encoding="utf-8"))
        raw = data.get("mailboxes") if isinstance(data, dict) else {}
        if not isinstance(raw, dict):
            return set()
        return {
            str(k).strip().lower()
            for k, v in raw.items()
            if str(k).strip() and isinstance(v, str) and str(v).strip().startswith("https://")
        }
    except Exception:
        return set()


def _acct_has_local_relogin_credentials(acct: dict[str, Any], mailbox_emails: set[str] | None = None) -> bool:
    if not acct.get("has_reauth_cfg"):
        return False
    if acct.get("has_pw") and acct.get("has_totp"):
        return True
    if acct.get("has_otp_url"):
        return True
    if mailbox_emails:
        login_email = str(acct.get("reauth_login_email") or acct.get("email") or "").strip().lower()
        if login_email and login_email in mailbox_emails:
            return True
    return False


def is_business_401_relogin_candidate(
    acct: dict[str, Any],
    cfg: dict[str, Any],
    *,
    mailbox_emails: set[str] | None = None,
) -> tuple[bool, str]:
    """Return (eligible, reason) for Business-only 401 instant auto-relogin."""
    if classify_vip_category(acct, cfg) != "Business":
        return False, "not_business"
    if str(acct.get("platform") or "").strip().lower() != "openai":
        return False, "not_openai"
    if str(acct.get("type") or "").strip().lower() != "oauth" or bool(acct.get("pool_mode")):
        return False, "not_oauth"
    if str(acct.get("status") or "").strip().lower() != "error":
        return False, "not_error"

    err_low = _clean_text(acct.get("error_message"), 180).lower()
    if any(m in err_low for m in VIP_RELOGIN_BAN_MARKERS):
        return False, "confirmed_ban"
    if not any(m in err_low for m in VIP_RELOGIN_401_MARKERS):
        return False, "not_401"
    if not _acct_has_local_relogin_credentials(acct, mailbox_emails=mailbox_emails):
        return False, "credentials_missing"
    return True, "eligible"


def plan_vip_auto_relogin(
    cfg: dict[str, Any],
    accounts: list[dict[str, Any]],
    prev_vip_state: dict[str, Any] | None,
    *,
    now_ts: int,
    mailbox_emails: set[str] | None = None,
    relogin_queue_state: dict[str, Any] | None = None,
    pending_queue_ids: set[int] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Select Business OAuth 401 accounts eligible for immediate auto-relogin with anti-loop guards.

    Returns (due_entries, updated_auto_relogin_state, skipped_records).
    """
    prev_auto_raw = ((prev_vip_state or {}).get("auto_relogin") or {}) if isinstance(prev_vip_state, dict) else {}
    new_auto: dict[str, Any] = {}
    for k, v in (prev_auto_raw.items() if isinstance(prev_auto_raw, dict) else []):
        if isinstance(v, dict):
            hist = [int(t) for t in (v.get("trigger_timestamps_24h") or []) if int(now_ts) - int(t) < 86400]
            if hist or (int(now_ts) - int(v.get("last_trigger_ts") or 0)) < 86400:
                new_auto[str(k)] = {
                    "last_trigger_ts": int(v.get("last_trigger_ts") or 0),
                    "trigger_timestamps_24h": hist,
                }

    if not bool(cfg.get("vip_watch_auto_relogin_enabled", True)):
        return [], new_auto, []

    cooldown_sec = max(60, int(cfg.get("vip_watch_auto_relogin_cooldown_minutes", 30)) * 60)
    max_24h = max(1, int(cfg.get("vip_watch_auto_relogin_max_attempts_per_24h", 4)))
    q_accts = ((relogin_queue_state or {}).get("accounts") or {}) if isinstance(relogin_queue_state, dict) else {}
    pending_set = {int(x) for x in (pending_queue_ids or set())}

    due: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for acct in accounts:
        aid = int(acct["id"])
        name = str(acct.get("name") or "")
        ok, reason = is_business_401_relogin_candidate(acct, cfg, mailbox_emails=mailbox_emails)
        if not ok:
            if reason == "credentials_missing":
                skipped.append({"account_id": aid, "name": name, "reason": "credentials_missing"})
            continue

        if aid in pending_set:
            skipped.append({"account_id": aid, "name": name, "reason": "already_queued"})
            continue

        # Respect shared daily_relogin failure cooldown (sticky 24h / mailbox 12h / transient 4h),
        # unless reauth config was updated afterward or it was a stale pre-fix unknown_plan entry.
        qrec = q_accts.get(str(aid)) if isinstance(q_accts.get(str(aid)), dict) else None
        if qrec:
            cd_until = float(qrec.get("cooldown_until_ts") or 0.0)
            last_att = float(qrec.get("last_attempt_ts") or 0.0)
            last_code = str(qrec.get("last_code") or "").strip().lower()
            reauth_upd = _parse_iso_ts(acct.get("reauth_updated_at")) or 0.0
            cfg_updated = bool(last_att > 0 and reauth_upd > last_att + 1.0)
            if cd_until > float(now_ts) and not cfg_updated and last_code != "unknown_plan":
                skipped.append({
                    "account_id": aid,
                    "name": name,
                    "reason": f"relogin_cooldown:{last_code or 'failed'}",
                })
                continue

        arec = new_auto.get(str(aid)) or {"last_trigger_ts": 0, "trigger_timestamps_24h": []}
        last_trig = int(arec.get("last_trigger_ts") or 0)
        hist = [int(t) for t in (arec.get("trigger_timestamps_24h") or []) if int(now_ts) - int(t) < 86400]

        if last_trig > 0 and (int(now_ts) - last_trig) < cooldown_sec:
            skipped.append({"account_id": aid, "name": name, "reason": "trigger_cooldown"})
            continue
        if len(hist) >= max_24h:
            skipped.append({"account_id": aid, "name": name, "reason": "daily_cap_reached"})
            continue

        hist.append(int(now_ts))
        new_auto[str(aid)] = {
            "last_trigger_ts": int(now_ts),
            "trigger_timestamps_24h": hist,
        }
        due.append({
            "account_id": aid,
            "name": name,
            "reason": "business_401",
            "error_preview": _clean_text(acct.get("error_message"), 160),
        })

    return due, new_auto, skipped


def format_vip_alert_message(
    alerts: list[dict[str, Any]],
    summary: dict[str, Any],
    ts_short: str,
    *,
    auto_relogin_note: str = "",
) -> str:
    lines = [
        f"[Sub2API 重点账号异常告警] {ts_short}",
        "监控对象: Business 账号 & 焚诀(含 siwc-gateway 底层池)",
        "异常明细:",
    ]
    for ev in alerts[:12]:
        if ev.get("scope") == "siwc_gateway":
            tags = " / ".join(f["tag"] for f in ev.get("faults") or [])
            details = "；".join(f["detail"] for f in ev.get("faults") or [])
            lines.append(f"- 【{ev['category']}｜{tags}】{details}")
        else:
            tags = " / ".join(f["tag"] for f in ev.get("faults") or [])
            details = "；".join(f["detail"] for f in ev.get("faults") or [])
            grps = "、".join(ev.get("active_group_names") or []) or "无活跃分组"
            sched = "调度开" if ev.get("schedulable") else "已暂停"
            lines.append(
                f"- 【{ev['category']}｜{tags}】#{ev['account_id']}「{ev['name']}」({sched}，分组: {grps})：{details}"
            )
    if len(alerts) > 12:
        lines.append(f"…其余还有 {len(alerts) - 12} 条异常，请到后台查看。")

    if auto_relogin_note:
        lines.append(f"自动处置: {auto_relogin_note}")

    siwc_desc = (
        f"{summary['siwc_pool_healthy']}/{summary['siwc_pool_total']}"
        if summary.get("siwc_reachable")
        else "不可达"
    )
    lines.append(
        f"当前余量: Business 满血可用 {summary['business_healthy']}/{summary['business_total']}"
        f"（异常 {summary['business_error']}｜降智 {summary['business_degraded']}｜限流 {summary['business_rate_limited']}）"
        f"；焚诀可用 {summary['fenjue_healthy']}/{summary['fenjue_total']}（SIWC池 {siwc_desc}）"
    )
    return "\n".join(lines)[:2300]


def format_vip_recovery_message(
    recoveries: list[dict[str, Any]],
    summary: dict[str, Any],
    ts_short: str,
) -> str:
    lines = [
        f"[Sub2API 重点账号已恢复] {ts_short}",
    ]
    for ev in recoveries[:10]:
        cleared = "、".join(ev.get("cleared_tags") or [])
        if ev.get("scope") == "siwc_gateway":
            pool = ev.get("pool") or {}
            lines.append(
                f"- 【{ev['category']}】已解除「{cleared}」，当前健康槽位 {pool.get('healthy', 0)}/{pool.get('total', 0)}"
            )
        else:
            rem = "、".join(ev.get("remaining_tags") or [])
            grps = "、".join(ev.get("active_group_names") or []) or "无活跃分组"
            suffix = f"（当前仍有：{rem}）" if rem else f"（已回归正常，分组: {grps}）"
            lines.append(f"- 【{ev['category']}】#{ev['account_id']}「{ev['name']}」已解除「{cleared}」{suffix}")
    siwc_desc = (
        f"{summary['siwc_pool_healthy']}/{summary['siwc_pool_total']}"
        if summary.get("siwc_reachable")
        else "不可达"
    )
    lines.append(
        f"当前余量: Business 满血可用 {summary['business_healthy']}/{summary['business_total']}"
        f"；焚诀可用 {summary['fenjue_healthy']}/{summary['fenjue_total']}（SIWC池 {siwc_desc}）"
    )
    return "\n".join(lines)[:2300]
