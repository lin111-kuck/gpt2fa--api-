#!/usr/bin/env python3
"""Two-stage proxy watchdog:
1) Normal mode: check proxy connectivity every 2 min.
2) If 5 consecutive normal checks fail -> Verifying mode: check connectivity + Codex handshake every 1 min for 5 min.
3) If all 5 verification checks fail -> Confirmed offline; verify healthy candidates (trace+api+codex+GeoIP),
   run load-balanced plan (cap 15), fresh-context AI arbitration, apply proxy+OpenAI TZ, and notify QQ group 1108970818.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))

from ai_arbiter import arbitrate
from common.ledger import record_change
from common.proxy_capacity import (
    DEFAULT_CAPACITY_TIERS,
    evaluate_exit_capacity,
    max_eligible_latency_ms,
    normalize_capacity_tiers,
    pick_best_exit_id,
)
from common.quarantine import load_quarantine_group_filter, sql_account_not_in_quarantine_groups
from common_ops import Sub2ApiAdmin, active_busy_accounts, pg_query_json
from geoip_tz import atomic_write_json, resolve_ip_geo
from mihomo_compat_guard import run_compat_guard
from probe import run_targeted_probes
from qq_notify import send_qq_message

ROOT = Path(os.environ.get("SUB2API_PROXY_WATCHDOG_DIR", str(Path(__file__).resolve().parent)))
LOG_DIR = Path("/var/log/sub2api-proxy-watchdog")
BACKUP_DIR = LOG_DIR / "backups"
STATE_PATH = LOG_DIR / "state.json"
LATEST_PATH = LOG_DIR / "latest.json"
EVENTS_LOG = LOG_DIR / "events.jsonl"
CONFIG_PATH = next(
    (p for p in (Path("/etc/sub2api-ops/proxy_watchdog.json"), Path("/opt/sub2api-proxy-watchdog/config.json"), ROOT / "config.json") if p.is_file()),
    ROOT / "config.json",
)
LOCK_PATH = Path("/run/sub2api-proxy-watchdog.lock")
CN = dt.timezone(dt.timedelta(hours=8))


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _empty_state() -> dict[str, Any]:
    return {
        "proxies": {},
        "alert_sigs": {},
        "last_arbitration": None,
        "slow_ttft_accounts": {},
        "slow_ttft_paused": {},
        "slow_ttft_proxy_events": {},
        "slow_ttft_proxy_cooldown": {},
        "slow_ttft_proxy_pending": {},
        "slow_ttft_account_events": {},
        "slow_ttft_account_pending": {},
    }


def load_state() -> dict[str, Any]:
    if not STATE_PATH.exists():
        return _empty_state()
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k, v in _empty_state().items():
                data.setdefault(k, v)
            return data
    except Exception:
        pass
    return _empty_state()


def append_event(event: dict[str, Any]) -> None:
    EVENTS_LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(EVENTS_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def fetch_monitored_proxies(cfg: dict[str, Any], tracked_ids: set[int]) -> list[dict[str, Any]]:
    wl = sorted({int(i) for i in cfg.get("whitelist_proxy_ids", [])} | tracked_ids)
    wl_sql = ",".join(str(i) for i in wl) if wl else "-1"
    if cfg.get("include_active_db_proxies", True):
        sql = (
            "SELECT id, name, protocol, host, port, username, password, status, expires_at "
            "FROM proxies WHERE deleted_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > NOW()) "
            f"AND (status = 'active' OR id IN ({wl_sql})) "
            "ORDER BY id"
        )
    else:
        sql = (
            "SELECT id, name, protocol, host, port, username, password, status, expires_at "
            "FROM proxies WHERE deleted_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > NOW()) "
            f"AND id IN ({wl_sql}) ORDER BY id"
        )
    return pg_query_json(sql)


def fetch_account_counts_by_proxy() -> dict[int, int]:
    """Count non-free accounts per proxy (Free accounts are exempt from exit-IP capacity)."""
    rows = pg_query_json(
        "SELECT proxy_id, COUNT(*)::int AS cnt FROM accounts "
        "WHERE deleted_at IS NULL AND proxy_id IS NOT NULL "
        "AND LOWER(COALESCE(credentials->>'plan_type', credentials->>'chatgpt_plan_type', '')) <> 'free' "
        "GROUP BY proxy_id"
    )
    return {int(r["proxy_id"]): int(r["cnt"]) for r in rows}


def fetch_slow_ttft_accounts(
    consecutive_count: int = 5,
    threshold_ms: int = 20000,
    lookback_minutes: int = 120,
    cfg: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Find active proxied accounts whose latest N requests all had first_token_ms > threshold_ms."""
    n = max(1, int(consecutive_count))
    thresh = max(1000, int(threshold_ms))
    lookback = max(5, int(lookback_minutes))
    ig_ids, ig_names = load_quarantine_group_filter(cfg)
    acct_not_q = sql_account_not_in_quarantine_groups("a", ig_ids, ig_names)
    sql = f"""
    WITH recent_logs AS (
      SELECT
        u.account_id,
        u.user_id,
        u.id AS log_id,
        u.first_token_ms,
        u.created_at,
        ROW_NUMBER() OVER (PARTITION BY u.account_id ORDER BY u.created_at DESC, u.id DESC) AS rn
      FROM usage_logs u
      WHERE u.created_at > NOW() - INTERVAL '{lookback} minutes'
        AND u.first_token_ms IS NOT NULL
    ),
    top_n_rows AS (
      SELECT
        r.account_id,
        r.user_id,
        r.log_id,
        r.first_token_ms,
        r.created_at,
        COALESCE(NULLIF(BTRIM(usr.username), ''), NULLIF(BTRIM(usr.email), ''), 'user#' || r.user_id::text) AS user_label,
        usr.email AS user_email
      FROM recent_logs r
      LEFT JOIN users usr ON usr.id = r.user_id
      WHERE r.rn <= {n}
    ),
    top_n AS (
      SELECT
        r.account_id,
        COUNT(*)::int AS cnt,
        MIN(r.first_token_ms)::int AS min_ttft_ms,
        MAX(r.first_token_ms)::int AS max_ttft_ms,
        ROUND(AVG(r.first_token_ms))::int AS avg_ttft_ms,
        MIN(r.log_id)::bigint AS min_log_id,
        MAX(r.log_id)::bigint AS max_log_id,
        MAX(r.created_at) AS latest_at,
        ARRAY_AGG(r.first_token_ms ORDER BY r.created_at ASC, r.log_id ASC) AS ttft_series_ms,
        JSON_AGG(
          JSON_BUILD_OBJECT(
            'user_id', r.user_id,
            'label', r.user_label,
            'email', r.user_email
          )
          ORDER BY r.created_at ASC, r.log_id ASC
        ) AS affected_users_raw
      FROM top_n_rows r
      GROUP BY r.account_id
      HAVING COUNT(*) = {n} AND MIN(r.first_token_ms) > {thresh}
    )
    SELECT
      a.id,
      a.name,
      a.platform,
      a.type,
      a.status,
      a.schedulable,
      a.proxy_id,
      p.name AS proxy_name,
      a.updated_at,
      a.extra->>'openai_request_timezone' AS openai_request_timezone,
      t.cnt,
      t.min_ttft_ms,
      t.max_ttft_ms,
      t.avg_ttft_ms,
      t.min_log_id,
      t.max_log_id,
      t.latest_at,
      t.ttft_series_ms,
      t.affected_users_raw
    FROM top_n t
    JOIN accounts a ON a.id = t.account_id
    LEFT JOIN proxies p ON p.id = a.proxy_id
    WHERE a.deleted_at IS NULL
      AND a.parent_account_id IS NULL
      AND a.status = 'active'
      AND {acct_not_q}
    ORDER BY t.min_ttft_ms DESC, a.id ASC
    """
    return pg_query_json(sql)


def filter_eligible_slow_ttft_accounts(
    candidates: list[dict[str, Any]],
    slow_state: dict[str, Any],
    now_ts: int,
    *,
    cooldown_sec: int = 900,
    excluded_account_ids: set[int] | None = None,
    excluded_proxy_ids: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Filter out accounts already alerted/switched for these logs, in cooldown, or already handled by offline failover."""
    ex_accts = excluded_account_ids or set()
    ex_proxies = excluded_proxy_ids or set()
    eligible: list[dict[str, Any]] = []
    for acc in candidates:
        aid = int(acc["id"])
        pid = acc.get("proxy_id")
        if aid in ex_accts or (pid is not None and int(pid) in ex_proxies):
            continue
        prev = slow_state.get(str(aid)) or {}
        last_max_log_id = max(
            int(prev.get("last_alerted_max_log_id") or 0),
            int(prev.get("last_switched_max_log_id") or 0),
        )
        min_log_id = int(acc.get("min_log_id") or 0)
        if last_max_log_id > 0 and min_log_id <= last_max_log_id:
            continue
        last_ts = max(
            int(prev.get("last_alerted_at_ts") or 0),
            int(prev.get("last_switched_at_ts") or 0),
        )
        if last_ts > 0 and (now_ts - last_ts) < cooldown_sec:
            continue
        eligible.append(acc)
    return eligible


def plan_slow_ttft_migrations(
    accounts_to_move: list[dict[str, Any]],
    candidate_ids: list[int],
    cand_probes: dict[int, dict[str, Any]],
    all_proxy_state: dict[str, Any],
    proxy_counts: dict[int, int],
    max_per_proxy: int,
    preferred_latency_ms: int = 200,
    preferred_per_proxy: int = 5,
    capacity_tiers: tuple[dict[str, Any], ...] | None = None,
    allow_soft_overflow: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Plan proxy replacements using OpenAI latency tiers (<200:10 soft, <400:4 soft, <600:2 hard, <1000:1 hard)."""
    tiers = normalize_capacity_tiers(capacity_tiers)
    p_cnt = dict(proxy_counts)
    exit_cnt: dict[str, int] = collections.Counter()

    for key, pst in all_proxy_state.items():
        pid = int(key)
        ip = (cand_probes.get(pid) or {}).get("exit_ip") or pst.get("last_known_exit_ip")
        if ip and pst.get("db_status") == "active":
            exit_cnt[ip] += p_cnt.get(pid, 0)

    migrations: list[dict[str, Any]] = []
    unplaced: list[dict[str, Any]] = []

    def _probe_lat(pid: int) -> float | None:
        t = cand_probes[pid]
        val = t.get("openai_latency_ms") if t.get("openai_latency_ms") is not None else t.get("latency_ms")
        return float(val) if val is not None else None

    for acc in accounts_to_move:
        from_pid = int(acc["proxy_id"])
        src_pst = all_proxy_state.get(str(from_pid)) or {}
        from_exit_ip = (cand_probes.get(from_pid) or {}).get("exit_ip") or src_pst.get("last_known_exit_ip")
        loc_c, _, loc_city = parse_location_parts(src_pst.get("last_location"))
        src_country = (src_pst.get("last_country") or loc_c or infer_country_from_tz(src_pst.get("last_timezone") or acc.get("openai_request_timezone"))).upper()
        src_city = normalize_city(src_pst.get("last_city") or loc_city)
        src_tz = src_pst.get("last_timezone") or acc.get("openai_request_timezone") or ""

        def geo_tier(pid: int) -> int:
            t = cand_probes[pid]
            c_country = (t.get("country") or "").upper()
            c_city = normalize_city(t.get("city"))
            c_tz = t.get("timezone") or ""
            if src_city and c_city and c_city == src_city and (not src_country or c_country == src_country):
                return 0
            if src_tz and c_tz == src_tz and (not src_country or c_country == src_country):
                return 1
            if src_country and c_country == src_country:
                return 2
            return 3

        pool = [pid for pid in candidate_ids if pid != from_pid]
        diff_exit_pool = [
            pid for pid in pool
            if not from_exit_ip or cand_probes[pid].get("exit_ip") != from_exit_ip
        ]
        target_pid, cap_eval = pick_best_exit_id(
            diff_exit_pool,
            _probe_lat,
            lambda pid: exit_cnt.get(cand_probes[pid]["exit_ip"], 0),
            lambda pid: p_cnt.get(pid, 0),
            geo_tier,
            allow_soft_overflow=allow_soft_overflow,
            tiers=tiers,
        )
        if target_pid is None:
            target_pid, cap_eval = pick_best_exit_id(
                pool,
                _probe_lat,
                lambda pid: exit_cnt.get(cand_probes[pid]["exit_ip"], 0),
                lambda pid: p_cnt.get(pid, 0),
                geo_tier,
                allow_soft_overflow=allow_soft_overflow,
                tiers=tiers,
            )
        if target_pid is None:
            unplaced.append({
                "account_id": acc["id"],
                "name": acc["name"],
                "platform": acc["platform"],
                "from_proxy_id": from_pid,
                "ttft_series_ms": acc.get("ttft_series_ms") or [],
                "reason": "no_available_proxy",
            })
            continue

        t_res = cand_probes[target_pid]
        p_cnt[target_pid] = p_cnt.get(target_pid, 0) + 1
        exit_cnt[t_res["exit_ip"]] += 1
        if from_pid in p_cnt and p_cnt[from_pid] > 0:
            p_cnt[from_pid] -= 1
        if from_exit_ip and exit_cnt.get(from_exit_ip, 0) > 0:
            exit_cnt[from_exit_ip] -= 1

        is_openai = acc["platform"] == "openai"
        old_tz = acc.get("openai_request_timezone")
        new_tz = t_res["timezone"] if is_openai else old_tz
        lat_val = _probe_lat(target_pid)

        migrations.append(
            {
                "account_id": acc["id"],
                "name": acc["name"],
                "platform": acc["platform"],
                "status": acc["status"],
                "schedulable": acc["schedulable"],
                "from_proxy_id": from_pid,
                "to_proxy_id": target_pid,
                "to_proxy_name": t_res["name"],
                "to_exit_ip": t_res["exit_ip"],
                "to_latency_ms": lat_val,
                "to_under_preferred_latency": bool(lat_val is not None and float(lat_val) < preferred_latency_ms),
                "to_soft_overflow": bool((cap_eval or {}).get("is_overflow")),
                "to_location": f"{t_res.get('country')}/{t_res.get('region')}/{t_res.get('city')}",
                "geo_tier": geo_tier(target_pid),
                "old_tz": old_tz,
                "new_tz": new_tz,
                "tz_will_update": bool(is_openai and new_tz and new_tz != old_tz),
                "ttft_series_ms": acc.get("ttft_series_ms") or [],
                "min_ttft_ms": acc.get("min_ttft_ms"),
                "max_ttft_ms": acc.get("max_ttft_ms"),
                "avg_ttft_ms": acc.get("avg_ttft_ms"),
                "max_log_id": acc.get("max_log_id"),
            }
        )

    return migrations, unplaced


def summarize_affected_users(acc: dict[str, Any]) -> list[dict[str, Any]]:
    """Aggregate affected users from slow-TTFT log entries, sorted by hit count desc then user_id asc."""
    raw = acc.get("affected_users_raw")
    if isinstance(raw, list) and raw:
        counts: dict[int, int] = collections.Counter()
        labels: dict[int, str] = {}
        emails: dict[int, str | None] = {}
        for item in raw:
            if not isinstance(item, dict):
                continue
            uid_val = item.get("user_id")
            if uid_val is None:
                continue
            uid = int(uid_val)
            counts[uid] += 1
            if uid not in labels:
                lbl = str(item.get("label") or item.get("email") or f"user#{uid}").strip()
                labels[uid] = lbl or f"user#{uid}"
                emails[uid] = item.get("email")
        return [
            {"user_id": uid, "label": labels[uid], "email": emails.get(uid), "count": cnt}
            for uid, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
    pre = acc.get("affected_users")
    if isinstance(pre, list) and pre:
        return [x for x in pre if isinstance(x, dict)]
    return []


def format_affected_users(acc: dict[str, Any], max_items: int = 5) -> str | None:
    users = summarize_affected_users(acc)
    if not users:
        return None
    parts: list[str] = []
    for u in users[:max_items]:
        uid = u.get("user_id")
        lbl = str(u.get("label") or u.get("email") or (f"user#{uid}" if uid is not None else "-")).strip()[:28]
        cnt = int(u.get("count") or 1)
        prefix = f"#{uid}" if uid is not None else ""
        parts.append(f"{prefix}「{lbl}」×{cnt}")
    text = "、".join(parts)
    if len(users) > max_items:
        text += f" 等共 {len(users)} 人"
    return text


def prune_slow_ttft_proxy_state(state: dict[str, Any], now_ts: int, window_sec: int = 3600) -> None:
    """Prune expired slow-TTFT proxy alert events, cooldowns, and pending evacuations."""
    cutoff = now_ts - max(60, int(window_sec))
    events = state.setdefault("slow_ttft_proxy_events", {})
    for pid_key in list(events.keys()):
        acct_map = events.get(pid_key)
        if not isinstance(acct_map, dict):
            events.pop(pid_key, None)
            continue
        for aid_key in list(acct_map.keys()):
            rec = acct_map.get(aid_key)
            if not isinstance(rec, dict) or int(rec.get("ts") or 0) < cutoff:
                acct_map.pop(aid_key, None)
        if not acct_map:
            events.pop(pid_key, None)

    cooldowns = state.setdefault("slow_ttft_proxy_cooldown", {})
    for pid_key in list(cooldowns.keys()):
        rec = cooldowns.get(pid_key)
        if not isinstance(rec, dict) or int(rec.get("until_ts") or 0) <= now_ts:
            cooldowns.pop(pid_key, None)

    pending = state.setdefault("slow_ttft_proxy_pending", {})
    for pid_key in list(pending.keys()):
        rec = pending.get(pid_key)
        if not isinstance(rec, dict) or int(rec.get("deadline_ts") or 0) <= now_ts or not rec.get("account_ids"):
            pending.pop(pid_key, None)


def prune_slow_ttft_account_state(state: dict[str, Any], now_ts: int, window_sec: int = 3600) -> None:
    """Prune expired per-account slow-TTFT broadcast histories and pending switches."""
    cutoff = now_ts - max(60, int(window_sec))
    events = state.setdefault("slow_ttft_account_events", {})
    for aid_key in list(events.keys()):
        arr = events.get(aid_key)
        if not isinstance(arr, list):
            events.pop(aid_key, None)
            continue
        kept = [r for r in arr if isinstance(r, dict) and int(r.get("ts") or 0) >= cutoff]
        if kept:
            events[aid_key] = kept[-20:]
        else:
            events.pop(aid_key, None)

    pending = state.setdefault("slow_ttft_account_pending", {})
    for aid_key in list(pending.keys()):
        rec = pending.get(aid_key)
        if not isinstance(rec, dict) or int(rec.get("deadline_ts") or 0) <= now_ts or rec.get("from_proxy_id") is None:
            pending.pop(aid_key, None)


def record_slow_ttft_account_events(
    acct_events: dict[str, Any],
    accounts: list[dict[str, Any]],
    now_ts: int,
    ts_utc: dt.datetime,
    *,
    window_sec: int = 3600,
) -> set[int]:
    """Append slow-TTFT alert record per account (scoped to its current proxy_id)."""
    cutoff = now_ts - max(60, int(window_sec))
    touched: set[int] = set()
    for acc in accounts:
        pid_raw = acc.get("proxy_id")
        if pid_raw is None:
            continue
        pid = int(pid_raw)
        aid = int(acc["id"])
        key = str(aid)
        prev = acct_events.get(key)
        if not isinstance(prev, list):
            prev = []
        # Keep only in-window records on the same proxy_id
        kept = [
            r for r in prev
            if isinstance(r, dict)
            and int(r.get("ts") or 0) >= cutoff
            and r.get("proxy_id") is not None
            and int(r["proxy_id"]) == pid
        ]
        max_log_id = int(acc.get("max_log_id") or 0)
        if max_log_id > 0 and any(int(r.get("max_log_id") or 0) == max_log_id for r in kept):
            acct_events[key] = kept
            continue
        kept.append({
            "account_id": aid,
            "account_name": str(acc.get("name") or ""),
            "platform": str(acc.get("platform") or ""),
            "type": str(acc.get("type") or ""),
            "proxy_id": pid,
            "ts": int(now_ts),
            "at": ts_utc.isoformat(),
            "max_log_id": max_log_id,
            "avg_ttft_ms": acc.get("avg_ttft_ms"),
            "ttft_series_ms": acc.get("ttft_series_ms") or [],
            "affected_users": summarize_affected_users(acc),
        })
        acct_events[key] = kept[-20:]
        touched.add(aid)
    return touched


def evaluate_slow_ttft_account_triggers(
    acct_events: dict[str, Any],
    *,
    now_ts: int,
    window_sec: int = 3600,
    trigger_count: int = 3,
    excluded_account_ids: set[int] | None = None,
    excluded_proxy_ids: set[int] | None = None,
) -> dict[int, list[dict[str, Any]]]:
    """Return {account_id: recent_records} for accounts alerted >= trigger_count times on the same proxy within window_sec."""
    cutoff = now_ts - max(60, int(window_sec))
    need = max(1, int(trigger_count))
    ex_aids = excluded_account_ids or set()
    ex_pids = excluded_proxy_ids or set()
    triggered: dict[int, list[dict[str, Any]]] = {}
    for aid_key, arr in sorted(acct_events.items()):
        if not isinstance(arr, list) or not str(aid_key).isdigit():
            continue
        aid = int(aid_key)
        if aid in ex_aids:
            continue
        recent = [r for r in arr if isinstance(r, dict) and int(r.get("ts") or 0) >= cutoff and r.get("proxy_id") is not None]
        if not recent:
            continue
        latest_pid = int(recent[-1]["proxy_id"])
        if latest_pid in ex_pids:
            continue
        same_proxy = [r for r in recent if int(r["proxy_id"]) == latest_pid]
        if len(same_proxy) >= need:
            triggered[aid] = same_proxy[-need:]
    return triggered


def format_qq_slow_ttft_account_switch(
    *,
    ts_str: str,
    proxy_states: dict[str, Any],
    triggers_by_account: dict[int, list[dict[str, Any]]],
    executed: list[dict[str, Any]],
    failed: list[dict[str, Any]],
    unplaced: list[dict[str, Any]],
    busy_skipped: list[dict[str, Any]],
    backup_path: str | None,
    window_minutes: int = 60,
    trigger_count: int = 3,
    preferred_latency_ms: int = 200,
    is_followup: bool = False,
    reason_note: str | None = None,
    direct_switch: bool = True,
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    header = (
        f"[Sub2API 单账号首字异常补迁通知] {ts_clean}"
        if is_followup
        else f"[Sub2API 单账号首字异常自动换代理] {ts_clean}"
    )
    lines = [header]
    if is_followup:
        lines.append("说明: 此前正在跑流量的单账号首字异常待迁账号已按规则补迁。")
    else:
        lines.append(
            f"触发条件: 同一账号在 {window_minutes} 分钟内于同一代理连续播报 {trigger_count} 次首字异常，自动为该账号更换代理（优先 OpenAI 延迟 < {preferred_latency_ms}ms，避让原出口 IP）"
        )
        trig_lines: list[str] = []
        for aid in sorted(triggers_by_account.keys()):
            recs = triggers_by_account[aid]
            pid = recs[-1].get("proxy_id")
            aname = str(recs[-1].get("account_name") or "")[:24]
            parts: list[str] = []
            for r in recs:
                t_val = int(r.get("ts") or 0)
                t_cst = dt.datetime.fromtimestamp(t_val, tz=CN).strftime("%H:%M") if t_val > 0 else "-"
                avg_ms = r.get("avg_ttft_ms")
                avg_s = f"{float(avg_ms) / 1000.0:.1f}s" if avg_ms is not None else "超时"
                parts.append(f"{t_cst}({avg_s})")
            trig_lines.append(f"- 账号 #{aid}「{aname}」(原代理#{pid}): {' / '.join(parts)}")
        if trig_lines:
            lines.append("触发明细:")
            lines.extend(trig_lines[:10])
    if reason_note:
        lines.append(f"异常说明: {reason_note}")
    if busy_skipped or not direct_switch:
        lines.append(
            f"处理统计: 成功换代理 {len(executed)} 个｜正在跑流量待空闲补迁 {len(busy_skipped)} 个｜无可用节点 {len(unplaced)} 个｜失败 {len(failed)} 个"
        )
    else:
        lines.append(
            f"处理统计: 成功换代理 {len(executed)} 个｜无可用节点 {len(unplaced)} 个｜失败 {len(failed)} 个"
        )
    if direct_switch and executed:
        lines.append("生效说明: 换代理仅对新请求生效，存量在途请求将自然完成。")
    if executed:
        lines.append("更换明细:")
        for m in executed[:10]:
            lat = m.get("to_latency_ms")
            lat_str = f"{float(lat):.0f}ms" if lat is not None else "-"
            fast_tag = f"<{preferred_latency_ms}ms优先" if m.get("to_under_preferred_latency") else "健康节点回退"
            city_only = str(m.get("to_location") or "-").split("/")[-1]
            if m.get("platform") == "openai":
                tz_note = f"，时区同步为 {m.get('new_tz')}" if m.get("tz_will_update") else f"，时区保持 {m.get('new_tz') or m.get('old_tz') or '-'}"
            else:
                tz_note = "（非 OpenAI 号不改时区）"
            lines.append(
                f"- 账号 #{m['account_id']}「{str(m.get('name') or '')[:24]}」: 代理 #{m['from_proxy_id']} -> #{m['to_proxy_id']} ({city_only}，出口 {m.get('to_exit_ip')}，OpenAI 实测 {lat_str} {fast_tag}{tz_note})"
            )
    if unplaced:
        lines.append("暂未切换（无健康空位）: " + "、".join(f"#{u['account_id']}(原#{u['from_proxy_id']})" for u in unplaced[:8]))
    if failed:
        lines.append("切换失败: " + "、".join(f"#{f['account_id']}({f['error']})" for f in failed[:5]))
    if backup_path:
        lines.append(f"变动前快照: {backup_path}")
    return "\n".join(lines)


def active_evacuation_cooldown(state: dict[str, Any], now_ts: int) -> tuple[set[int], set[str]]:
    """Return (proxy_ids, exit_ips) currently in slow-TTFT proxy evacuation cooldown."""
    pids: set[int] = set()
    ips: set[str] = set()
    for k, rec in (state.get("slow_ttft_proxy_cooldown") or {}).items():
        if not isinstance(rec, dict) or int(rec.get("until_ts") or 0) <= now_ts:
            continue
        try:
            pids.add(int(rec.get("proxy_id") if rec.get("proxy_id") is not None else k))
        except (TypeError, ValueError):
            continue
        ip = str(rec.get("exit_ip") or "").strip()
        if ip:
            ips.add(ip)
    return pids, ips


def record_slow_ttft_proxy_events(
    proxy_events: dict[str, Any],
    accounts: list[dict[str, Any]],
    now_ts: int,
    ts_utc: dt.datetime,
    *,
    window_sec: int = 3600,
) -> set[int]:
    """Record latest slow-TTFT alert per (proxy_id, account_id) with affected users."""
    cutoff = now_ts - max(60, int(window_sec))
    touched: set[int] = set()
    for acc in accounts:
        pid_raw = acc.get("proxy_id")
        if pid_raw is None:
            continue
        pid = int(pid_raw)
        aid = int(acc["id"])
        users = summarize_affected_users(acc)
        user_ids: list[int] = []
        user_labels: dict[str, str] = {}
        for u in users:
            uid_raw = u.get("user_id")
            if uid_raw is None:
                continue
            uid = int(uid_raw)
            if uid not in user_ids:
                user_ids.append(uid)
            user_labels[str(uid)] = str(u.get("label") or u.get("email") or f"user#{uid}").strip() or f"user#{uid}"

        p_key = str(pid)
        acct_map = proxy_events.get(p_key)
        if not isinstance(acct_map, dict):
            acct_map = {}
            proxy_events[p_key] = acct_map
        for old_k in list(acct_map.keys()):
            old_rec = acct_map.get(old_k)
            if not isinstance(old_rec, dict) or int(old_rec.get("ts") or 0) < cutoff:
                acct_map.pop(old_k, None)
        acct_map[str(aid)] = {
            "account_id": aid,
            "account_name": str(acc.get("name") or ""),
            "platform": str(acc.get("platform") or ""),
            "type": str(acc.get("type") or ""),
            "proxy_id": pid,
            "ts": int(now_ts),
            "at": ts_utc.isoformat(),
            "max_log_id": int(acc.get("max_log_id") or 0),
            "avg_ttft_ms": acc.get("avg_ttft_ms"),
            "ttft_series_ms": acc.get("ttft_series_ms") or [],
            "user_ids": user_ids,
            "user_labels": user_labels,
        }
        touched.add(pid)
    return touched


def find_distinct_account_user_match(
    records: list[dict[str, Any]],
    target: int = 3,
) -> list[dict[str, Any]]:
    """Find >= target events from mutually distinct accounts AND mutually distinct users via bipartite matching."""
    need = max(1, int(target))
    by_account: dict[int, dict[str, Any]] = {}
    for rec in records:
        if not isinstance(rec, dict) or rec.get("account_id") is None:
            continue
        uids = [int(u) for u in (rec.get("user_ids") or []) if u is not None]
        if not uids:
            continue
        aid = int(rec["account_id"])
        prev = by_account.get(aid)
        if prev is None or int(rec.get("ts") or 0) >= int(prev.get("ts") or 0):
            by_account[aid] = rec

    ordered = sorted(
        by_account.values(),
        key=lambda r: (-int(r.get("ts") or 0), -int(r.get("max_log_id") or 0), int(r["account_id"])),
    )
    if len(ordered) < need:
        return []

    # Maximum bipartite matching: left = distinct account event index, right = distinct user_id
    match_user_to_idx: dict[int, int] = {}

    def _dfs(idx: int, seen_users: set[int]) -> bool:
        for uid in ordered[idx].get("user_ids") or []:
            u = int(uid)
            if u in seen_users:
                continue
            seen_users.add(u)
            if u not in match_user_to_idx or _dfs(match_user_to_idx[u], seen_users):
                match_user_to_idx[u] = idx
                return True
        return False

    for i in range(len(ordered)):
        _dfs(i, set())
        if len(match_user_to_idx) >= need:
            break

    if len(match_user_to_idx) < need:
        return []

    matched_items: list[dict[str, Any]] = []
    for uid, idx in match_user_to_idx.items():
        rec = dict(ordered[idx])
        labels = rec.get("user_labels") or {}
        rec["matched_user_id"] = uid
        rec["matched_user_label"] = str(labels.get(str(uid)) or f"user#{uid}")
        matched_items.append(rec)
    matched_items.sort(key=lambda r: (int(r.get("ts") or 0), int(r["account_id"])))
    return matched_items[:need]


def evaluate_slow_ttft_proxy_triggers(
    proxy_events: dict[str, Any],
    *,
    now_ts: int,
    window_sec: int = 3600,
    trigger_count: int = 3,
    excluded_proxy_ids: set[int] | None = None,
    cooldown_proxy_ids: set[int] | None = None,
) -> dict[int, list[dict[str, Any]]]:
    """Return {proxy_id: matched_trigger_records} for proxies crossing the distinct account/user threshold."""
    cutoff = now_ts - max(60, int(window_sec))
    ex_pids = (excluded_proxy_ids or set()) | (cooldown_proxy_ids or set())
    triggered: dict[int, list[dict[str, Any]]] = {}
    for p_key, acct_map in sorted(proxy_events.items()):
        if not isinstance(acct_map, dict):
            continue
        try:
            pid = int(p_key)
        except (TypeError, ValueError):
            continue
        if pid in ex_pids:
            continue
        recent = [
            rec for rec in acct_map.values()
            if isinstance(rec, dict) and int(rec.get("ts") or 0) >= cutoff
        ]
        matched = find_distinct_account_user_match(recent, target=trigger_count)
        if matched:
            triggered[pid] = matched
    return triggered


def format_qq_slow_ttft_proxy_evacuation(
    *,
    ts_str: str,
    proxy_states: dict[str, Any],
    triggers_by_proxy: dict[int, list[dict[str, Any]]],
    executed: list[dict[str, Any]],
    failed: list[dict[str, Any]],
    unplaced: list[dict[str, Any]],
    busy_skipped: list[dict[str, Any]],
    backup_path: str | None,
    window_minutes: int = 60,
    trigger_count: int = 3,
    preferred_latency_ms: int = 200,
    cooldown_minutes: int = 60,
    is_followup: bool = False,
    reason_note: str | None = None,
    direct_switch: bool = True,
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    header = (
        f"[Sub2API 高延迟代理补迁通知] {ts_clean}"
        if is_followup
        else f"[Sub2API 高延迟代理自动换代理] {ts_clean}"
    )
    pids = sorted(
        set(int(p) for p in triggers_by_proxy.keys())
        | {int(x["from_proxy_id"]) for x in (executed + failed + unplaced + busy_skipped) if x.get("from_proxy_id") is not None}
    )
    p_descs: list[str] = []
    p_ips: list[str] = []
    for pid in pids[:6]:
        pst = proxy_states.get(str(pid)) or {}
        pname = str(pst.get("name") or f"代理#{pid}")[:24]
        eip = str(pst.get("last_known_exit_ip") or "-")
        oai_lat = pst.get("last_openai_latency_ms")
        lat_part = f"，OpenAI 延迟 {float(oai_lat):.0f}ms" if oai_lat is not None else ""
        p_descs.append(f"#{pid}「{pname}」(出口 {eip}{lat_part})")
        if eip and eip != "-":
            p_ips.append(eip)

    lines = [header]
    if is_followup:
        lines.append(f"补迁代理: {'、'.join(p_descs) or '-'}（此前正在跑流量的账号已按规则补迁）")
    else:
        lines.append(
            f"触发条件: {'、'.join(p_descs) or '-'} 在 {window_minutes} 分钟内累计 {trigger_count} 次不同账号/不同用户首字异常，判定当前代理延迟高，已自动迁走全部活跃账号"
        )
        trig_lines: list[str] = []
        for pid in sorted(triggers_by_proxy.keys()):
            for rec in triggers_by_proxy[pid]:
                t_val = int(rec.get("ts") or 0)
                t_cst = dt.datetime.fromtimestamp(t_val, tz=CN).strftime("%H:%M") if t_val > 0 else "-"
                aname = str(rec.get("account_name") or "")[:24]
                uid = rec.get("matched_user_id")
                ulbl = str(rec.get("matched_user_label") or (f"user#{uid}" if uid is not None else "-"))[:24]
                avg_ms = rec.get("avg_ttft_ms")
                avg_note = f"均值 {float(avg_ms) / 1000.0:.1f}s" if avg_ms is not None else "首字超时"
                trig_lines.append(f"- [{pid}] {t_cst} 账号 #{rec['account_id']}「{aname}」→ 用户 #{uid}「{ulbl}」({avg_note})")
        if trig_lines:
            lines.append("触发明细:")
            lines.extend(trig_lines[:12])

    if reason_note:
        lines.append(f"异常说明: {reason_note}")
    if busy_skipped or not direct_switch:
        lines.append(
            f"处理统计: 成功迁走 {len(executed)} 个｜正在跑流量待空闲补迁 {len(busy_skipped)} 个｜无可用节点 {len(unplaced)} 个｜失败 {len(failed)} 个"
        )
    else:
        lines.append(
            f"处理统计: 成功迁走 {len(executed)} 个｜无可用节点 {len(unplaced)} 个｜失败 {len(failed)} 个"
        )
    if direct_switch and executed:
        lines.append("生效说明: 换代理仅对新请求生效，存量在途请求将自然完成。")

    by_target: dict[tuple[int, str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for m in executed:
        by_target[(int(m["to_proxy_id"]), str(m.get("to_exit_ip") or "-"), str(m.get("new_tz") or "-"))].append(m)
    if by_target:
        lines.append("迁移去向:")
        for (tpid, tip, ttz), items in sorted(by_target.items()):
            city_only = str(items[0].get("to_location") or "-").split("/")[-1]
            lat = items[0].get("to_latency_ms")
            lat_str = f"{float(lat):.0f}ms" if lat is not None else "-"
            fast_tag = f"<{preferred_latency_ms}ms优先" if items[0].get("to_under_preferred_latency") else "健康节点回退"
            ids_preview = ",".join(str(x["account_id"]) for x in items[:8])
            if len(items) > 8:
                ids_preview += f"...等共{len(items)}个"
            tz_changed = sum(1 for x in items if x.get("tz_will_update"))
            if tz_changed > 0:
                tz_note = f"，已同步 {tz_changed} 个 OpenAI 号时区为 {ttz}"
            else:
                tz_note = ""
            lines.append(
                f"-> 代理 #{tpid} ({city_only}，出口 {tip}，OpenAI 实测 {lat_str} {fast_tag}): 接手 {len(items)} 个号 [{ids_preview}]{tz_note}"
            )
    if unplaced:
        ids_u = "、".join(f"#{u['account_id']}(原#{u['from_proxy_id']})" for u in unplaced[:8])
        lines.append(f"暂未迁走（无健康空位）: {ids_u}")
    if failed:
        lines.append("迁移失败: " + "、".join(f"#{f['account_id']}({f['error']})" for f in failed[:5]))
    if not is_followup and cooldown_minutes > 0 and pids:
        ip_note = f"（出口 {'/'.join(sorted(set(p_ips))[:4])}）" if p_ips else ""
        lines.append(f"冷却说明: 代理 {', '.join('#' + str(p) for p in pids)}{ip_note} 已进入 {cooldown_minutes} 分钟避让冷却，期间不会将账号迁回。")
    if backup_path:
        lines.append(f"变动前快照: {backup_path}")
    return "\n".join(lines)


def format_qq_slow_ttft_alert(
    accounts: list[dict[str, Any]],
    proxy_states: dict[str, Any],
    ts_str: str,
    *,
    consecutive_count: int = 5,
    threshold_ms: int = 20000,
    pause_minutes: int = 0,
    resume_at_cst: str | None = None,
    failed: list[dict[str, Any]] | None = None,
    alert_only_accounts: list[dict[str, Any]] | None = None,
    triggered_proxy_ids: set[int] | None = None,
    proxy_window_minutes: int = 60,
    proxy_trigger_count: int = 3,
    triggered_account_ids: set[int] | None = None,
    account_window_minutes: int = 60,
    account_trigger_count: int = 3,
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    thresh_s = int(threshold_ms // 1000) if threshold_ms % 1000 == 0 else round(threshold_ms / 1000.0, 1)
    failed = failed or []
    alert_only_accounts = alert_only_accounts or []
    if pause_minutes > 0 and (accounts or failed):
        header = f"[Sub2API 首字超时异常临时停用] {ts_clean}"
        cond_line = f"触发条件: 连续 {consecutive_count} 次请求首字延迟 > {thresh_s}s，OAuth 账号已自动停用 {pause_minutes} 分钟（不换代理，到点自动恢复；上游 API 账号不停用）"
        stat_parts = [f"成功停用(OAuth) {len(accounts)} 个"]
        if alert_only_accounts:
            stat_parts.append(f"仅提醒未停用(非OAuth) {len(alert_only_accounts)} 个")
        if failed:
            stat_parts.append(f"停用失败 {len(failed)} 个")
        stat_line = "处理统计: " + "｜".join(stat_parts)
    else:
        header = f"[Sub2API 首字超时异常提醒] {ts_clean}"
        if pause_minutes > 0:
            cond_line = f"触发条件: 连续 {consecutive_count} 次请求首字延迟 > {thresh_s}s（非 OAuth 上游 API 账号仅播报不停用，不更换代理）"
        else:
            cond_line = f"触发条件: 连续 {consecutive_count} 次请求首字延迟 > {thresh_s}s（当前仅群内播报，不停用账号、不更换代理）"
        stat_line = f"异常账号数: {len(accounts) + len(alert_only_accounts)} 个"

    def _fmt_item(acc: dict[str, Any], with_resume: bool) -> str:
        series = acc.get("ttft_series_ms") or []
        ttft_str = " / ".join(f"{ms / 1000.0:.1f}s" for ms in series) if series else "-"
        avg_ms = acc.get("avg_ttft_ms")
        max_ms = acc.get("max_ttft_ms")
        sp = []
        if avg_ms is not None:
            sp.append(f"均值 {float(avg_ms) / 1000.0:.1f}s")
        if max_ms is not None:
            sp.append(f"最高 {float(max_ms) / 1000.0:.1f}s")
        stat_str = f"（{'，'.join(sp)}）" if sp else ""

        pid = acc.get("proxy_id")
        if pid is not None:
            pst = proxy_states.get(str(pid)) or {}
            pname = str(acc.get("proxy_name") or pst.get("name") or f"代理#{pid}")[:24]
            city = str(pst.get("last_city") or str(pst.get("last_location") or "-").split("/")[-1] or "-")
            exit_ip = pst.get("last_known_exit_ip") or "-"
            oai_lat = pst.get("last_openai_latency_ms")
            lat_note = f"，OpenAI 延迟 {float(oai_lat):.0f}ms" if oai_lat is not None else ""
            proxy_desc = f"#{pid}「{pname}」({city}，出口 {exit_ip}{lat_note})"
        else:
            proxy_desc = "无代理/直连"

        acct_name = str(acc.get("name") or "")[:24]
        atype = str(acc.get("type") or "-")
        detail = (
            f"- 账号 #{acc['id']}「{acct_name}」({acc.get('platform', '-')}/{atype}): 近{consecutive_count}次首字 {ttft_str}{stat_str}\n"
            f"  当前代理: {proxy_desc}"
        )
        users_str = format_affected_users(acc)
        if users_str:
            detail += f"\n  受影响用户: {users_str}"
        if with_resume and pause_minutes > 0 and resume_at_cst:
            detail += f"\n  恢复时间: 预计 {resume_at_cst} 自动恢复调度"
        return detail

    lines = [header, cond_line, stat_line]
    if accounts:
        lines.append("已停用 OAuth 账号明细:" if pause_minutes > 0 else "异常明细:")
        for acc in accounts[:12]:
            lines.append(_fmt_item(acc, with_resume=(pause_minutes > 0)))
        if len(accounts) > 12:
            lines.append(f"... 其余 {len(accounts) - 12} 个账号已省略")
    if alert_only_accounts:
        lines.append("仅提醒未停用（非 OAuth 上游 API）:")
        for acc in alert_only_accounts[:8]:
            lines.append(_fmt_item(acc, with_resume=False))
        if len(alert_only_accounts) > 8:
            lines.append(f"... 其余 {len(alert_only_accounts) - 8} 个非 OAuth 账号已省略")
    if failed:
        lines.append("停用失败: " + "、".join(f"#{f['account_id']}({f['error']})" for f in failed[:6]))
    if triggered_proxy_ids:
        pids_str = "、".join(f"#{p}" for p in sorted(triggered_proxy_ids))
        lines.append(
            f"处理说明: 代理 {pids_str} 在 {proxy_window_minutes} 分钟内已累计 {proxy_trigger_count} 个不同账号/不同用户首字异常，"
            "已触发高延迟自动整节点换代理（详见切换通知）。"
        )
    elif triggered_account_ids:
        aids_str = "、".join(f"#{a}" for a in sorted(triggered_account_ids))
        lines.append(
            f"处理说明: 账号 {aids_str} 在 {account_window_minutes} 分钟内已连续播报 {account_trigger_count} 次首字异常，"
            "已触发自动换代理（详见切换通知）。"
        )
    elif pause_minutes <= 0:
        lines.append("处理说明: 已按规则仅播报不停用账号、不自动换代理，请结合上游/代理状态按需人工排查。")
    return "\n".join(lines)


def resume_due_slow_ttft_accounts(
    paused_state: dict[str, Any],
    now_ts: int,
    ts_utc: dt.datetime,
    *,
    cfg: dict[str, Any] | None = None,
    admin: Any | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Auto-resume accounts that were temporarily paused by slow-TTFT once their pause window expires."""
    due_keys = [
        k for k, rec in list(paused_state.items())
        if isinstance(rec, dict) and int(rec.get("resume_at_ts") or 0) <= now_ts
    ]
    if not due_keys:
        return {"due_count": 0, "resumed": [], "skipped": [], "failed": []}
    if dry_run:
        return {"due_count": len(due_keys), "resumed": [], "skipped": [], "failed": [], "dry_run_due_ids": [int(k) for k in due_keys]}

    ig_ids, ig_names = load_quarantine_group_filter(cfg)
    ig_id_set = set(ig_ids)
    ig_name_set = set(ig_names)

    resumed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    if admin is None:
        try:
            admin = Sub2ApiAdmin()
        except Exception as exc:
            return {"due_count": len(due_keys), "resumed": [], "skipped": [], "failed": [{"error": f"{type(exc).__name__}:{str(exc)[:80]}"}]}

    for k in due_keys:
        rec = paused_state.get(k) or {}
        aid = int(rec.get("account_id") or k)
        try:
            fresh = admin.get_account(aid)
            if fresh.get("status") != "active":
                skipped.append({"account_id": aid, "reason": f"status_{fresh.get('status')}"})
                paused_state.pop(k, None)
                continue
            groups = fresh.get("groups") or []
            group_ids = set(int(x) for x in (fresh.get("group_ids") or []) if x is not None)
            in_quarantine = bool(group_ids & ig_id_set) or any(
                (isinstance(g, dict) and ((g.get("id") in ig_id_set) or (str(g.get("name") or "") in ig_name_set)))
                for g in groups
            )
            if in_quarantine:
                skipped.append({"account_id": aid, "reason": "in_quarantine_group"})
                paused_state.pop(k, None)
                continue
            if fresh.get("schedulable") is True:
                skipped.append({"account_id": aid, "reason": "already_schedulable"})
                paused_state.pop(k, None)
                continue
            admin.set_schedulable(aid, True)
            verify = admin.get_account(aid)
            assert verify.get("schedulable") is True, "resume_schedulable_mismatch"
            resumed.append({"account_id": aid, "name": rec.get("name"), "paused_at": rec.get("paused_at")})
            paused_state.pop(k, None)
        except Exception as exc:
            failed.append({"account_id": aid, "error": f"{type(exc).__name__}:{str(exc)[:80]}"})

    if resumed or skipped or failed:
        append_event(
            {
                "at": ts_utc.isoformat(),
                "type": "slow_ttft_resumed",
                "resumed": resumed,
                "skipped": skipped,
                "failed": failed,
            }
        )
    return {"due_count": len(due_keys), "resumed": resumed, "skipped": skipped, "failed": failed}


def format_qq_slow_ttft_report(
    executed: list[dict[str, Any]],
    failed: list[dict[str, Any]],
    unplaced: list[dict[str, Any]],
    busy_skipped: list[dict[str, Any]],
    backup_path: str | None,
    ts_str: str,
    *,
    consecutive_count: int = 5,
    threshold_ms: int = 20000,
    preferred_latency_ms: int = 200,
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    thresh_s = int(threshold_ms // 1000) if threshold_ms % 1000 == 0 else round(threshold_ms / 1000.0, 1)
    lines = [
        f"[Sub2API 首字超时异常自动换代理] {ts_clean}",
        f"触发条件: 连续 {consecutive_count} 次请求首字延迟 > {thresh_s}s，判定账号异常并自动换代理（优先选择 OpenAI 连接延迟 < {preferred_latency_ms}ms 节点）",
        f"处理统计: 成功换代理 {len(executed)} 个｜正在跑流量先跳过 {len(busy_skipped)} 个｜无可用节点 {len(unplaced)} 个｜失败 {len(failed)} 个",
    ]
    if executed:
        lines.append("更换明细:")
        for item in executed[:10]:
            series = item.get("ttft_series_ms") or []
            ttft_str = " / ".join(f"{ms / 1000.0:.1f}s" for ms in series) if series else "-"
            lat = item.get("to_latency_ms")
            lat_str = f"{float(lat):.0f}ms" if lat is not None else "-"
            if item.get("to_under_preferred_latency"):
                lat_note = f"OpenAI 实测 {lat_str} (<{preferred_latency_ms}ms优先)"
            else:
                lat_note = f"OpenAI 实测 {lat_str} (无<{preferred_latency_ms}ms空位，已回退健康节点)"
            city_only = str(item.get("to_location") or "-").split("/")[-1]
            if item.get("platform") == "openai":
                if item.get("tz_will_update"):
                    tz_note = f"，时区同步为 {item.get('new_tz')}"
                else:
                    tz_note = f"，时区保持 {item.get('new_tz') or item.get('old_tz') or '-'}"
            else:
                tz_note = "（非 OpenAI 号不改时区）"
            acct_name = str(item.get("name") or "")[:24]
            lines.append(
                f"- 账号 #{item['account_id']}「{acct_name}」({item['platform']}): 近{consecutive_count}次首字 {ttft_str}\n"
                f"  代理 #{item['from_proxy_id']} -> #{item['to_proxy_id']} ({city_only}，出口 {item['to_exit_ip']}，{lat_note}{tz_note})"
            )
        if len(executed) > 10:
            lines.append(f"... 其余 {len(executed) - 10} 个账号已省略")
    if unplaced:
        ids_u = "、".join(f"#{u['account_id']}(原代理#{u['from_proxy_id']})" for u in unplaced[:6])
        lines.append(f"暂未切换（无健康空位）: {ids_u}")
    if failed:
        lines.append("切换失败: " + "、".join(f"#{f['account_id']}({f['error']})" for f in failed[:5]))
    if backup_path:
        lines.append(f"变动前快照: {backup_path}")
    return "\n".join(lines)


def fetch_accounts_on_proxies(proxy_ids: list[int], cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    if not proxy_ids:
        return []
    in_sql = ",".join(str(int(i)) for i in proxy_ids)
    ig_ids, ig_names = load_quarantine_group_filter(cfg)
    acct_not_q = sql_account_not_in_quarantine_groups("accounts", ig_ids, ig_names)
    return pg_query_json(
        "SELECT id, name, platform, type, status, schedulable, proxy_id, updated_at, "
        "extra->>'openai_request_timezone' AS openai_request_timezone "
        "FROM accounts WHERE deleted_at IS NULL AND parent_account_id IS NULL "
        "AND status = 'active' "
        f"AND {acct_not_q} "
        f"AND proxy_id IN ({in_sql}) "
        "ORDER BY proxy_id, id"
    )


def normalize_city(city: str | None) -> str:
    if not city:
        return ""
    return re.sub(r"\s+", " ", str(city).strip().lower())


def parse_location_parts(loc: str | None) -> tuple[str, str, str]:
    if not loc:
        return "", "", ""
    parts = [p.strip() for p in str(loc).split("/")]
    while len(parts) < 3:
        parts.append("")
    c, r, city = parts[0], parts[1], parts[2]
    return ("" if c in ("None", "-", "") else c.upper(), "" if r in ("None", "-", "") else r, "" if city in ("None", "-", "") else city)


def infer_country_from_tz(tz: str | None) -> str:
    if not tz:
        return ""
    us_tzs = {
        "America/Los_Angeles", "America/Phoenix", "America/Denver",
        "America/Chicago", "America/New_York", "America/Anchorage", "Pacific/Honolulu",
    }
    if tz in us_tzs:
        return "US"
    prefix_map = {
        "Asia/Tokyo": "JP", "Asia/Singapore": "SG", "Europe/London": "GB",
        "America/Sao_Paulo": "BR", "America/Toronto": "CA", "America/Vancouver": "CA",
    }
    return prefix_map.get(tz, "")


def plan_migrations(
    accounts_to_move: list[dict[str, Any]],
    candidate_ids: list[int],
    cand_probes: dict[int, dict[str, Any]],
    all_proxy_state: dict[str, Any],
    proxy_counts: dict[int, int],
    max_per_proxy: int,
    preferred_per_proxy: int = 5,
    capacity_tiers: tuple[dict[str, Any], ...] | None = None,
    allow_soft_overflow: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tiers = normalize_capacity_tiers(capacity_tiers)
    p_cnt = dict(proxy_counts)
    exit_cnt: dict[str, int] = collections.Counter()

    for key, pst in all_proxy_state.items():
        pid = int(key)
        ip = (cand_probes.get(pid) or {}).get("exit_ip") or pst.get("last_known_exit_ip")
        if ip and pst.get("db_status") == "active":
            exit_cnt[ip] += p_cnt.get(pid, 0)

    def _probe_lat(pid: int) -> float | None:
        t = cand_probes[pid]
        val = t.get("openai_latency_ms") if t.get("openai_latency_ms") is not None else t.get("latency_ms")
        return float(val) if val is not None else None

    migrations: list[dict[str, Any]] = []
    unplaced: list[dict[str, Any]] = []

    for acc in accounts_to_move:
        src_pst = all_proxy_state.get(str(acc.get("proxy_id"))) or {}
        loc_c, _, loc_city = parse_location_parts(src_pst.get("last_location"))
        src_country = (src_pst.get("last_country") or loc_c or infer_country_from_tz(src_pst.get("last_timezone") or acc.get("openai_request_timezone"))).upper()
        src_city = normalize_city(src_pst.get("last_city") or loc_city)
        src_tz = src_pst.get("last_timezone") or acc.get("openai_request_timezone") or ""

        def geo_tier(pid: int) -> int:
            t = cand_probes[pid]
            c_country = (t.get("country") or "").upper()
            c_city = normalize_city(t.get("city"))
            c_tz = t.get("timezone") or ""
            if src_city and c_city and c_city == src_city and (not src_country or c_country == src_country):
                return 0
            if src_tz and c_tz == src_tz and (not src_country or c_country == src_country):
                return 1
            if src_country and c_country == src_country:
                return 2
            return 3

        target_pid, cap_eval = pick_best_exit_id(
            candidate_ids,
            _probe_lat,
            lambda pid: exit_cnt.get(cand_probes[pid]["exit_ip"], 0),
            lambda pid: p_cnt.get(pid, 0),
            geo_tier,
            allow_soft_overflow=allow_soft_overflow,
            tiers=tiers,
        )
        if target_pid is None:
            unplaced.append({"account_id": acc["id"], "name": acc["name"], "platform": acc["platform"], "from_proxy_id": acc["proxy_id"], "reason": "capacity_full"})
            continue

        t_res = cand_probes[target_pid]
        p_cnt[target_pid] = p_cnt.get(target_pid, 0) + 1
        exit_cnt[t_res["exit_ip"]] += 1

        is_openai = acc["platform"] == "openai"
        old_tz = acc.get("openai_request_timezone")
        new_tz = t_res["timezone"] if is_openai else old_tz

        migrations.append(
            {
                "account_id": acc["id"],
                "name": acc["name"],
                "platform": acc["platform"],
                "status": acc["status"],
                "schedulable": acc["schedulable"],
                "from_proxy_id": acc["proxy_id"],
                "to_proxy_id": target_pid,
                "to_proxy_name": t_res["name"],
                "to_exit_ip": t_res["exit_ip"],
                "to_latency_ms": _probe_lat(target_pid),
                "to_soft_overflow": bool((cap_eval or {}).get("is_overflow")),
                "to_location": f"{t_res.get('country')}/{t_res.get('region')}/{t_res.get('city')}",
                "geo_tier": geo_tier(target_pid),
                "old_tz": old_tz,
                "new_tz": new_tz,
                "tz_will_update": bool(is_openai and new_tz and new_tz != old_tz),
            }
        )

    return migrations, unplaced


def compute_hold_sig(accounts: list[dict[str, Any]]) -> str:
    """Stable signature for AI HOLD cooldown & alert throttling, invariant to candidate-list jitter."""
    pairs = sorted((int(a["id"]), int(a["proxy_id"]) if a.get("proxy_id") is not None else 0) for a in accounts)
    return hashlib.sha256(json.dumps({"stranded": pairs}).encode()).hexdigest()[:16]


def should_throttle_alert(state: dict[str, Any], key: str, sig: str, cooldown_sec: int = 3600) -> bool:
    rec = state["alert_sigs"].get(key)
    now_ts = int(now_utc().timestamp())
    if rec and rec.get("sig") == sig and (now_ts - int(rec.get("ts", 0))) < cooldown_sec:
        return True
    state["alert_sigs"][key] = {"sig": sig, "ts": now_ts}
    return False


def decision_zh(decision: str) -> str:
    return {
        "APPROVE_ALL": "全部通过（同意自动迁移）",
        "APPROVE_SUBSET": "部分通过（仅允许迁到安全节点）",
        "HOLD": "暂缓迁移",
    }.get(decision, decision)


def format_qq_migration_report(
    offline_proxies: list[dict[str, Any]],
    verdict: dict[str, Any],
    executed: list[dict[str, Any]],
    failed: list[dict[str, Any]],
    unplaced: list[dict[str, Any]],
    busy_skipped: list[dict[str, Any]],
    backup_path: str | None,
    ts_str: str,
    max_per_proxy: int = 10,
) -> str:
    migrated_by_src = collections.Counter(
        int(x["from_proxy_id"]) for x in executed if x.get("from_proxy_id") is not None
    )
    failed_by_src = collections.Counter(
        int(x["from_proxy_id"]) for x in failed if x.get("from_proxy_id") is not None
    )
    offline_map = {int(p["id"]): p for p in offline_proxies if p.get("id") is not None}
    active_src_ids = sorted(
        set(migrated_by_src) | set(failed_by_src),
        key=lambda pid: (-migrated_by_src[pid], -failed_by_src[pid], pid),
    )
    if active_src_ids:
        display_proxies = [
            offline_map.get(pid, {"id": pid, "name": f"代理#{pid}"}) for pid in active_src_ids
        ]
        total_offline = len(set(offline_map) | set(active_src_ids))
    else:
        display_proxies = offline_proxies
        total_offline = len(offline_proxies)

    off_str = "、".join(
        f"#{p['id']}「{str(p.get('name') or '')[:20]}」" for p in display_proxies[:6]
    )
    if len(display_proxies) > 6:
        off_str += f" 等共 {len(display_proxies)} 个"

    ts_clean = ts_str.replace(" CST", "")
    lines = [
        f"[Sub2API 代理自动切换通知] {ts_clean}",
        f"下面这些代理持续掉线已确认不可用，已把上面挂着的号挪到健康节点：{off_str}（当前累计掉线代理共 {total_offline} 个）",
        f"AI 审核结果: {decision_zh(verdict['decision'])}（{verdict.get('reason_zh', '')}）",
        f"切换统计: 成功挪走 {len(executed)} 个｜正在跑流量先跳过 {len(busy_skipped)} 个｜装不下留原位 {len(unplaced)} 个｜失败 {len(failed)} 个",
    ]
    by_target: dict[tuple[int, str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for m in executed:
        by_target[(m["to_proxy_id"], m["to_exit_ip"], m["new_tz"] or "-")].append(m)
    if by_target:
        lines.append("具体挪到哪里去了:")
        for (pid, ip, tz), items in sorted(by_target.items()):
            tz_changed = sum(1 for x in items if x["tz_will_update"])
            non_oai = sum(1 for x in items if x["platform"] != "openai")
            ids_preview = ",".join(str(x["account_id"]) for x in items[:8])
            if len(items) > 8:
                ids_preview += f"...等共{len(items)}个"
            city_only = str(items[0].get("to_location") or "-").split("/")[-1]
            if tz_changed > 0 and non_oai > 0:
                tz_note = f"，顺便改了 {tz_changed} 个 OpenAI 号的时区为 {tz}，另外 {non_oai} 个非 OpenAI 号保持不动"
            elif tz_changed > 0:
                tz_note = f"，顺便把这 {tz_changed} 个 OpenAI 号的时区改成了当地时区 ({tz})"
            elif non_oai == len(items):
                tz_note = f"（全是非 OpenAI 号，只换代理不改时区）"
            else:
                tz_note = f"（OpenAI 时区本来就是 {tz}，不用改）"
            lines.append(f"-> 代理 #{pid} ({city_only}，出口 {ip}): 接手 {len(items)} 个号 [{ids_preview}]{tz_note}")
    if unplaced:
        lines.append(f"提示: 剩下健康的代理都已达到 {max_per_proxy} 个号上限，还有 {len(unplaced)} 个号先放着没硬塞，等有空位或老代理恢复再自动挪。")
    if failed:
        lines.append("挪动失败: " + "、".join(f"#{f['account_id']}({f['error']})" for f in failed[:5]))
    if backup_path:
        lines.append(f"变动前快照: {backup_path}")
    return "\n".join(lines)


def transition_proxy_state(
    prev: dict[str, Any],
    proxy_row: dict[str, Any],
    probe_res: dict[str, Any],
    cfg: dict[str, Any],
    ts_utc: dt.datetime,
) -> tuple[dict[str, Any], str | None]:
    """Advance per-proxy two-stage state machine. Returns (new_proxy_state, event_flag)."""
    norm_thresh = int(cfg.get("normal_fail_threshold", 5))
    ver_thresh = int(cfg.get("verify_fail_threshold", 5))
    rec_thresh = int(cfg.get("recovery_healthy_threshold", 3))
    lat_limit = int(cfg.get("latency_threshold_ms", 600))
    blocked = set(cfg.get("blocked_countries", []))

    phase = prev.get("phase") or ("offline" if prev.get("state") == "offline" else "normal")
    norm_fails = int(prev.get("normal_fail_streak", 0))
    ver_fails = int(prev.get("verify_fail_streak", 0))
    rec_ok = int(prev.get("recovery_ok_streak", 0))
    last_ip = probe_res.get("exit_ip") or prev.get("last_known_exit_ip")
    event_flag: str | None = None

    trace_ok = bool(probe_res["trace_ok"])
    codex_ok = probe_res.get("codex_ok")
    lat = probe_res.get("latency_ms")
    country_ok = bool(probe_res.get("country") and probe_res["country"] not in blocked)

    if phase == "normal":
        if trace_ok:
            norm_fails = 0
        else:
            norm_fails += 1
            if norm_fails >= norm_thresh:
                phase = "verifying"
                ver_fails = 0
                event_flag = "escalated_to_verify"
    elif phase == "verifying":
        # Verify phase probes trace + codex every 1 minute for 5 minutes
        if not trace_ok and codex_ok is False:
            ver_fails += 1
            if ver_fails >= ver_thresh:
                phase = "offline"
                rec_ok = 0
                event_flag = "confirmed_offline"
        else:
            # Either connectivity or Codex handshake succeeded -> false alarm / recovered
            phase = "normal"
            norm_fails = 0
            ver_fails = 0
            event_flag = "verify_cleared"
    elif phase == "offline":
        # Recovering check: if trace_only passed, next minute will check trace_codex; or if already trace_codex
        if probe_res["mode"] == "trace_only":
            if trace_ok:
                phase = "recovering"
                rec_ok = 0
        else:
            if trace_ok and codex_ok and country_ok and lat is not None and lat < lat_limit:
                rec_ok += 1
                if rec_ok >= rec_thresh:
                    phase = "normal"
                    norm_fails = 0
                    ver_fails = 0
                    rec_ok = 0
                    event_flag = "recovered"
            else:
                phase = "offline"
                rec_ok = 0
    elif phase == "recovering":
        if trace_ok and codex_ok and country_ok and lat is not None and lat < lat_limit:
            rec_ok += 1
            if rec_ok >= rec_thresh:
                phase = "normal"
                norm_fails = 0
                ver_fails = 0
                rec_ok = 0
                event_flag = "recovered"
        else:
            phase = "offline"
            rec_ok = 0

    # Preserve rich GeoIP fields; if exit_ip is known and city/tz is missing or IP changed, resolve once from cache/GeoIP
    prev_c, prev_r, prev_city = parse_location_parts(prev.get("last_location"))
    geo_c = probe_res.get("country") or prev.get("last_country") or prev_c or None
    geo_r = probe_res.get("region") or (prev.get("last_region") or prev_r if last_ip == prev.get("last_known_exit_ip") else None) or None
    geo_city = probe_res.get("city") or (prev.get("last_city") or prev_city if last_ip == prev.get("last_known_exit_ip") else None) or None
    geo_tz = probe_res.get("timezone") or (prev.get("last_timezone") if last_ip == prev.get("last_known_exit_ip") else None) or None

    if last_ip and (not geo_city or not geo_tz):
        try:
            g = resolve_ip_geo(last_ip)
            if g:
                geo_c = g.get("country") or geo_c
                geo_r = g.get("region") or geo_r
                geo_city = g.get("city") or geo_city
                geo_tz = g.get("timezone") or geo_tz
        except Exception:
            pass

    state_str = "offline" if phase in ("offline", "recovering") else "online"
    new_rec = {
        "id": proxy_row["id"],
        "name": proxy_row["name"],
        "db_status": proxy_row["status"],
        "state": state_str,
        "phase": phase,
        "normal_fail_streak": norm_fails,
        "verify_fail_streak": ver_fails,
        "recovery_ok_streak": rec_ok,
        "last_known_exit_ip": last_ip,
        "last_probe_ts": int(ts_utc.timestamp()),
        "last_probe_mode": probe_res["mode"],
        "last_trace_ok": trace_ok,
        "last_codex_ok": codex_ok,
        "last_latency_ms": lat,
        "last_openai_latency_ms": probe_res.get("openai_latency_ms") if probe_res.get("openai_latency_ms") is not None else prev.get("last_openai_latency_ms"),
        "last_country": geo_c,
        "last_region": geo_r,
        "last_city": geo_city,
        "last_location": f"{geo_c}/{geo_r}/{geo_city}" if geo_c else prev.get("last_location"),
        "last_timezone": geo_tz or prev.get("last_timezone"),
        "updated_at": ts_utc.isoformat(),
    }
    return new_rec, event_flag


def run_cycle(dry_run: bool = False, force_probe_all: bool = False) -> dict[str, Any]:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    if not cfg.get("enabled", True) or (ROOT / "DISABLED").exists():
        return {"status": "disabled"}

    state = load_state()
    ts_utc = now_utc()
    now_ts = int(ts_utc.timestamp())
    ts_cn = ts_utc.astimezone(CN).strftime("%Y-%m-%d %H:%M:%S CST")

    try:
        compat_res = run_compat_guard(
            dry_run=dry_run,
            qq_target_group_id=cfg.get("qq_target_group_id"),
            ts_utc=ts_utc,
        )
    except Exception as exc:
        compat_res = {"error": f"{type(exc).__name__}:{str(exc)[:180]}", "offline_proxy_ids": [], "all_compat_proxy_ids": []}
    host_public_ip = compat_res.get("host_public_ip")
    compat_offline_ids = {int(x) for x in compat_res.get("offline_proxy_ids") or []}
    all_compat_ids = {int(x) for x in compat_res.get("all_compat_proxy_ids") or []}

    tracked_ids = {int(k) for k, v in state["proxies"].items() if v.get("state") == "offline" or v.get("phase") in ("verifying", "offline", "recovering")}
    proxies = fetch_monitored_proxies(cfg, tracked_ids)
    normal_interval = int(cfg.get("normal_probe_interval_seconds", 110))
    tiers = normalize_capacity_tiers(cfg.get("capacity_tiers"))
    lat_limit = int(cfg.get("latency_threshold_ms", max_eligible_latency_ms(tiers)))
    blocked = set(cfg.get("blocked_countries", []))
    max_per_proxy = int(cfg.get("max_accounts_per_proxy", 10))
    preferred_per_proxy = int(cfg.get("preferred_accounts_per_proxy", 5))
    proxy_evac_window_sec = max(60, int(cfg.get("slow_ttft_proxy_window_minutes", 60)) * 60)
    prune_slow_ttft_proxy_state(state, now_ts, proxy_evac_window_sec)
    evac_cooldown_ids, evac_cooldown_exit_ips = active_evacuation_cooldown(state, now_ts)

    tasks: list[tuple[dict[str, Any], str]] = []
    for p in proxies:
        key = str(p["id"])
        prev = state["proxies"].get(key) or {}
        phase = prev.get("phase") or ("offline" if prev.get("state") == "offline" else "normal")
        last_probe_ts = int(prev.get("last_probe_ts") or 0)

        if phase == "verifying" or phase == "recovering":
            tasks.append((p, "trace_codex"))
        elif force_probe_all or (now_ts - last_probe_ts) >= normal_interval:
            # Both 'normal' and 'offline' probe lightweight trace every 2 minutes
            tasks.append((p, "trace_only"))

    probe_results = run_targeted_probes(
        tasks, latency_threshold_ms=lat_limit, blocked_countries=blocked, resolve_geo=False
    )
    for pid, res in probe_results.items():
        if pid in all_compat_ids:
            res["trace_ok"] = False
            res["error"] = "compat_direct_fallback"
        elif host_public_ip and res.get("exit_ip") == host_public_ip:
            res["trace_ok"] = False
            res["error"] = "host_ip_direct_leak"

    just_confirmed_offline: list[dict[str, Any]] = []
    just_recovered: list[dict[str, Any]] = []
    escalated: list[int] = []

    live_keys = {str(p["id"]) for p in proxies}
    for k in list(state["proxies"].keys()):
        if k not in live_keys:
            state["proxies"].pop(k, None)

    for p in proxies:
        pid = p["id"]
        key = str(pid)
        prev = state["proxies"].get(
            key,
            {"id": pid, "name": p["name"], "db_status": p["status"], "state": "online", "phase": "normal", "normal_fail_streak": 0, "verify_fail_streak": 0, "recovery_ok_streak": 0},
        )
        # Keep db_status fresh even on skipped odd-minute ticks
        prev["name"] = p["name"]
        prev["db_status"] = p["status"]
        if pid not in probe_results:
            state["proxies"][key] = prev
            continue

        new_rec, ev_flag = transition_proxy_state(prev, p, probe_results[pid], cfg, ts_utc)
        state["proxies"][key] = new_rec
        if ev_flag == "escalated_to_verify":
            escalated.append(pid)
        elif ev_flag == "confirmed_offline":
            just_confirmed_offline.append({"id": pid, "name": p["name"], "last_ip": new_rec.get("last_known_exit_ip")})
        elif ev_flag == "recovered":
            just_recovered.append({"id": pid, "name": p["name"], "exit_ip": probe_results[pid].get("exit_ip")})

    for k, rec in state["proxies"].items():
        if int(k) not in compat_offline_ids:
            rec.pop("compat_fallback", None)
            rec.pop("compat_reason", None)
    for pid in sorted(compat_offline_ids):
        key = str(pid)
        if key in state["proxies"]:
            rec = state["proxies"][key]
            was_offline = (rec.get("state") == "offline")
            rec["state"] = "offline"
            rec["phase"] = "offline"
            rec["recovery_ok_streak"] = 0
            rec["compat_fallback"] = True
            rec["compat_reason"] = "mihomo_compatible_direct_fallback"
            rec["last_trace_ok"] = False
            rec["last_codex_ok"] = False
            rec["last_error"] = "compat_direct_fallback"
            rec["last_probe_ts"] = now_ts
            rec["last_probe_mode"] = "compat_guard"
            if not was_offline:
                just_confirmed_offline.append({"id": pid, "name": rec.get("name"), "last_ip": rec.get("last_known_exit_ip") or host_public_ip, "reason": "compat_direct_fallback"})
    just_recovered = [r for r in just_recovered if r["id"] not in all_compat_ids]

    if just_recovered and not dry_run:
        # Resolve geo for recovered proxies for cleaner QQ notice
        rec_probes = run_targeted_probes(
            [(p, "full_candidate") for p in proxies if any(r["id"] == p["id"] for r in just_recovered)],
            latency_threshold_ms=lat_limit,
            blocked_countries=blocked,
            resolve_geo=True,
        )
        rec_lines = []
        for r in just_recovered:
            rp = rec_probes.get(r["id"], {})
            rec_lines.append(f"- 代理 #{r['id']}「{r['name']}」已经恢复畅通可用，出口 IP {rp.get('exit_ip') or r.get('exit_ip')}（当地时区 {rp.get('timezone') or '-'}）")
        rec_msg = f"[Sub2API 代理恢复上线] {ts_cn.replace(' CST', '')}\n" + "\n".join(rec_lines)
        ok_q, detail_q = send_qq_message(rec_msg, cfg.get("qq_target_group_id"))
        append_event({"at": ts_utc.isoformat(), "type": "proxy_recovered", "recovered": just_recovered, "qq": detail_q, "qq_ok": ok_q})

    confirmed_offline_ids = sorted(
        int(k) for k, v in state["proxies"].items() if v.get("state") == "offline"
    )
    offline_exit_ips = {
        state["proxies"][str(pid)]["last_known_exit_ip"]
        for pid in confirmed_offline_ids
        if state["proxies"][str(pid)].get("last_known_exit_ip")
    }

    report: dict[str, Any] = {
        "checked_at": ts_utc.isoformat(),
        "beijing": ts_cn,
        "dry_run": dry_run,
        "monitored_count": len(proxies),
        "probed_this_tick": len(tasks),
        "escalated_to_verify": escalated,
        "verifying_ids": sorted(int(k) for k, v in state["proxies"].items() if v.get("phase") == "verifying"),
        "confirmed_offline_ids": confirmed_offline_ids,
        "just_confirmed_offline": just_confirmed_offline,
        "just_recovered": just_recovered,
        "compat_guard": {
            "findings_count": compat_res.get("findings_count", 0),
            "disabled_proxies": compat_res.get("disabled_proxies", []),
            "offline_proxy_ids": sorted(compat_offline_ids),
            "qq_sent": compat_res.get("qq_sent", False),
            "error": compat_res.get("error"),
        },
        "action": "none",
    }

    migrated_account_ids_this_tick: set[int] = set()
    shared_cand_probes: dict[int, dict[str, Any]] = {}

    if confirmed_offline_ids:
        stranded = fetch_accounts_on_proxies(confirmed_offline_ids, cfg=cfg)
        report["stranded_count"] = len(stranded)
        if stranded:
            proxy_counts = fetch_account_counts_by_proxy()
            # Potential candidates: active in DB, normal/online in watchdog (not offline/verifying), with < 15 accounts
            potential_cands = [
                p for p in proxies
                if p["status"] == "active"
                and state["proxies"][str(p["id"])]["phase"] == "normal"
                and state["proxies"][str(p["id"])]["normal_fail_streak"] == 0
                and p["id"] not in all_compat_ids
                and p["id"] not in evac_cooldown_ids
                and state["proxies"][str(p["id"])].get("last_known_exit_ip") not in evac_cooldown_exit_ips
                and (not host_public_ip or state["proxies"][str(p["id"])].get("last_known_exit_ip") != host_public_ip)
            ]

            if not potential_cands:
                sig = hashlib.sha256(json.dumps({"off": confirmed_offline_ids, "acc": [a["id"] for a in stranded], "cap": 0}).encode()).hexdigest()[:16]
                report["action"] = "capacity_full_no_spare"
                if not dry_run and not should_throttle_alert(state, "capacity_full", sig, cooldown_sec=3600):
                    msg = (
                        f"[Sub2API 代理掉线但备用位置满了] {ts_cn.replace(' CST', '')}\n"
                        f"掉线代理: {', '.join('#' + str(i) for i in confirmed_offline_ids)}\n"
                        f"受影响账号: {len(stranded)} 个\n"
                        f"原因说明: 剩下的在线代理都已经挂满 {max_per_proxy} 个号了，按规则不硬塞也不乱开未启用代理；先放着，等有空位或老代理恢复就会自动挪走。"
                    )
                    send_qq_message(msg, cfg.get("qq_target_group_id"))
            else:
                # Only now run full verification (trace + api + codex + GeoIP) on candidate proxies!
                cand_probes = run_targeted_probes(
                    [(p, "full_candidate") for p in potential_cands],
                    latency_threshold_ms=lat_limit,
                    blocked_countries=blocked,
                    resolve_geo=True,
                )
                shared_cand_probes.update(cand_probes)
                # Refresh cached exit_ip/location/tz/openai_latency on tested candidates
                for pid, res in cand_probes.items():
                    if res.get("exit_ip"):
                        state["proxies"][str(pid)]["last_known_exit_ip"] = res["exit_ip"]
                        state["proxies"][str(pid)]["last_country"] = res.get("country")
                        state["proxies"][str(pid)]["last_region"] = res.get("region")
                        state["proxies"][str(pid)]["last_city"] = res.get("city")
                        state["proxies"][str(pid)]["last_timezone"] = res.get("timezone")
                        state["proxies"][str(pid)]["last_location"] = f"{res.get('country')}/{res.get('region')}/{res.get('city')}"
                    if res.get("openai_latency_ms") is not None:
                        state["proxies"][str(pid)]["last_openai_latency_ms"] = res["openai_latency_ms"]

                healthy_candidates = sorted(
                    pid for pid, res in cand_probes.items()
                    if res["candidate_eligible"]
                    and pid not in evac_cooldown_ids
                    and res.get("exit_ip") not in offline_exit_ips
                    and res.get("exit_ip") not in evac_cooldown_exit_ips
                    and (not host_public_ip or res.get("exit_ip") != host_public_ip)
                )
                busy_map = active_busy_accounts([a["id"] for a in stranded])
                idle_stranded = [a for a in stranded if a["id"] not in busy_map]
                busy_skipped = [{"account_id": a["id"], "slots": busy_map[a["id"]]} for a in stranded if a["id"] in busy_map]

                if not healthy_candidates:
                    report["action"] = "no_healthy_candidate_passed_full_check"
                elif idle_stranded:
                    proposed, unplaced = plan_migrations(
                        idle_stranded, healthy_candidates, cand_probes, state["proxies"], proxy_counts, max_per_proxy, preferred_per_proxy=preferred_per_proxy, capacity_tiers=tiers
                    )
                    arb_sig = compute_hold_sig(idle_stranded)

                    prev_arb = state.get("last_arbitration") or {}
                    cooldown_sec = int(cfg.get("migration_cooldown_minutes", 10)) * 60
                    in_hold_cooldown = (
                        prev_arb.get("sig") == arb_sig
                        and prev_arb.get("decision") == "HOLD"
                        and (now_ts - int(prev_arb.get("ts", 0))) < cooldown_sec
                    )

                    if in_hold_cooldown:
                        report["action"] = "hold_cooldown_skipped"
                    else:
                        wl_set = set(int(x) for x in cfg.get("whitelist_proxy_ids", []))
                        ai_payload = {
                            "checked_at": ts_cn,
                            "rules_verified": {
                                "two_stage_offline_confirmed_or_compat_fallback": True,
                                "normal_2m_fails_required": int(cfg.get("normal_fail_threshold", 5)),
                                "verify_1m_codex_fails_required": int(cfg.get("verify_fail_threshold", 5)),
                                "capacity_tiers_openai_ms": list(tiers),
                                "soft_cap_overflow_allowed_for_tiers": [f"<{t['max_latency_ms']}ms(base={t['cap']})" for t in tiers if t["soft"]],
                                "timezone_sync_policy": "openai_only_overwrite_from_geoip",
                            },
                            "offline_proxies": [state["proxies"][str(pid)] for pid in confirmed_offline_ids],
                            "healthy_candidates": [
                                {
                                    "proxy_id": pid,
                                    "name": cand_probes[pid]["name"],
                                    "db_status": cand_probes[pid]["status"],
                                    "in_whitelist_or_active_pool": (pid in wl_set) or bool(cfg.get("include_active_db_proxies", True)),
                                    "trace_ok": cand_probes[pid]["trace_ok"],
                                    "api_401_json_ok": cand_probes[pid]["api_ok"],
                                    "codex_401_json_ok": cand_probes[pid]["codex_ok"],
                                    "exit_ip": cand_probes[pid]["exit_ip"],
                                    "fault_domain_isolated_from_offline": cand_probes[pid]["exit_ip"] not in offline_exit_ips,
                                    "location": f"{cand_probes[pid]['country']}/{cand_probes[pid]['region']}/{cand_probes[pid]['city']}",
                                    "iana_timezone": cand_probes[pid]["timezone"],
                                    "latency_ms": cand_probes[pid]["latency_ms"],
                                    "openai_latency_ms": cand_probes[pid].get("openai_latency_ms"),
                                    "openai_api_latency_ms": cand_probes[pid].get("api_latency_ms"),
                                    "openai_codex_latency_ms": cand_probes[pid].get("codex_latency_ms"),
                                    "trace_latency_ms": cand_probes[pid].get("trace_latency_ms"),
                                    "current_accounts": proxy_counts.get(pid, 0),
                                    "remaining_slots": max(0, max_per_proxy - proxy_counts.get(pid, 0)),
                                }
                                for pid in healthy_candidates
                            ],
                            "proposed_migrations": proposed,
                            "unplaced_due_to_cap": len(unplaced),
                        }

                        if dry_run:
                            report["action"] = "dry_run_plan_ready"
                            report["proposed"] = proposed
                            report["unplaced"] = unplaced
                        else:
                            try:
                                verdict = arbitrate(ai_payload, model=cfg.get("ai_model", "sub2api-local/gpt-6.1-terra"), timeout_sec=int(cfg.get("ai_timeout_seconds", 60)))
                            except Exception as exc:
                                verdict = {"decision": "HOLD", "approved_target_proxy_ids": [], "reason_zh": f"AI裁决调用失败({type(exc).__name__})，安全冻结", "error": str(exc)[:180]}

                            state["last_arbitration"] = {"sig": arb_sig, "decision": verdict["decision"], "ts": now_ts, "reason": verdict.get("reason_zh")}

                            if verdict["decision"] == "HOLD":
                                report["action"] = "ai_hold"
                                report["verdict"] = verdict
                                sig = hashlib.sha256(f"hold:{arb_sig}".encode()).hexdigest()[:16]
                                if not should_throttle_alert(state, "ai_hold", sig, cooldown_sec=1800):
                                    active_src_pids = sorted({int(a["proxy_id"]) for a in stranded if a.get("proxy_id") is not None})
                                    src_str = ", ".join("#" + str(i) for i in (active_src_pids or confirmed_offline_ids)[:8])
                                    msg = (
                                        f"[Sub2API 代理掉线暂缓挪号提醒] {ts_cn.replace(' CST', '')}\n"
                                        f"受影响掉线代理: {src_str}（当前累计掉线 {len(confirmed_offline_ids)} 个） ｜ 受影响账号: {len(stranded)} 个\n"
                                        f"当前处理: 稳妥起见本轮先不动（暂不迁移）\n"
                                        f"原因: {verdict.get('reason_zh')}"
                                    )
                                    send_qq_message(msg, cfg.get("qq_target_group_id"))
                                append_event({"at": ts_utc.isoformat(), "type": "ai_hold", "offline": confirmed_offline_ids, "verdict": verdict})
                            else:
                                final_cands = healthy_candidates
                                if verdict["decision"] == "APPROVE_SUBSET":
                                    final_cands = sorted(set(verdict["approved_target_proxy_ids"]) & set(healthy_candidates))
                                final_plan, final_unplaced = plan_migrations(
                                    idle_stranded, final_cands, cand_probes, state["proxies"], proxy_counts, max_per_proxy, preferred_per_proxy=preferred_per_proxy, capacity_tiers=tiers
                                )
                                if not final_plan:
                                    report["action"] = "approved_subset_empty_or_full"
                                else:
                                    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
                                    bfile = BACKUP_DIR / f"backup-{ts_utc.strftime('%Y%m%dT%H%M%SZ')}.json"
                                    atomic_write_json(bfile, {"before_accounts": idle_stranded, "offline_proxies": confirmed_offline_ids, "plan": final_plan})

                                    admin = Sub2ApiAdmin()
                                    executed: list[dict[str, Any]] = []
                                    failed: list[dict[str, Any]] = []

                                    for step in final_plan:
                                        aid = step["account_id"]
                                        if active_busy_accounts([aid]):
                                            busy_skipped.append({"account_id": aid, "reason": "became_busy"})
                                            continue
                                        try:
                                            fresh = admin.get_account(aid)
                                            if fresh["proxy_id"] != step["from_proxy_id"]:
                                                continue
                                            if step["platform"] == "openai" and step["new_tz"]:
                                                merged_extra = dict(fresh.get("extra") or {})
                                                merged_extra["openai_request_timezone"] = step["new_tz"]
                                                admin.update_account(aid, {"proxy_id": step["to_proxy_id"], "extra": merged_extra})
                                            else:
                                                admin.bulk_update_proxy([aid], step["to_proxy_id"])

                                            verify = admin.get_account(aid)
                                            assert verify["proxy_id"] == step["to_proxy_id"], "proxy_id_mismatch"
                                            assert verify["status"] == fresh["status"] and verify["schedulable"] == fresh["schedulable"], "status_or_sched_drifted"
                                            if step["platform"] == "openai" and step["new_tz"]:
                                                assert (verify.get("extra") or {}).get("openai_request_timezone") == step["new_tz"], "tz_mismatch"
                                            executed.append(step)
                                            migrated_account_ids_this_tick.add(int(aid))
                                        except Exception as exc:
                                            failed.append({"account_id": aid, "from_proxy_id": step.get("from_proxy_id"), "error": f"{type(exc).__name__}:{str(exc)[:80]}"})

                                    report["action"] = "migrated"
                                    report["executed_count"] = len(executed)
                                    report["failed_count"] = len(failed)
                                    report["unplaced_count"] = len(final_unplaced)
                                    report["verdict"] = verdict
                                    report["backup_file"] = str(bfile)
                                    actual_src_ids = sorted({int(x["from_proxy_id"]) for x in executed if x.get("from_proxy_id") is not None})
                                    ledger_src_ids = actual_src_ids or confirmed_offline_ids
                                    try:
                                        ledger_res = record_change(
                                            actor="proxy_watchdog",
                                            action="failover_migrate",
                                            summary_zh=f"掉线代理 {','.join('#'+str(i) for i in ledger_src_ids)} 自动迁移 {len(executed)} 个账号（累计掉线 {len(confirmed_offline_ids)} 个）",
                                            items=executed,
                                            backup_data={"before_accounts": idle_stranded, "offline_proxies": confirmed_offline_ids, "plan": final_plan},
                                        )
                                        report["ledger"] = ledger_res
                                    except Exception:
                                        pass

                                    if executed or failed:
                                        off_objs = [state["proxies"][str(pid)] for pid in confirmed_offline_ids]
                                        qq_text = format_qq_migration_report(
                                            off_objs, verdict, executed, failed, final_unplaced, busy_skipped, str(bfile), ts_cn, max_per_proxy=max_per_proxy
                                        )
                                        ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
                                        report["qq_ok"] = ok_q
                                        report["qq_detail"] = detail_q
                                    append_event(
                                        {
                                            "at": ts_utc.isoformat(),
                                            "type": "failover_executed",
                                            "offline": confirmed_offline_ids,
                                            "verdict": verdict,
                                            "executed": executed,
                                            "failed": failed,
                                            "unplaced": final_unplaced,
                                            "backup": str(bfile),
                                        }
                                    )

    slow_ttft_report = run_slow_ttft_check(
        cfg=cfg,
        state=state,
        proxies=proxies,
        ts_utc=ts_utc,
        ts_cn=ts_cn,
        now_ts=now_ts,
        lat_limit=lat_limit,
        blocked=blocked,
        max_per_proxy=max_per_proxy,
        preferred_per_proxy=preferred_per_proxy,
        all_compat_ids=all_compat_ids,
        host_public_ip=host_public_ip,
        confirmed_offline_ids=confirmed_offline_ids,
        offline_exit_ips=offline_exit_ips,
        already_migrated_account_ids=migrated_account_ids_this_tick,
        shared_cand_probes=shared_cand_probes,
        dry_run=dry_run,
    )
    report["slow_ttft"] = slow_ttft_report

    atomic_write_json(STATE_PATH, state)
    atomic_write_json(LATEST_PATH, report)
    return report


def _apply_proxy_switch_step(admin: Sub2ApiAdmin, step: dict[str, Any]) -> dict[str, Any] | None:
    """Apply a single proxy migration via Admin API, touching `extra` only when OpenAI TZ changes."""
    aid = int(step["account_id"])
    fresh = admin.get_account(aid)
    if fresh.get("status") != "active" or fresh.get("proxy_id") != step["from_proxy_id"]:
        return None
    fresh_extra = fresh.get("extra") if isinstance(fresh.get("extra"), dict) else {}
    fresh_tz = fresh_extra.get("openai_request_timezone")
    need_tz_update = bool(step["platform"] == "openai" and step.get("new_tz") and step["new_tz"] != fresh_tz)
    if need_tz_update:
        merged_extra = dict(fresh_extra)
        merged_extra["openai_request_timezone"] = step["new_tz"]
        admin.update_account(aid, {"proxy_id": step["to_proxy_id"], "extra": merged_extra})
    else:
        admin.bulk_update_proxy([aid], step["to_proxy_id"])

    verify = admin.get_account(aid)
    assert verify["proxy_id"] == step["to_proxy_id"], "proxy_id_mismatch"
    assert verify["status"] == fresh["status"] and verify["schedulable"] == fresh["schedulable"], "status_or_sched_drifted"
    if need_tz_update:
        assert (verify.get("extra") or {}).get("openai_request_timezone") == step["new_tz"], "tz_mismatch"
    applied = dict(step)
    applied["tz_will_update"] = need_tz_update
    return applied


def evacuate_slow_ttft_proxies(
    *,
    cfg: dict[str, Any],
    state: dict[str, Any],
    proxies: list[dict[str, Any]],
    ts_utc: dt.datetime,
    ts_cn: str,
    now_ts: int,
    lat_limit: int,
    blocked: set[str],
    max_per_proxy: int,
    preferred_per_proxy: int,
    preferred_lat: int,
    all_compat_ids: set[int],
    host_public_ip: str | None,
    confirmed_offline_ids: list[int],
    offline_exit_ips: set[str],
    already_migrated_account_ids: set[int],
    shared_cand_probes: dict[int, dict[str, Any]],
    newly_triggered_proxies: dict[int, list[dict[str, Any]]],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Evacuate all active non-quarantined accounts off proxies that triggered repeated slow-TTFT across distinct accounts/users."""
    window_min = max(1, int(cfg.get("slow_ttft_proxy_window_minutes", 60)))
    trigger_count = max(1, int(cfg.get("slow_ttft_proxy_trigger_count", 3)))
    cooldown_min = max(1, int(cfg.get("slow_ttft_proxy_cooldown_minutes", 60)))
    pending_timeout_min = max(5, int(cfg.get("slow_ttft_proxy_pending_timeout_minutes", 30)))
    wait_idle = bool(cfg.get("slow_ttft_switch_wait_idle", False))

    proxy_events = state.setdefault("slow_ttft_proxy_events", {})
    cooldown_map = state.setdefault("slow_ttft_proxy_cooldown", {})
    pending_map = state.setdefault("slow_ttft_proxy_pending", {})
    offline_set = set(confirmed_offline_ids)

    pending_pids = {
        int(k) for k, v in pending_map.items()
        if str(k).isdigit() and isinstance(v, dict) and v.get("account_ids") and int(v.get("deadline_ts") or 0) > now_ts
        and int(k) not in offline_set
    }
    new_pids = sorted(pid for pid in newly_triggered_proxies.keys() if pid not in offline_set)
    followup_pids = sorted(pid for pid in pending_pids if pid not in new_pids)
    all_evac_pids = sorted(set(new_pids) | set(followup_pids))

    if not all_evac_pids:
        return {"triggered_proxy_ids": [], "pending_proxy_ids": [], "action": "none"}

    is_followup_only = not new_pids
    evac_set = set(all_evac_pids)
    raw_accounts = fetch_accounts_on_proxies(all_evac_pids, cfg=cfg)

    accounts_to_move: list[dict[str, Any]] = []
    for acc in raw_accounts:
        aid = int(acc["id"])
        pid = int(acc["proxy_id"])
        if aid in already_migrated_account_ids:
            continue
        if pid in new_pids:
            accounts_to_move.append(acc)
        else:
            p_rec = pending_map.get(str(pid)) or {}
            allow_ids = {int(x) for x in (p_rec.get("account_ids") or [])}
            if aid in allow_ids:
                accounts_to_move.append(acc)

    # Refresh pending_map for follow-ups whose accounts already left
    if not dry_run:
        for pid in list(followup_pids):
            remaining_for_pid = [int(a["id"]) for a in accounts_to_move if int(a["proxy_id"]) == pid]
            if not remaining_for_pid:
                pending_map.pop(str(pid), None)

    out: dict[str, Any] = {
        "triggered_proxy_ids": new_pids,
        "followup_proxy_ids": followup_pids,
        "target_accounts_count": len(accounts_to_move),
        "window_minutes": window_min,
        "trigger_count": trigger_count,
        "cooldown_minutes": cooldown_min,
        "action": "none",
    }

    evac_exit_ips = {
        str((state["proxies"].get(str(pid)) or {}).get("last_known_exit_ip") or "").strip()
        for pid in all_evac_pids
        if (state["proxies"].get(str(pid)) or {}).get("last_known_exit_ip")
    }

    def _mark_triggered_cooldown_and_clear(pending_by_pid: dict[int, list[int]], cooldown_override_sec: int | None = None) -> None:
        if dry_run:
            return
        cd_sec = cooldown_override_sec if cooldown_override_sec is not None else (cooldown_min * 60)
        for pid in new_pids:
            pst = state["proxies"].get(str(pid)) or {}
            cooldown_map[str(pid)] = {
                "proxy_id": pid,
                "proxy_name": pst.get("name") or f"代理#{pid}",
                "exit_ip": pst.get("last_known_exit_ip"),
                "evacuated_at_ts": now_ts,
                "until_ts": now_ts + cd_sec,
                "reason": "slow_ttft_proxy_high_latency",
                "triggers": newly_triggered_proxies.get(pid) or [],
            }
            proxy_events.pop(str(pid), None)
        for pid in all_evac_pids:
            rem_ids = sorted(set(pending_by_pid.get(pid) or []))
            if rem_ids:
                prev_p = pending_map.get(str(pid)) or {}
                pst = state["proxies"].get(str(pid)) or {}
                pending_map[str(pid)] = {
                    "proxy_id": pid,
                    "proxy_name": pst.get("name") or prev_p.get("proxy_name") or f"代理#{pid}",
                    "exit_ip": pst.get("last_known_exit_ip") or prev_p.get("exit_ip"),
                    "started_ts": int(prev_p.get("started_ts") or now_ts),
                    "deadline_ts": int(prev_p.get("deadline_ts") or (now_ts + pending_timeout_min * 60)),
                    "account_ids": rem_ids,
                    "triggers": newly_triggered_proxies.get(pid) or prev_p.get("triggers") or [],
                }
            else:
                pending_map.pop(str(pid), None)

    if not accounts_to_move:
        _mark_triggered_cooldown_and_clear({})
        out["action"] = "no_active_accounts_to_move"
        return out

    busy_map = active_busy_accounts([int(a["id"]) for a in accounts_to_move]) if wait_idle else {}
    idle_accts = [a for a in accounts_to_move if int(a["id"]) not in busy_map]
    busy_skipped = [
        {"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"]), "slots": busy_map[int(a["id"])]}
        for a in accounts_to_move
        if int(a["id"]) in busy_map
    ]
    out["busy_skipped_count"] = len(busy_skipped)

    if not idle_accts:
        pending_by_pid: dict[int, list[int]] = collections.defaultdict(list)
        for b in busy_skipped:
            pending_by_pid[int(b["from_proxy_id"])].append(int(b["account_id"]))
        _mark_triggered_cooldown_and_clear(pending_by_pid)
        out["action"] = "all_busy_pending"
        if not dry_run and not is_followup_only:
            qq_text = format_qq_slow_ttft_proxy_evacuation(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_proxy=newly_triggered_proxies,
                executed=[],
                failed=[],
                unplaced=[],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                cooldown_minutes=cooldown_min,
                is_followup=False,
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
            append_event({
                "at": ts_utc.isoformat(),
                "type": "slow_ttft_proxy_evacuation_pending",
                "triggered_proxy_ids": new_pids,
                "triggers": {str(k): v for k, v in newly_triggered_proxies.items()},
                "busy_skipped": busy_skipped,
                "qq_ok": ok_q,
                "qq_detail": detail_q,
            })
        return out

    cooldown_ids, cooldown_exit_ips = active_evacuation_cooldown(state, now_ts)
    banned_pids = evac_set | offline_set | all_compat_ids | cooldown_ids
    banned_ips = evac_exit_ips | offline_exit_ips | cooldown_exit_ips

    proxy_counts = fetch_account_counts_by_proxy()
    tiers = normalize_capacity_tiers(cfg.get("capacity_tiers"))
    potential_cands = [
        p for p in proxies
        if p["status"] == "active"
        and str(p["id"]) in state["proxies"]
        and state["proxies"][str(p["id"])]["phase"] == "normal"
        and state["proxies"][str(p["id"])]["normal_fail_streak"] == 0
        and int(p["id"]) not in banned_pids
        and (state["proxies"][str(p["id"])].get("last_known_exit_ip") not in banned_ips)
        and (not host_public_ip or state["proxies"][str(p["id"])].get("last_known_exit_ip") != host_public_ip)
    ]

    if not potential_cands:
        pending_by_pid = collections.defaultdict(list)
        for a in accounts_to_move:
            pending_by_pid[int(a["proxy_id"])].append(int(a["id"]))
        _mark_triggered_cooldown_and_clear(pending_by_pid, cooldown_override_sec=min(cooldown_min, 30) * 60)
        out["action"] = "no_spare_proxy_capacity"
        sig = hashlib.sha256(json.dumps({"evac_no_cap": all_evac_pids, "accts": [int(a["id"]) for a in idle_accts]}).encode()).hexdigest()[:16]
        if not dry_run and not should_throttle_alert(state, "slow_ttft_proxy_no_cap", sig, cooldown_sec=1800):
            qq_text = format_qq_slow_ttft_proxy_evacuation(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_proxy=newly_triggered_proxies,
                executed=[],
                failed=[],
                unplaced=[{"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"])} for a in idle_accts],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                cooldown_minutes=cooldown_min,
                is_followup=is_followup_only,
                reason_note=f"当前其余在线活跃代理均已达到 {max_per_proxy} 个账号上限，无法完成整节点迁移，请扩容或排查代理池。",
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
        return out

    def _cached_lat(p: dict[str, Any]) -> float:
        pst = state["proxies"].get(str(p["id"])) or {}
        val = pst.get("last_openai_latency_ms")
        if val is None:
            val = pst.get("last_latency_ms")
        return float(val) if val is not None else 9999.0

    fast_pool = sorted(
        [
            p for p in potential_cands
            if _cached_lat(p) < preferred_lat
            or (state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is None
        ],
        key=lambda p: (
            0 if ((state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is not None and float((state["proxies"].get(str(p["id"])) or {})["last_openai_latency_ms"]) < preferred_lat) else 1,
            _cached_lat(p),
            proxy_counts.get(p["id"], 0),
            int(p["id"]),
        ),
    )
    fallback_pool = sorted(
        [p for p in potential_cands if p not in fast_pool],
        key=lambda p: (_cached_lat(p), proxy_counts.get(p["id"], 0), int(p["id"])),
    )

    cand_probes: dict[int, dict[str, Any]] = dict(shared_cand_probes)

    def _probe_batch(batch: list[dict[str, Any]]) -> None:
        to_probe = [p for p in batch if int(p["id"]) not in cand_probes]
        if not to_probe:
            return
        probed = run_targeted_probes(
            [(p, "full_candidate") for p in to_probe],
            latency_threshold_ms=lat_limit,
            blocked_countries=blocked,
            resolve_geo=True,
        )
        cand_probes.update(probed)
        shared_cand_probes.update(probed)
        for pid, res in probed.items():
            if str(pid) in state["proxies"]:
                if res.get("exit_ip"):
                    state["proxies"][str(pid)]["last_known_exit_ip"] = res["exit_ip"]
                    state["proxies"][str(pid)]["last_country"] = res.get("country")
                    state["proxies"][str(pid)]["last_region"] = res.get("region")
                    state["proxies"][str(pid)]["last_city"] = res.get("city")
                    state["proxies"][str(pid)]["last_timezone"] = res.get("timezone")
                    state["proxies"][str(pid)]["last_location"] = f"{res.get('country')}/{res.get('region')}/{res.get('city')}"
                if res.get("openai_latency_ms") is not None:
                    state["proxies"][str(pid)]["last_openai_latency_ms"] = res["openai_latency_ms"]
                elif res.get("latency_ms") is not None:
                    state["proxies"][str(pid)]["last_latency_ms"] = res["latency_ms"]

    def _eligible_pids() -> list[int]:
        return sorted(
            pid for pid, res in cand_probes.items()
            if res.get("candidate_eligible")
            and int(pid) not in banned_pids
            and evaluate_exit_capacity(
                res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms"),
                proxy_counts.get(pid, 0),
                allow_soft_overflow=True,
                tiers=tiers,
            )["eligible"]
            and (res.get("exit_ip") not in banned_ips)
            and (not host_public_ip or res.get("exit_ip") != host_public_ip)
        )

    def _openai_lat(pid: int) -> float | None:
        res = cand_probes[pid]
        val = res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms")
        return float(val) if val is not None else None

    def _remaining_slots(pids: list[int]) -> int:
        return sum(max(0, max_per_proxy - proxy_counts.get(pid, 0)) for pid in pids)

    _probe_batch(fast_pool[:24])
    fast_healthy = [
        pid for pid in _eligible_pids()
        if _openai_lat(pid) is not None and _openai_lat(pid) < preferred_lat
    ]
    if len(fast_healthy) < max(3, len(idle_accts)) or _remaining_slots(fast_healthy) < len(idle_accts):
        if len(fast_pool) > 24:
            _probe_batch(fast_pool[24:])
        fast_healthy = [
            pid for pid in _eligible_pids()
            if _openai_lat(pid) is not None and _openai_lat(pid) < preferred_lat
        ]
    if not fast_healthy or _remaining_slots(fast_healthy) < len(idle_accts):
        _probe_batch(fallback_pool[:24])
    if _remaining_slots(_eligible_pids()) < len(idle_accts) and len(fallback_pool) > 24:
        _probe_batch(fallback_pool[24:])

    healthy_candidates = _eligible_pids()
    if not healthy_candidates:
        pending_by_pid = collections.defaultdict(list)
        for a in accounts_to_move:
            pending_by_pid[int(a["proxy_id"])].append(int(a["id"]))
        _mark_triggered_cooldown_and_clear(pending_by_pid, cooldown_override_sec=min(cooldown_min, 30) * 60)
        out["action"] = "no_healthy_candidate_passed_full_check"
        sig = hashlib.sha256(json.dumps({"evac_no_healthy": all_evac_pids}).encode()).hexdigest()[:16]
        if not dry_run and not should_throttle_alert(state, "slow_ttft_proxy_no_healthy", sig, cooldown_sec=1800):
            qq_text = format_qq_slow_ttft_proxy_evacuation(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_proxy=newly_triggered_proxies,
                executed=[],
                failed=[],
                unplaced=[{"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"])} for a in idle_accts],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                cooldown_minutes=cooldown_min,
                is_followup=is_followup_only,
                reason_note=f"候选节点均未通过 OpenAI 实测健康检查（延迟要求 < {lat_limit}ms），暂缓迁移。",
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
        return out

    planned, unplaced = plan_slow_ttft_migrations(
        idle_accts,
        healthy_candidates,
        cand_probes,
        state["proxies"],
        proxy_counts,
        max_per_proxy,
        preferred_latency_ms=preferred_lat,
        preferred_per_proxy=preferred_per_proxy,
        capacity_tiers=tiers,
    )

    if dry_run:
        out["action"] = "dry_run_evacuate_ready"
        out["planned"] = planned
        out["unplaced"] = unplaced
        out["busy_skipped"] = busy_skipped
        out["preview_qq"] = format_qq_slow_ttft_proxy_evacuation(
            ts_str=ts_cn,
            proxy_states=state["proxies"],
            triggers_by_proxy=newly_triggered_proxies,
            executed=planned,
            failed=[],
            unplaced=unplaced,
            busy_skipped=busy_skipped,
            backup_path=None,
            window_minutes=window_min,
            trigger_count=trigger_count,
            preferred_latency_ms=preferred_lat,
            cooldown_minutes=cooldown_min,
            is_followup=is_followup_only,
            direct_switch=not wait_idle,
        )
        return out

    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    bfile = BACKUP_DIR / f"slow-ttft-proxy-backup-{ts_utc.strftime('%Y%m%dT%H%M%SZ')}.json"
    atomic_write_json(
        bfile,
        {
            "before_accounts": idle_accts,
            "evacuated_proxy_ids": all_evac_pids,
            "triggers": {str(k): v for k, v in newly_triggered_proxies.items()},
            "plan": planned,
        },
    )

    admin = Sub2ApiAdmin()
    executed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for step in planned:
        aid = int(step["account_id"])
        if wait_idle and active_busy_accounts([aid]):
            busy_skipped.append({"account_id": aid, "from_proxy_id": int(step["from_proxy_id"]), "reason": "became_busy"})
            continue
        try:
            applied = _apply_proxy_switch_step(admin, step)
            if applied is None:
                continue
            executed.append(applied)
            already_migrated_account_ids.add(aid)
        except Exception as exc:
            failed.append({
                "account_id": aid,
                "from_proxy_id": step.get("from_proxy_id"),
                "error": f"{type(exc).__name__}:{str(exc)[:80]}",
            })

    pending_by_pid = collections.defaultdict(list)
    for b in busy_skipped:
        pending_by_pid[int(b["from_proxy_id"])].append(int(b["account_id"]))
    for u in unplaced:
        pending_by_pid[int(u["from_proxy_id"])].append(int(u["account_id"]))
    _mark_triggered_cooldown_and_clear(pending_by_pid)

    out["action"] = "evacuated" if executed else ("failed" if failed else "pending_busy_or_unplaced")
    out["executed_count"] = len(executed)
    out["failed_count"] = len(failed)
    out["unplaced_count"] = len(unplaced)
    out["busy_skipped_count"] = len(busy_skipped)
    out["backup_file"] = str(bfile)

    if executed:
        try:
            ledger_res = record_change(
                actor="proxy_watchdog",
                action="slow_ttft_migrate",
                summary_zh=f"高延迟代理 {','.join('#' + str(p) for p in all_evac_pids)}（{window_min}m内{trigger_count}次不同账号/用户首字异常）整节点迁移 {len(executed)} 个账号",
                items=executed,
                backup_data={"before_accounts": idle_accts, "evacuated_proxy_ids": all_evac_pids, "plan": planned},
            )
            out["ledger"] = ledger_res
        except Exception:
            pass

    if executed or failed or unplaced or (busy_skipped and not is_followup_only):
        qq_text = format_qq_slow_ttft_proxy_evacuation(
            ts_str=ts_cn,
            proxy_states=state["proxies"],
            triggers_by_proxy=newly_triggered_proxies,
            executed=executed,
            failed=failed,
            unplaced=unplaced,
            busy_skipped=busy_skipped,
            backup_path=str(bfile),
            window_minutes=window_min,
            trigger_count=trigger_count,
            preferred_latency_ms=preferred_lat,
            cooldown_minutes=cooldown_min,
            is_followup=is_followup_only,
            direct_switch=not wait_idle,
        )
        ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
        out["qq_ok"] = ok_q
        out["qq_detail"] = detail_q

    append_event({
        "at": ts_utc.isoformat(),
        "type": "slow_ttft_proxy_evacuated",
        "is_followup": is_followup_only,
        "evacuated_proxy_ids": all_evac_pids,
        "triggers": {str(k): v for k, v in newly_triggered_proxies.items()},
        "executed": executed,
        "failed": failed,
        "unplaced": unplaced,
        "busy_skipped": busy_skipped,
        "backup": str(bfile),
    })
    return out


def switch_repeated_slow_ttft_accounts(
    *,
    cfg: dict[str, Any],
    state: dict[str, Any],
    proxies: list[dict[str, Any]],
    ts_utc: dt.datetime,
    ts_cn: str,
    now_ts: int,
    lat_limit: int,
    blocked: set[str],
    max_per_proxy: int,
    preferred_per_proxy: int,
    preferred_lat: int,
    all_compat_ids: set[int],
    host_public_ip: str | None,
    confirmed_offline_ids: list[int],
    offline_exit_ips: set[str],
    already_migrated_account_ids: set[int],
    shared_cand_probes: dict[int, dict[str, Any]],
    newly_triggered_accounts: dict[int, list[dict[str, Any]]],
    evacuated_proxy_ids: set[int] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Switch proxy for individual accounts that repeatedly triggered slow-TTFT alerts on the same proxy within window."""
    window_min = max(1, int(cfg.get("slow_ttft_account_window_minutes", 60)))
    trigger_count = max(1, int(cfg.get("slow_ttft_account_trigger_count", 3)))
    pending_timeout_min = max(5, int(cfg.get("slow_ttft_account_pending_timeout_minutes", 30)))
    wait_idle = bool(cfg.get("slow_ttft_switch_wait_idle", False))

    acct_events = state.setdefault("slow_ttft_account_events", {})
    pending_map = state.setdefault("slow_ttft_account_pending", {})
    offline_set = set(confirmed_offline_ids)
    evac_set = evac_pids = set(evacuated_proxy_ids or set())

    new_aids = sorted(
        aid for aid, recs in newly_triggered_accounts.items()
        if aid not in already_migrated_account_ids
        and recs
        and int(recs[-1]["proxy_id"]) not in offline_set
        and int(recs[-1]["proxy_id"]) not in evac_set
    )
    pending_aids = sorted(
        int(k) for k, v in pending_map.items()
        if str(k).isdigit()
        and isinstance(v, dict)
        and int(v.get("deadline_ts") or 0) > now_ts
        and int(k) not in new_aids
        and int(k) not in already_migrated_account_ids
        and v.get("from_proxy_id") is not None
        and int(v["from_proxy_id"]) not in offline_set
        and int(v["from_proxy_id"]) not in evac_set
    )
    all_aids = sorted(set(new_aids) | set(pending_aids))
    if not all_aids:
        return {"triggered_account_ids": [], "followup_account_ids": [], "action": "none"}

    is_followup_only = not new_aids
    expected_from_pid: dict[int, int] = {}
    for aid in new_aids:
        expected_from_pid[aid] = int(newly_triggered_accounts[aid][-1]["proxy_id"])
    for aid in pending_aids:
        expected_from_pid[aid] = int(pending_map[str(aid)]["from_proxy_id"])

    raw_accounts = fetch_accounts_on_proxies(sorted(set(expected_from_pid.values())), cfg=cfg)
    accounts_to_move = [
        a for a in raw_accounts
        if int(a["id"]) in expected_from_pid
        and int(a["proxy_id"]) == expected_from_pid[int(a["id"])]
        and int(a["id"]) not in already_migrated_account_ids
    ]

    if not dry_run:
        still_ids = {int(a["id"]) for a in accounts_to_move}
        for aid in list(pending_aids):
            if aid not in still_ids:
                pending_map.pop(str(aid), None)
        for aid in new_aids:
            if aid not in still_ids:
                acct_events.pop(str(aid), None)

    out: dict[str, Any] = {
        "triggered_account_ids": new_aids,
        "followup_account_ids": pending_aids,
        "target_accounts_count": len(accounts_to_move),
        "window_minutes": window_min,
        "trigger_count": trigger_count,
        "action": "none",
    }

    def _finalize_state(pending_items: dict[int, dict[str, Any]]) -> None:
        if dry_run:
            return
        for aid in new_aids:
            acct_events.pop(str(aid), None)
        for aid in all_aids:
            if aid in pending_items:
                prev_p = pending_map.get(str(aid)) or {}
                info = pending_items[aid]
                pending_map[str(aid)] = {
                    "account_id": aid,
                    "from_proxy_id": int(info["from_proxy_id"]),
                    "started_ts": int(prev_p.get("started_ts") or now_ts),
                    "deadline_ts": int(prev_p.get("deadline_ts") or (now_ts + pending_timeout_min * 60)),
                    "triggers": newly_triggered_accounts.get(aid) or prev_p.get("triggers") or [],
                }
            else:
                pending_map.pop(str(aid), None)

    if not accounts_to_move:
        _finalize_state({})
        out["action"] = "no_active_accounts_to_move"
        return out

    busy_map = active_busy_accounts([int(a["id"]) for a in accounts_to_move]) if wait_idle else {}
    idle_accts = [a for a in accounts_to_move if int(a["id"]) not in busy_map]
    busy_skipped = [
        {"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"]), "slots": busy_map[int(a["id"])]}
        for a in accounts_to_move
        if int(a["id"]) in busy_map
    ]
    out["busy_skipped_count"] = len(busy_skipped)

    if not idle_accts:
        pending_items = {int(b["account_id"]): {"from_proxy_id": int(b["from_proxy_id"])} for b in busy_skipped}
        _finalize_state(pending_items)
        out["action"] = "all_busy_pending"
        if not dry_run and not is_followup_only:
            qq_text = format_qq_slow_ttft_account_switch(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_account=newly_triggered_accounts,
                executed=[],
                failed=[],
                unplaced=[],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                is_followup=False,
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
            append_event({
                "at": ts_utc.isoformat(),
                "type": "slow_ttft_account_switch_pending",
                "triggered_account_ids": new_aids,
                "busy_skipped": busy_skipped,
                "qq_ok": ok_q,
                "qq_detail": detail_q,
            })
        return out

    cooldown_ids, cooldown_exit_ips = active_evacuation_cooldown(state, now_ts)
    banned_pids = offline_set | all_compat_ids | cooldown_ids | evac_pids
    banned_ips = offline_exit_ips | cooldown_exit_ips

    proxy_counts = fetch_account_counts_by_proxy()
    tiers = normalize_capacity_tiers(cfg.get("capacity_tiers"))
    potential_cands = [
        p for p in proxies
        if p["status"] == "active"
        and str(p["id"]) in state["proxies"]
        and state["proxies"][str(p["id"])]["phase"] == "normal"
        and state["proxies"][str(p["id"])]["normal_fail_streak"] == 0
        and int(p["id"]) not in banned_pids
        and (state["proxies"][str(p["id"])].get("last_known_exit_ip") not in banned_ips)
        and (not host_public_ip or state["proxies"][str(p["id"])].get("last_known_exit_ip") != host_public_ip)
    ]

    if not potential_cands:
        pending_items = {int(a["id"]): {"from_proxy_id": int(a["proxy_id"])} for a in accounts_to_move}
        _finalize_state(pending_items)
        out["action"] = "no_spare_proxy_capacity"
        sig = hashlib.sha256(json.dumps({"acct_sw_no_cap": all_aids}).encode()).hexdigest()[:16]
        if not dry_run and not should_throttle_alert(state, "slow_ttft_acct_no_cap", sig, cooldown_sec=1800):
            qq_text = format_qq_slow_ttft_account_switch(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_account=newly_triggered_accounts,
                executed=[],
                failed=[],
                unplaced=[{"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"])} for a in idle_accts],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                is_followup=is_followup_only,
                reason_note=f"当前其余在线活跃代理均已达到 {max_per_proxy} 个账号上限，无法自动换代理。",
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
        return out

    def _cached_lat(p: dict[str, Any]) -> float:
        pst = state["proxies"].get(str(p["id"])) or {}
        val = pst.get("last_openai_latency_ms")
        if val is None:
            val = pst.get("last_latency_ms")
        return float(val) if val is not None else 9999.0

    fast_pool = sorted(
        [
            p for p in potential_cands
            if _cached_lat(p) < preferred_lat
            or (state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is None
        ],
        key=lambda p: (
            0 if ((state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is not None and float((state["proxies"].get(str(p["id"])) or {})["last_openai_latency_ms"]) < preferred_lat) else 1,
            _cached_lat(p),
            proxy_counts.get(p["id"], 0),
            int(p["id"]),
        ),
    )
    fallback_pool = sorted(
        [p for p in potential_cands if p not in fast_pool],
        key=lambda p: (_cached_lat(p), proxy_counts.get(p["id"], 0), int(p["id"])),
    )

    cand_probes: dict[int, dict[str, Any]] = dict(shared_cand_probes)

    def _probe_batch(batch: list[dict[str, Any]]) -> None:
        to_probe = [p for p in batch if int(p["id"]) not in cand_probes]
        if not to_probe:
            return
        probed = run_targeted_probes(
            [(p, "full_candidate") for p in to_probe],
            latency_threshold_ms=lat_limit,
            blocked_countries=blocked,
            resolve_geo=True,
        )
        cand_probes.update(probed)
        shared_cand_probes.update(probed)
        for pid, res in probed.items():
            if str(pid) in state["proxies"]:
                if res.get("exit_ip"):
                    state["proxies"][str(pid)]["last_known_exit_ip"] = res["exit_ip"]
                    state["proxies"][str(pid)]["last_country"] = res.get("country")
                    state["proxies"][str(pid)]["last_region"] = res.get("region")
                    state["proxies"][str(pid)]["last_city"] = res.get("city")
                    state["proxies"][str(pid)]["last_timezone"] = res.get("timezone")
                    state["proxies"][str(pid)]["last_location"] = f"{res.get('country')}/{res.get('region')}/{res.get('city')}"
                if res.get("openai_latency_ms") is not None:
                    state["proxies"][str(pid)]["last_openai_latency_ms"] = res["openai_latency_ms"]
                elif res.get("latency_ms") is not None:
                    state["proxies"][str(pid)]["last_latency_ms"] = res["latency_ms"]

    def _eligible_pids() -> list[int]:
        return sorted(
            pid for pid, res in cand_probes.items()
            if res.get("candidate_eligible")
            and int(pid) not in banned_pids
            and evaluate_exit_capacity(
                res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms"),
                proxy_counts.get(pid, 0),
                allow_soft_overflow=True,
                tiers=tiers,
            )["eligible"]
            and (res.get("exit_ip") not in banned_ips)
            and (not host_public_ip or res.get("exit_ip") != host_public_ip)
        )

    def _openai_lat(pid: int) -> float | None:
        res = cand_probes[pid]
        val = res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms")
        return float(val) if val is not None else None

    src_pids = {int(a["proxy_id"]) for a in idle_accts}
    _probe_batch(fast_pool[:24])
    fast_healthy = [
        pid for pid in _eligible_pids()
        if pid not in src_pids and _openai_lat(pid) is not None and _openai_lat(pid) < preferred_lat
    ]
    if len(fast_healthy) < max(3, len(idle_accts)) and len(fast_pool) > 24:
        _probe_batch(fast_pool[24:])
        fast_healthy = [
            pid for pid in _eligible_pids()
            if pid not in src_pids and _openai_lat(pid) is not None and _openai_lat(pid) < preferred_lat
        ]
    if not fast_healthy:
        _probe_batch(fallback_pool[:24])

    healthy_candidates = _eligible_pids()
    if not healthy_candidates:
        pending_items = {int(a["id"]): {"from_proxy_id": int(a["proxy_id"])} for a in accounts_to_move}
        _finalize_state(pending_items)
        out["action"] = "no_healthy_candidate_passed_full_check"
        sig = hashlib.sha256(json.dumps({"acct_sw_no_healthy": all_aids}).encode()).hexdigest()[:16]
        if not dry_run and not should_throttle_alert(state, "slow_ttft_acct_no_healthy", sig, cooldown_sec=1800):
            qq_text = format_qq_slow_ttft_account_switch(
                ts_str=ts_cn,
                proxy_states=state["proxies"],
                triggers_by_account=newly_triggered_accounts,
                executed=[],
                failed=[],
                unplaced=[{"account_id": int(a["id"]), "from_proxy_id": int(a["proxy_id"])} for a in idle_accts],
                busy_skipped=busy_skipped,
                backup_path=None,
                window_minutes=window_min,
                trigger_count=trigger_count,
                preferred_latency_ms=preferred_lat,
                is_followup=is_followup_only,
                reason_note=f"候选节点均未通过 OpenAI 实测健康检查（延迟要求 < {lat_limit}ms），暂缓切换。",
                direct_switch=not wait_idle,
            )
            ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
            out["qq_ok"] = ok_q
            out["qq_detail"] = detail_q
        return out

    planned, unplaced = plan_slow_ttft_migrations(
        idle_accts,
        healthy_candidates,
        cand_probes,
        state["proxies"],
        proxy_counts,
        max_per_proxy,
        preferred_latency_ms=preferred_lat,
        preferred_per_proxy=preferred_per_proxy,
        capacity_tiers=tiers,
    )

    if dry_run:
        out["action"] = "dry_run_switch_ready"
        out["planned"] = planned
        out["unplaced"] = unplaced
        out["busy_skipped"] = busy_skipped
        out["preview_qq"] = format_qq_slow_ttft_account_switch(
            ts_str=ts_cn,
            proxy_states=state["proxies"],
            triggers_by_account=newly_triggered_accounts,
            executed=planned,
            failed=[],
            unplaced=unplaced,
            busy_skipped=busy_skipped,
            backup_path=None,
            window_minutes=window_min,
            trigger_count=trigger_count,
            preferred_latency_ms=preferred_lat,
            is_followup=is_followup_only,
            direct_switch=not wait_idle,
        )
        return out

    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    bfile = BACKUP_DIR / f"slow-ttft-account-backup-{ts_utc.strftime('%Y%m%dT%H%M%SZ')}.json"
    atomic_write_json(
        bfile,
        {
            "before_accounts": idle_accts,
            "triggered_account_ids": all_aids,
            "triggers": {str(k): v for k, v in newly_triggered_accounts.items()},
            "plan": planned,
        },
    )

    admin = Sub2ApiAdmin()
    executed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for step in planned:
        aid = int(step["account_id"])
        if wait_idle and active_busy_accounts([aid]):
            busy_skipped.append({"account_id": aid, "from_proxy_id": int(step["from_proxy_id"]), "reason": "became_busy"})
            continue
        try:
            applied = _apply_proxy_switch_step(admin, step)
            if applied is None:
                continue
            executed.append(applied)
            already_migrated_account_ids.add(aid)
        except Exception as exc:
            failed.append({
                "account_id": aid,
                "from_proxy_id": step.get("from_proxy_id"),
                "error": f"{type(exc).__name__}:{str(exc)[:80]}",
            })

    pending_items: dict[int, dict[str, Any]] = {}
    for b in busy_skipped:
        pending_items[int(b["account_id"])] = {"from_proxy_id": int(b["from_proxy_id"])}
    for u in unplaced:
        pending_items[int(u["account_id"])] = {"from_proxy_id": int(u["from_proxy_id"])}
    _finalize_state(pending_items)

    out["action"] = "switched" if executed else ("failed" if failed else "pending_busy_or_unplaced")
    out["executed_count"] = len(executed)
    out["failed_count"] = len(failed)
    out["unplaced_count"] = len(unplaced)
    out["busy_skipped_count"] = len(busy_skipped)
    out["backup_file"] = str(bfile)

    if executed:
        try:
            ledger_res = record_change(
                actor="proxy_watchdog",
                action="slow_ttft_migrate",
                summary_zh=f"单账号首字异常（{window_min}m内连续{trigger_count}次）自动换代理 {len(executed)} 个账号",
                items=executed,
                backup_data={"before_accounts": idle_accts, "triggered_account_ids": all_aids, "plan": planned},
            )
            out["ledger"] = ledger_res
        except Exception:
            pass

    if executed or failed or unplaced or (busy_skipped and not is_followup_only):
        qq_text = format_qq_slow_ttft_account_switch(
            ts_str=ts_cn,
            proxy_states=state["proxies"],
            triggers_by_account=newly_triggered_accounts,
            executed=executed,
            failed=failed,
            unplaced=unplaced,
            busy_skipped=busy_skipped,
            backup_path=str(bfile),
            window_minutes=window_min,
            trigger_count=trigger_count,
            preferred_latency_ms=preferred_lat,
            is_followup=is_followup_only,
            direct_switch=not wait_idle,
        )
        ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
        out["qq_ok"] = ok_q
        out["qq_detail"] = detail_q

    append_event({
        "at": ts_utc.isoformat(),
        "type": "slow_ttft_account_switched",
        "is_followup": is_followup_only,
        "triggered_account_ids": all_aids,
        "executed": executed,
        "failed": failed,
        "unplaced": unplaced,
        "busy_skipped": busy_skipped,
        "backup": str(bfile),
    })
    return out


def run_slow_ttft_check(
    *,
    cfg: dict[str, Any],
    state: dict[str, Any],
    proxies: list[dict[str, Any]],
    ts_utc: dt.datetime,
    ts_cn: str,
    now_ts: int,
    lat_limit: int,
    blocked: set[str],
    max_per_proxy: int,
    preferred_per_proxy: int = 5,
    all_compat_ids: set[int],
    host_public_ip: str | None,
    confirmed_offline_ids: list[int],
    offline_exit_ips: set[str],
    already_migrated_account_ids: set[int],
    shared_cand_probes: dict[int, dict[str, Any]],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Detect accounts with N consecutive slow TTFT (>20s) requests; pause for N minutes + alert by default (no proxy switch unless slow_ttft_auto_switch=True)."""
    paused_state = state.setdefault("slow_ttft_paused", {})
    resume_info = resume_due_slow_ttft_accounts(paused_state, now_ts, ts_utc, cfg=cfg, dry_run=dry_run)

    if not cfg.get("slow_ttft_enabled", True):
        return {"enabled": False, "action": "disabled", "resume": resume_info}

    auto_switch = bool(cfg.get("slow_ttft_auto_switch", False))
    pause_minutes = max(0, int(cfg.get("slow_ttft_pause_minutes", 5)))
    consecutive_count = int(cfg.get("slow_ttft_consecutive_count", 5))
    threshold_ms = int(cfg.get("slow_ttft_threshold_ms", 20000))
    lookback_minutes = int(cfg.get("slow_ttft_lookback_minutes", 120))
    preferred_lat = int(cfg.get("slow_ttft_preferred_latency_ms", 200))
    cooldown_sec = int(cfg.get("slow_ttft_cooldown_minutes", 10)) * 60
    proxy_evac_enabled = bool(cfg.get("slow_ttft_proxy_evacuate_enabled", True))
    proxy_window_min = max(1, int(cfg.get("slow_ttft_proxy_window_minutes", 60)))
    proxy_window_sec = proxy_window_min * 60
    proxy_trigger_count = max(1, int(cfg.get("slow_ttft_proxy_trigger_count", 3)))
    acct_switch_enabled = bool(cfg.get("slow_ttft_account_switch_enabled", True))
    acct_window_min = max(1, int(cfg.get("slow_ttft_account_window_minutes", 60)))
    acct_window_sec = acct_window_min * 60
    acct_trigger_count = max(1, int(cfg.get("slow_ttft_account_trigger_count", 3)))

    prune_slow_ttft_proxy_state(state, now_ts, proxy_window_sec)
    prune_slow_ttft_account_state(state, now_ts, acct_window_sec)
    proxy_events_state = state.setdefault("slow_ttft_proxy_events", {})
    acct_events_state = state.setdefault("slow_ttft_account_events", {})
    evac_cooldown_ids, _ = active_evacuation_cooldown(state, now_ts)

    def _run_proxy_evac_step(newly_alerted: list[dict[str, Any]] | None = None) -> tuple[dict[int, list[dict[str, Any]]], dict[str, Any] | None]:
        if not proxy_evac_enabled:
            return {}, None
        if dry_run:
            sim_events: dict[str, Any] = {
                k: {ak: dict(av) for ak, av in v.items()}
                for k, v in proxy_events_state.items()
                if isinstance(v, dict)
            }
            if newly_alerted:
                record_slow_ttft_proxy_events(sim_events, newly_alerted, now_ts, ts_utc, window_sec=proxy_window_sec)
            triggers = evaluate_slow_ttft_proxy_triggers(
                sim_events,
                now_ts=now_ts,
                window_sec=proxy_window_sec,
                trigger_count=proxy_trigger_count,
                excluded_proxy_ids=set(confirmed_offline_ids),
                cooldown_proxy_ids=evac_cooldown_ids,
            )
        else:
            if newly_alerted:
                record_slow_ttft_proxy_events(proxy_events_state, newly_alerted, now_ts, ts_utc, window_sec=proxy_window_sec)
            triggers = evaluate_slow_ttft_proxy_triggers(
                proxy_events_state,
                now_ts=now_ts,
                window_sec=proxy_window_sec,
                trigger_count=proxy_trigger_count,
                excluded_proxy_ids=set(confirmed_offline_ids),
                cooldown_proxy_ids=evac_cooldown_ids,
            )
        try:
            evac_res = evacuate_slow_ttft_proxies(
                cfg=cfg,
                state=state,
                proxies=proxies,
                ts_utc=ts_utc,
                ts_cn=ts_cn,
                now_ts=now_ts,
                lat_limit=lat_limit,
                blocked=blocked,
                max_per_proxy=max_per_proxy,
                preferred_per_proxy=preferred_per_proxy,
                preferred_lat=preferred_lat,
                all_compat_ids=all_compat_ids,
                host_public_ip=host_public_ip,
                confirmed_offline_ids=confirmed_offline_ids,
                offline_exit_ips=offline_exit_ips,
                already_migrated_account_ids=already_migrated_account_ids,
                shared_cand_probes=shared_cand_probes,
                newly_triggered_proxies=triggers,
                dry_run=dry_run,
            )
        except Exception as exc:
            evac_res = {
                "triggered_proxy_ids": sorted(triggers.keys()),
                "action": "evacuate_error",
                "error": f"{type(exc).__name__}:{str(exc)[:160]}",
            }
        return triggers, evac_res

    def _preview_triggers(newly_alerted: list[dict[str, Any]]) -> dict[int, list[dict[str, Any]]]:
        if not proxy_evac_enabled:
            return {}
        sim_events: dict[str, Any] = {
            k: {ak: dict(av) for ak, av in v.items()}
            for k, v in proxy_events_state.items()
            if isinstance(v, dict)
        }
        if newly_alerted:
            record_slow_ttft_proxy_events(sim_events, newly_alerted, now_ts, ts_utc, window_sec=proxy_window_sec)
        return evaluate_slow_ttft_proxy_triggers(
            sim_events,
            now_ts=now_ts,
            window_sec=proxy_window_sec,
            trigger_count=proxy_trigger_count,
            excluded_proxy_ids=set(confirmed_offline_ids),
            cooldown_proxy_ids=evac_cooldown_ids,
        )

    def _preview_acct_triggers(newly_alerted: list[dict[str, Any]], excl_proxy_ids: set[int]) -> dict[int, list[dict[str, Any]]]:
        if not acct_switch_enabled:
            return {}
        sim_aevents: dict[str, Any] = {
            k: [dict(r) for r in v]
            for k, v in acct_events_state.items()
            if isinstance(v, list)
        }
        if newly_alerted:
            record_slow_ttft_account_events(sim_aevents, newly_alerted, now_ts, ts_utc, window_sec=acct_window_sec)
        return evaluate_slow_ttft_account_triggers(
            sim_aevents,
            now_ts=now_ts,
            window_sec=acct_window_sec,
            trigger_count=acct_trigger_count,
            excluded_account_ids=already_migrated_account_ids,
            excluded_proxy_ids=set(confirmed_offline_ids) | excl_proxy_ids,
        )

    def _run_acct_switch_step(
        newly_alerted: list[dict[str, Any]] | None = None,
        evac_res: dict[str, Any] | None = None,
    ) -> tuple[dict[int, list[dict[str, Any]]], dict[str, Any] | None]:
        if not acct_switch_enabled:
            return {}, None
        evac_pids = set(int(p) for p in ((evac_res or {}).get("triggered_proxy_ids") or [])) | set(
            int(p) for p in ((evac_res or {}).get("followup_proxy_ids") or [])
        )
        if dry_run:
            sim_aevents: dict[str, Any] = {
                k: [dict(r) for r in v]
                for k, v in acct_events_state.items()
                if isinstance(v, list)
            }
            if newly_alerted:
                record_slow_ttft_account_events(sim_aevents, newly_alerted, now_ts, ts_utc, window_sec=acct_window_sec)
            a_triggers = evaluate_slow_ttft_account_triggers(
                sim_aevents,
                now_ts=now_ts,
                window_sec=acct_window_sec,
                trigger_count=acct_trigger_count,
                excluded_account_ids=already_migrated_account_ids,
                excluded_proxy_ids=set(confirmed_offline_ids) | evac_pids,
            )
        else:
            if newly_alerted:
                record_slow_ttft_account_events(acct_events_state, newly_alerted, now_ts, ts_utc, window_sec=acct_window_sec)
            # Clear history for accounts whose proxy is undergoing full evacuation so they don't double-fire
            if evac_pids:
                for ak in list(acct_events_state.keys()):
                    arr = acct_events_state.get(ak) or []
                    if arr and arr[-1].get("proxy_id") is not None and int(arr[-1]["proxy_id"]) in evac_pids:
                        acct_events_state.pop(ak, None)
            a_triggers = evaluate_slow_ttft_account_triggers(
                acct_events_state,
                now_ts=now_ts,
                window_sec=acct_window_sec,
                trigger_count=acct_trigger_count,
                excluded_account_ids=already_migrated_account_ids,
                excluded_proxy_ids=set(confirmed_offline_ids) | evac_pids,
            )
        try:
            sw_res = switch_repeated_slow_ttft_accounts(
                cfg=cfg,
                state=state,
                proxies=proxies,
                ts_utc=ts_utc,
                ts_cn=ts_cn,
                now_ts=now_ts,
                lat_limit=lat_limit,
                blocked=blocked,
                max_per_proxy=max_per_proxy,
                preferred_per_proxy=preferred_per_proxy,
                preferred_lat=preferred_lat,
                all_compat_ids=all_compat_ids,
                host_public_ip=host_public_ip,
                confirmed_offline_ids=confirmed_offline_ids,
                offline_exit_ips=offline_exit_ips,
                already_migrated_account_ids=already_migrated_account_ids,
                shared_cand_probes=shared_cand_probes,
                newly_triggered_accounts=a_triggers,
                evacuated_proxy_ids=evac_pids,
                dry_run=dry_run,
            )
        except Exception as exc:
            sw_res = {
                "triggered_account_ids": sorted(a_triggers.keys()),
                "action": "switch_error",
                "error": f"{type(exc).__name__}:{str(exc)[:160]}",
            }
        return a_triggers, sw_res

    slow_state = state.setdefault("slow_ttft_accounts", {})
    # Prune old tracking entries (>7 days)
    cutoff_ts = now_ts - 7 * 86400
    for k in list(slow_state.keys()):
        rec_ts = max(
            int((slow_state.get(k) or {}).get("last_alerted_at_ts") or 0),
            int((slow_state.get(k) or {}).get("last_switched_at_ts") or 0),
        )
        if rec_ts < cutoff_ts:
            slow_state.pop(k, None)

    try:
        raw_slow = fetch_slow_ttft_accounts(
            consecutive_count=consecutive_count,
            threshold_ms=threshold_ms,
            lookback_minutes=lookback_minutes,
            cfg=cfg,
        )
    except Exception as exc:
        return {"enabled": True, "action": "query_error", "error": f"{type(exc).__name__}:{str(exc)[:160]}", "resume": resume_info}

    already_paused_ids = {int(k) for k in paused_state.keys() if str(k).isdigit()}
    eligible_slow = filter_eligible_slow_ttft_accounts(
        raw_slow,
        slow_state,
        now_ts,
        cooldown_sec=cooldown_sec,
        excluded_account_ids=already_migrated_account_ids | already_paused_ids,
        excluded_proxy_ids=set(confirmed_offline_ids),
    )

    out: dict[str, Any] = {
        "enabled": True,
        "auto_switch": auto_switch,
        "pause_minutes": pause_minutes,
        "consecutive_count": consecutive_count,
        "threshold_ms": threshold_ms,
        "preferred_latency_ms": preferred_lat,
        "detected_count": len(raw_slow),
        "eligible_count": len(eligible_slow),
        "currently_paused_count": len(paused_state),
        "resume": resume_info,
        "action": "none",
    }
    if not eligible_slow:
        evac_res = None
        if proxy_evac_enabled:
            _, evac_res = _run_proxy_evac_step(None)
            if evac_res is not None:
                out["proxy_evacuation"] = evac_res
        if acct_switch_enabled:
            _, sw_res = _run_acct_switch_step(None, evac_res)
            if sw_res is not None:
                out["account_switch"] = sw_res
        return out

    if not auto_switch:
        if pause_minutes > 0:
            pause_types = {str(t).strip().lower() for t in (cfg.get("slow_ttft_pause_types") or ["oauth"]) if str(t).strip()}
            # Only pause OAuth (configured pause_types) accounts that are currently schedulable=True;
            # non-OAuth upstream API accounts are alert-only and never paused.
            to_pause = [
                a for a in eligible_slow
                if a.get("schedulable") is True and str(a.get("type") or "").lower() in pause_types
            ]
            alert_only_non_oauth = [
                a for a in eligible_slow
                if str(a.get("type") or "").lower() not in pause_types
            ]
            if not to_pause and not alert_only_non_oauth:
                evac_res = None
                if proxy_evac_enabled:
                    _, evac_res = _run_proxy_evac_step(None)
                    if evac_res is not None:
                        out["proxy_evacuation"] = evac_res
                if acct_switch_enabled:
                    _, sw_res = _run_acct_switch_step(None, evac_res)
                    if sw_res is not None:
                        out["account_switch"] = sw_res
                return out
            resume_at_ts = now_ts + pause_minutes * 60
            resume_at_cst = dt.datetime.fromtimestamp(resume_at_ts, tz=CN).strftime("%H:%M")
            if dry_run:
                batch_preview = to_pause + alert_only_non_oauth
                trig_preview, evac_preview = _run_proxy_evac_step(batch_preview)
                atrig_preview, sw_preview = _run_acct_switch_step(batch_preview, evac_preview)
                qq_preview = format_qq_slow_ttft_alert(
                    to_pause,
                    state["proxies"],
                    ts_cn,
                    consecutive_count=consecutive_count,
                    threshold_ms=threshold_ms,
                    pause_minutes=pause_minutes,
                    resume_at_cst=resume_at_cst,
                    alert_only_accounts=alert_only_non_oauth,
                    triggered_proxy_ids=set(trig_preview.keys()) or None,
                    proxy_window_minutes=proxy_window_min,
                    proxy_trigger_count=proxy_trigger_count,
                    triggered_account_ids=set(atrig_preview.keys()) or None,
                    account_window_minutes=acct_window_min,
                    account_trigger_count=acct_trigger_count,
                )
                out["action"] = "dry_run_pause_ready" if to_pause else "dry_run_alert_ready"
                out["paused_count"] = len(to_pause)
                out["alert_only_non_oauth_count"] = len(alert_only_non_oauth)
                out["preview_qq"] = qq_preview
                if evac_preview is not None:
                    out["proxy_evacuation"] = evac_preview
                if sw_preview is not None:
                    out["account_switch"] = sw_preview
                return out

            paused_ok: list[dict[str, Any]] = []
            paused_fail: list[dict[str, Any]] = []
            if to_pause:
                admin = Sub2ApiAdmin()
                for acc in to_pause:
                    aid = int(acc["id"])
                    try:
                        fresh = admin.get_account(aid)
                        if (
                            fresh.get("status") != "active"
                            or fresh.get("schedulable") is not True
                            or str(fresh.get("type") or "").lower() not in pause_types
                        ):
                            continue
                        admin.set_schedulable(aid, False)
                        verify = admin.get_account(aid)
                        assert verify.get("schedulable") is False, "pause_schedulable_mismatch"
                        paused_ok.append(acc)
                        paused_state[str(aid)] = {
                            "account_id": aid,
                            "name": acc.get("name"),
                            "platform": acc.get("platform"),
                            "type": acc.get("type"),
                            "proxy_id": acc.get("proxy_id"),
                            "paused_at_ts": now_ts,
                            "paused_at": ts_utc.isoformat(),
                            "resume_at_ts": resume_at_ts,
                            "resume_at_cst": resume_at_cst,
                            "max_log_id": int(acc.get("max_log_id") or 0),
                            "ttft_series_ms": acc.get("ttft_series_ms") or [],
                        }
                        slow_state[str(aid)] = {
                            "account_id": aid,
                            "last_alerted_at_ts": now_ts,
                            "last_alerted_at": ts_utc.isoformat(),
                            "last_alerted_max_log_id": int(acc.get("max_log_id") or 0),
                            "last_switched_at_ts": now_ts,
                            "last_switched_max_log_id": int(acc.get("max_log_id") or 0),
                            "proxy_id": acc.get("proxy_id"),
                            "ttft_series_ms": acc.get("ttft_series_ms") or [],
                            "mode": f"pause_{pause_minutes}m",
                        }
                    except Exception as exc:
                        paused_fail.append({"account_id": aid, "error": f"{type(exc).__name__}:{str(exc)[:80]}"})

            for acc in alert_only_non_oauth:
                aid = int(acc["id"])
                slow_state[str(aid)] = {
                    "account_id": aid,
                    "last_alerted_at_ts": now_ts,
                    "last_alerted_at": ts_utc.isoformat(),
                    "last_alerted_max_log_id": int(acc.get("max_log_id") or 0),
                    "last_switched_at_ts": now_ts,
                    "last_switched_max_log_id": int(acc.get("max_log_id") or 0),
                    "proxy_id": acc.get("proxy_id"),
                    "ttft_series_ms": acc.get("ttft_series_ms") or [],
                    "mode": "alert_only_non_oauth",
                }

            out["action"] = "paused" if paused_ok else ("alerted_non_oauth" if alert_only_non_oauth else ("pause_failed" if paused_fail else "none"))
            out["paused_count"] = len(paused_ok)
            out["alert_only_non_oauth_count"] = len(alert_only_non_oauth)
            out["failed_count"] = len(paused_fail)
            out["currently_paused_count"] = len(paused_state)
            if paused_ok or paused_fail or alert_only_non_oauth:
                newly_alerted_batch = paused_ok + alert_only_non_oauth
                trig_preview = _preview_triggers(newly_alerted_batch)
                atrig_preview = _preview_acct_triggers(newly_alerted_batch, set(trig_preview.keys()))
                qq_text = format_qq_slow_ttft_alert(
                    paused_ok,
                    state["proxies"],
                    ts_cn,
                    consecutive_count=consecutive_count,
                    threshold_ms=threshold_ms,
                    pause_minutes=pause_minutes,
                    resume_at_cst=resume_at_cst,
                    failed=paused_fail,
                    alert_only_accounts=alert_only_non_oauth,
                    triggered_proxy_ids=set(trig_preview.keys()) or None,
                    proxy_window_minutes=proxy_window_min,
                    proxy_trigger_count=proxy_trigger_count,
                    triggered_account_ids=set(atrig_preview.keys()) or None,
                    account_window_minutes=acct_window_min,
                    account_trigger_count=acct_trigger_count,
                )
                ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
                out["qq_ok"] = ok_q
                out["qq_detail"] = detail_q
                append_event(
                    {
                        "at": ts_utc.isoformat(),
                        "type": "slow_ttft_paused" if paused_ok else "slow_ttft_alerted",
                        "pause_minutes": pause_minutes,
                        "resume_at_ts": resume_at_ts,
                        "consecutive_count": consecutive_count,
                        "threshold_ms": threshold_ms,
                        "paused": [
                            {
                                "account_id": int(a["id"]),
                                "name": a.get("name"),
                                "platform": a.get("platform"),
                                "type": a.get("type"),
                                "proxy_id": a.get("proxy_id"),
                                "ttft_series_ms": a.get("ttft_series_ms") or [],
                                "affected_users": summarize_affected_users(a),
                            }
                            for a in paused_ok
                        ],
                        "alert_only_non_oauth": [
                            {
                                "account_id": int(a["id"]),
                                "name": a.get("name"),
                                "platform": a.get("platform"),
                                "type": a.get("type"),
                                "proxy_id": a.get("proxy_id"),
                                "ttft_series_ms": a.get("ttft_series_ms") or [],
                                "affected_users": summarize_affected_users(a),
                            }
                            for a in alert_only_non_oauth
                        ],
                        "failed": paused_fail,
                        "qq_ok": ok_q,
                        "qq_detail": detail_q,
                    }
                )
                evac_res = None
                if proxy_evac_enabled:
                    _, evac_res = _run_proxy_evac_step(newly_alerted_batch)
                    if evac_res is not None:
                        out["proxy_evacuation"] = evac_res
                if acct_switch_enabled:
                    _, sw_res = _run_acct_switch_step(newly_alerted_batch, evac_res)
                    if sw_res is not None:
                        out["account_switch"] = sw_res
            else:
                evac_res = None
                if proxy_evac_enabled:
                    _, evac_res = _run_proxy_evac_step(None)
                    if evac_res is not None:
                        out["proxy_evacuation"] = evac_res
                if acct_switch_enabled:
                    _, sw_res = _run_acct_switch_step(None, evac_res)
                    if sw_res is not None:
                        out["account_switch"] = sw_res
            return out

        trig_preview = _preview_triggers(eligible_slow)
        atrig_preview = _preview_acct_triggers(eligible_slow, set(trig_preview.keys()))
        qq_text = format_qq_slow_ttft_alert(
            eligible_slow,
            state["proxies"],
            ts_cn,
            consecutive_count=consecutive_count,
            threshold_ms=threshold_ms,
            pause_minutes=0,
            triggered_proxy_ids=set(trig_preview.keys()) or None,
            proxy_window_minutes=proxy_window_min,
            proxy_trigger_count=proxy_trigger_count,
            triggered_account_ids=set(atrig_preview.keys()) or None,
            account_window_minutes=acct_window_min,
            account_trigger_count=acct_trigger_count,
        )
        if dry_run:
            _, evac_preview = _run_proxy_evac_step(eligible_slow)
            _, sw_preview = _run_acct_switch_step(eligible_slow, evac_preview)
            out["action"] = "dry_run_alert_ready"
            out["alerted_count"] = len(eligible_slow)
            out["alerted_accounts"] = [
                {
                    "account_id": int(a["id"]),
                    "name": a.get("name"),
                    "platform": a.get("platform"),
                    "proxy_id": a.get("proxy_id"),
                    "ttft_series_ms": a.get("ttft_series_ms") or [],
                }
                for a in eligible_slow
            ]
            out["preview_qq"] = qq_text
            if evac_preview is not None:
                out["proxy_evacuation"] = evac_preview
            if sw_preview is not None:
                out["account_switch"] = sw_preview
            return out

        ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
        for acc in eligible_slow:
            aid = int(acc["id"])
            slow_state[str(aid)] = {
                "account_id": aid,
                "last_alerted_at_ts": now_ts,
                "last_alerted_at": ts_utc.isoformat(),
                "last_alerted_max_log_id": int(acc.get("max_log_id") or 0),
                "last_switched_at_ts": now_ts,
                "last_switched_max_log_id": int(acc.get("max_log_id") or 0),
                "proxy_id": acc.get("proxy_id"),
                "ttft_series_ms": acc.get("ttft_series_ms") or [],
                "mode": "alert_only",
            }
        out["action"] = "alerted"
        out["alerted_count"] = len(eligible_slow)
        out["qq_ok"] = ok_q
        out["qq_detail"] = detail_q
        append_event(
            {
                "at": ts_utc.isoformat(),
                "type": "slow_ttft_alerted",
                "consecutive_count": consecutive_count,
                "threshold_ms": threshold_ms,
                "accounts": [
                    {
                        "account_id": int(a["id"]),
                        "name": a.get("name"),
                        "platform": a.get("platform"),
                        "proxy_id": a.get("proxy_id"),
                        "ttft_series_ms": a.get("ttft_series_ms") or [],
                        "affected_users": summarize_affected_users(a),
                    }
                    for a in eligible_slow
                ],
                "qq_ok": ok_q,
                "qq_detail": detail_q,
            }
        )
        evac_res = None
        if proxy_evac_enabled:
            _, evac_res = _run_proxy_evac_step(eligible_slow)
            if evac_res is not None:
                out["proxy_evacuation"] = evac_res
        if acct_switch_enabled:
            _, sw_res = _run_acct_switch_step(eligible_slow, evac_res)
            if sw_res is not None:
                out["account_switch"] = sw_res
        return out

    # Legacy opt-in auto-switch mode (requires slow_ttft_auto_switch=true and proxy_id IS NOT NULL)
    eligible_slow = [a for a in eligible_slow if a.get("proxy_id") is not None]
    if not eligible_slow:
        return out

    busy_map = active_busy_accounts([int(a["id"]) for a in eligible_slow])
    idle_slow = [a for a in eligible_slow if int(a["id"]) not in busy_map]
    busy_skipped = [{"account_id": int(a["id"]), "slots": busy_map[int(a["id"])]} for a in eligible_slow if int(a["id"]) in busy_map]
    out["busy_skipped_count"] = len(busy_skipped)
    if not idle_slow:
        out["action"] = "all_busy_skipped"
        return out

    proxy_counts = fetch_account_counts_by_proxy()
    tiers = normalize_capacity_tiers(cfg.get("capacity_tiers"))
    potential_cands = [
        p for p in proxies
        if p["status"] == "active"
        and str(p["id"]) in state["proxies"]
        and state["proxies"][str(p["id"])]["phase"] == "normal"
        and state["proxies"][str(p["id"])]["normal_fail_streak"] == 0
        and p["id"] not in all_compat_ids
        and (not host_public_ip or state["proxies"][str(p["id"])].get("last_known_exit_ip") != host_public_ip)
    ]

    if not potential_cands:
        out["action"] = "no_spare_proxy_capacity"
        sig = hashlib.sha256(json.dumps({"slow_no_cap": [int(a["id"]) for a in idle_slow]}).encode()).hexdigest()[:16]
        if not dry_run and not should_throttle_alert(state, "slow_ttft_no_cap", sig, cooldown_sec=3600):
            ids_str = "、".join(f"#{a['id']}(原代理#{a['proxy_id']})" for a in idle_slow[:8])
            msg = (
                f"[Sub2API 首字超时异常提醒（暂无可用备用代理）] {ts_cn.replace(' CST', '')}\n"
                f"触发条件: 连续 {consecutive_count} 次请求首字 > {threshold_ms // 1000}s\n"
                f"异常账号: {ids_str}\n"
                f"原因说明: 当前所有在线活跃代理均已达到 {max_per_proxy} 个账号上限，无法自动换代理，请检查代理池容量。"
            )
            send_qq_message(msg, cfg.get("qq_target_group_id"))
        return out

    def _cached_lat(p: dict[str, Any]) -> float:
        pst = state["proxies"].get(str(p["id"])) or {}
        val = pst.get("last_openai_latency_ms")
        if val is None:
            val = pst.get("last_latency_ms")
        return float(val) if val is not None else 9999.0

    # Prioritize probing proxies whose cached OpenAI/proxy latency is < preferred_latency_ms first
    fast_pool = sorted(
        [
            p for p in potential_cands
            if _cached_lat(p) < preferred_lat
            or (state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is None
        ],
        key=lambda p: (
            0 if ((state["proxies"].get(str(p["id"])) or {}).get("last_openai_latency_ms") is not None and float((state["proxies"].get(str(p["id"])) or {})["last_openai_latency_ms"]) < preferred_lat) else 1,
            _cached_lat(p),
            proxy_counts.get(p["id"], 0),
            int(p["id"]),
        ),
    )
    fallback_pool = sorted(
        [p for p in potential_cands if p not in fast_pool],
        key=lambda p: (_cached_lat(p), proxy_counts.get(p["id"], 0), int(p["id"])),
    )

    cand_probes: dict[int, dict[str, Any]] = dict(shared_cand_probes)

    def _probe_batch(batch: list[dict[str, Any]]) -> None:
        to_probe = [p for p in batch if int(p["id"]) not in cand_probes]
        if not to_probe:
            return
        probed = run_targeted_probes(
            [(p, "full_candidate") for p in to_probe],
            latency_threshold_ms=lat_limit,
            blocked_countries=blocked,
            resolve_geo=True,
        )
        cand_probes.update(probed)
        shared_cand_probes.update(probed)
        for pid, res in probed.items():
            if str(pid) in state["proxies"]:
                if res.get("exit_ip"):
                    state["proxies"][str(pid)]["last_known_exit_ip"] = res["exit_ip"]
                    state["proxies"][str(pid)]["last_country"] = res.get("country")
                    state["proxies"][str(pid)]["last_region"] = res.get("region")
                    state["proxies"][str(pid)]["last_city"] = res.get("city")
                    state["proxies"][str(pid)]["last_timezone"] = res.get("timezone")
                    state["proxies"][str(pid)]["last_location"] = f"{res.get('country')}/{res.get('region')}/{res.get('city')}"
                if res.get("openai_latency_ms") is not None:
                    state["proxies"][str(pid)]["last_openai_latency_ms"] = res["openai_latency_ms"]
                elif res.get("latency_ms") is not None:
                    state["proxies"][str(pid)]["last_latency_ms"] = res["latency_ms"]

    def _eligible_pids() -> list[int]:
        return sorted(
            pid for pid, res in cand_probes.items()
            if res.get("candidate_eligible")
            and evaluate_exit_capacity(
                res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms"),
                proxy_counts.get(pid, 0),
                allow_soft_overflow=True,
                tiers=tiers,
            )["eligible"]
            and pid not in all_compat_ids
            and res.get("exit_ip") not in offline_exit_ips
            and (not host_public_ip or res.get("exit_ip") != host_public_ip)
        )

    def _openai_lat(pid: int) -> float | None:
        res = cand_probes[pid]
        val = res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms")
        return float(val) if val is not None else None

    _probe_batch(fast_pool[:24])
    src_proxy_ids = {int(a["proxy_id"]) for a in idle_slow}
    fast_healthy = [
        pid for pid in _eligible_pids()
        if pid not in src_proxy_ids
        and _openai_lat(pid) is not None
        and _openai_lat(pid) < preferred_lat
    ]
    if len(fast_healthy) < max(3, len(idle_slow)):
        if len(fast_pool) > 24:
            _probe_batch(fast_pool[24:])
        fast_healthy = [
            pid for pid in _eligible_pids()
            if pid not in src_proxy_ids
            and _openai_lat(pid) is not None
            and _openai_lat(pid) < preferred_lat
        ]
    if not fast_healthy:
        _probe_batch(fallback_pool[:24])

    healthy_candidates = _eligible_pids()
    if not healthy_candidates:
        out["action"] = "no_healthy_candidate_passed_full_check"
        return out

    planned, unplaced = plan_slow_ttft_migrations(
        idle_slow,
        healthy_candidates,
        cand_probes,
        state["proxies"],
        proxy_counts,
        max_per_proxy,
        preferred_latency_ms=preferred_lat,
        preferred_per_proxy=preferred_per_proxy,
        capacity_tiers=tiers,
    )
    if dry_run:
        out["action"] = "dry_run_plan_ready"
        out["planned"] = planned
        out["unplaced"] = unplaced
        return out

    if not planned:
        out["action"] = "no_alternative_proxy"
        out["unplaced_count"] = len(unplaced)
        return out

    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    bfile = BACKUP_DIR / f"slow-ttft-backup-{ts_utc.strftime('%Y%m%dT%H%M%SZ')}.json"
    atomic_write_json(bfile, {"before_accounts": idle_slow, "plan": planned})

    admin = Sub2ApiAdmin()
    executed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for step in planned:
        aid = int(step["account_id"])
        if active_busy_accounts([aid]):
            busy_skipped.append({"account_id": aid, "reason": "became_busy"})
            continue
        try:
            fresh = admin.get_account(aid)
            if fresh.get("status") != "active" or fresh.get("proxy_id") != step["from_proxy_id"]:
                continue
            if step["platform"] == "openai" and step["new_tz"]:
                merged_extra = dict(fresh.get("extra") or {})
                merged_extra["openai_request_timezone"] = step["new_tz"]
                admin.update_account(aid, {"proxy_id": step["to_proxy_id"], "extra": merged_extra})
            else:
                admin.bulk_update_proxy([aid], step["to_proxy_id"])

            verify = admin.get_account(aid)
            assert verify["proxy_id"] == step["to_proxy_id"], "proxy_id_mismatch"
            assert verify["status"] == fresh["status"] and verify["schedulable"] == fresh["schedulable"], "status_or_sched_drifted"
            if step["platform"] == "openai" and step["new_tz"]:
                assert (verify.get("extra") or {}).get("openai_request_timezone") == step["new_tz"], "tz_mismatch"
            executed.append(step)
            slow_state[str(aid)] = {
                "account_id": aid,
                "last_switched_at_ts": now_ts,
                "last_switched_at": ts_utc.isoformat(),
                "last_switched_max_log_id": int(step.get("max_log_id") or 0),
                "from_proxy_id": step["from_proxy_id"],
                "to_proxy_id": step["to_proxy_id"],
                "to_latency_ms": step.get("to_latency_ms"),
                "ttft_series_ms": step.get("ttft_series_ms") or [],
            }
        except Exception as exc:
            failed.append({
                "account_id": aid,
                "from_proxy_id": step.get("from_proxy_id"),
                "error": f"{type(exc).__name__}:{str(exc)[:80]}",
            })

    out["action"] = "migrated" if executed else ("failed" if failed else "skipped_busy")
    out["executed_count"] = len(executed)
    out["failed_count"] = len(failed)
    out["unplaced_count"] = len(unplaced)
    out["busy_skipped_count"] = len(busy_skipped)
    out["backup_file"] = str(bfile)

    if executed:
        try:
            ledger_res = record_change(
                actor="proxy_watchdog",
                action="slow_ttft_migrate",
                summary_zh=f"首字超时异常（连续{consecutive_count}次>{threshold_ms // 1000}s）自动换代理 {len(executed)} 个账号",
                items=executed,
                backup_data={"before_accounts": idle_slow, "plan": planned},
            )
            out["ledger"] = ledger_res
        except Exception:
            pass

    if executed or failed or unplaced:
        qq_text = format_qq_slow_ttft_report(
            executed,
            failed,
            unplaced,
            busy_skipped,
            str(bfile),
            ts_cn,
            consecutive_count=consecutive_count,
            threshold_ms=threshold_ms,
            preferred_latency_ms=preferred_lat,
        )
        ok_q, detail_q = send_qq_message(qq_text, cfg.get("qq_target_group_id"))
        out["qq_ok"] = ok_q
        out["qq_detail"] = detail_q

    append_event(
        {
            "at": ts_utc.isoformat(),
            "type": "slow_ttft_migrated",
            "consecutive_count": consecutive_count,
            "threshold_ms": threshold_ms,
            "preferred_latency_ms": preferred_lat,
            "executed": executed,
            "failed": failed,
            "unplaced": unplaced,
            "busy_skipped": busy_skipped,
            "backup": str(bfile),
        }
    )
    return out


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force-probe-all", action="store_true")
    args = parser.parse_args()

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("a") as lf:
        if fcntl is not None:
            try:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(json.dumps({"status": "locked_already_running"}))
                return 0
        out = run_cycle(dry_run=args.dry_run, force_probe_all=args.force_probe_all)
        print(json.dumps(out, ensure_ascii=False))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
