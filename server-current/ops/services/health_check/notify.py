#!/usr/bin/env python3
"""Read-only Sub2API alert notifier for locked QQ group 1108970818 (plain-spoken + anti-spam)."""
from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ALLOWED_GROUP_ID = 1108970818
SNAPSHOT_PATH = Path("/var/log/sub2api-check/latest_snapshot.json")
if not SNAPSHOT_PATH.is_file():
    SNAPSHOT_PATH = Path("/opt/sub2api-check/latest_snapshot.json")
REPORT_PATH = Path("/var/log/sub2api-check/latest.md")
STATE_PATH = Path("/var/log/sub2api-check/notify_state.json")
SUMMARY_INTERVAL_SECONDS = 12 * 3600
CONTAINER_UNHEALTHY_COOLDOWN_SECONDS = 3 * 3600


def classify_container_issues(snapshot: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (down_containers, unhealthy_containers) from snapshot containers info."""
    c_info = snapshot.get("containers") or {}
    if "down_containers" in c_info or "unhealthy_containers" in c_info:
        return list(c_info.get("down_containers") or []), list(c_info.get("unhealthy_containers") or [])
    core = c_info.get("core") or []
    seen = set()
    down: list[str] = []
    unhealthy: list[str] = []
    for c in core:
        name = str(c.get("name") or "")
        state = str(c.get("state") or "")
        status = str(c.get("status") or "")
        seen.add(name)
        if state != "running":
            down.append(f"{name}({state or 'stopped'})")
        elif "unhealthy" in status.lower():
            unhealthy.append(f"{name}(unhealthy)")
    if core:
        for req_name in sorted({"sub2api", "postgres15", "redis7"} - seen):
            down.append(f"{req_name}(missing)")
    elif c_info and not c_info.get("core_all_running", True):
        down.append("core(unknown)")
    return down, unhealthy


def assess_severity(snapshot: dict[str, Any], report_text: str) -> tuple[str, bool]:
    """Return (ai_or_db_status, is_hard_outage).

    Only actual HTTP failure or a stopped/missing core container counts as hard_outage (always notify).
    Running containers with Docker healthcheck 'unhealthy' while HTTP is 200 are handled as soft
    container_unhealthy alerts with cooldown so they don't spam every hour.
    """
    http_ok = bool((snapshot.get("http_health") or {}).get("ok"))
    down_list, unhealthy_list = classify_container_issues(snapshot)
    if not http_ok or down_list:
        return "CRITICAL", True
    if unhealthy_list:
        return "WARN", False

    ai_status = "OK"
    for line in report_text.splitlines()[:12]:
        if "总体状态" in line:
            upper = line.upper()
            if "CRITICAL" in upper:
                ai_status = "CRITICAL"
                break
            if "WARN" in upper:
                ai_status = "WARN"
                break
            if "OK" in upper:
                ai_status = "OK"
                break

    totals = (snapshot.get("database") or {}).get("totals") or {}
    has_db_attention = (
        totals.get("non_active_error", 0) > 0
        or totals.get("error_but_schedulable", 0) > 0
        or totals.get("currently_rate_limited", 0) > 0
        or totals.get("temp_unschedulable", 0) > 0
    )
    if ai_status == "OK" and has_db_attention:
        ai_status = "WARN"
    return ai_status, False


def load_state() -> dict[str, Any]:
    if not STATE_PATH.exists():
        return {}
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state: dict[str, Any]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(STATE_PATH, 0o600)


def summarize_abnormal_plain(snapshot: dict[str, Any]) -> str:
    """Build a complete, plain-Chinese summary from structured snapshot DB stats without mid-word truncation."""
    db = snapshot.get("database") or {}
    totals = db.get("totals") or {}
    groups = db.get("abnormal_grouped_top12") or []

    auth_401 = 0
    balance_403 = 0
    other_403 = 0
    other_err = 0
    for g in groups:
        if g.get("status") != "error" or g.get("type") != "oauth":
            continue
        cnt = int(g.get("count") or 0)
        reason = (g.get("reason") or "").lower()
        if "401" in reason or "revoked" in reason or "invalidated" in reason or "未认证" in reason or "过期" in reason:
            auth_401 += cnt
        elif "balance" in reason or "quota" in reason or "余额" in reason:
            balance_403 += cnt
        elif "403" in reason or "eligible" in reason or "forbidden" in reason:
            other_403 += cnt
        else:
            other_err += cnt

    parts: list[str] = []
    err_but_sched = int(totals.get("error_but_schedulable") or 0)
    if auth_401:
        extra = f"(其中 {err_but_sched} 个后台开关还没关)" if err_but_sched else ""
        parts.append(f"{auth_401} 个号登录授权过期{extra}")
    elif err_but_sched:
        parts.append(f"{err_but_sched} 个异常号开关还没关")
    if balance_403:
        parts.append(f"{balance_403} 个 API Key 欠费/余额不足")
    if other_403:
        parts.append(f"{other_403} 个号权限/资格受限")
    if other_err:
        parts.append(f"{other_err} 个其他报错停用")

    if not parts:
        rl = int(totals.get("currently_rate_limited") or 0)
        if rl > 0:
            return f"无新增永久失效账号，目前仅 {rl} 个正常账号在限流冷却中（到点自动恢复）。"
        return "账号池整体正常。"
    return "；".join(parts) + "。"


def format_qq_message(
    status: str,
    hard_outage: bool,
    reason: str,
    snapshot: dict[str, Any],
    prev_sched: int | None,
) -> str:
    checked_at = str(snapshot.get("checked_at", "-")).replace("+08:00", "").replace("T", " ")
    http_h = snapshot.get("http_health") or {}
    core_ok = bool((snapshot.get("containers") or {}).get("core_all_running"))
    totals = (snapshot.get("database") or {}).get("totals") or {}

    cur_sched = int(totals.get("healthy_schedulable") or 0)
    total_cnt = totals.get("total_accounts", "?")
    paused_cnt = totals.get("active_paused", "?")
    err_cnt = totals.get("non_active_error", "?")
    rl_cnt = totals.get("currently_rate_limited", "?")
    temp_cnt = int(totals.get("temp_unschedulable") or 0)
    degraded_cnt = int(totals.get("degraded_unassigned") or 0)

    if hard_outage:
        header = f"[Sub2API 紧急故障！服务不可用] {checked_at}"
    elif reason == "container_unhealthy":
        header = f"[Sub2API 容器健康检查异常] {checked_at}"
    elif reason.startswith("recovered_from_"):
        header = f"[Sub2API 已恢复正常] {checked_at}"
    elif reason == "summary_12h_elapsed":
        header = f"[Sub2API 12小时例行汇报] {checked_at}"
    else:
        header = f"[Sub2API 状态提醒] {checked_at}"

    delta_str = ""
    if prev_sched is not None:
        diff = cur_sched - prev_sched
        if diff != 0:
            delta_str = f"（比上次{diff:+d}）"

    down_list, unhealthy_list = classify_container_issues(snapshot)
    bad_containers = down_list + unhealthy_list
    if http_h.get("ok") and core_ok and not bad_containers:
        svc_line = f"服务状态: 正常在线（接口响应 {http_h.get('latency_ms')}ms，程序和数据库都在跑）"
    elif http_h.get("ok") and not down_list and unhealthy_list:
        svc_line = (
            f"服务状态: 接口在线（200，{http_h.get('latency_ms')}ms），"
            f"但容器健康检查异常: {'、'.join(unhealthy_list)}"
        )
    else:
        c_desc = f"核心容器异常: {'、'.join(bad_containers)}" if bad_containers else f"核心容器{'正常' if core_ok else '异常'}"
        svc_line = f"服务状态: 异常！（接口返回 {http_h.get('status_code') or http_h.get('error')}，{c_desc}）"

    temp_seg = f" ｜ 临时不可调度 {temp_cnt} 个" if temp_cnt > 0 else ""
    degraded_seg = f" ｜ 降智 {degraded_cnt} 个" if degraded_cnt > 0 else ""
    lines = [
        header,
        svc_line,
        (
            f"账号盘点(OAuth): 共 {total_cnt} 个 ｜ 当前可用 {cur_sched} 个{delta_str} ｜ "
            f"暂时限流 {rl_cnt} 个{temp_seg}{degraded_seg} ｜ 手动暂停 {paused_cnt} 个 ｜ 失效报错 {err_cnt} 个"
        ),
        f"主要原因: {summarize_abnormal_plain(snapshot)}",
    ]
    return "\n".join(lines)[:900]


def send_qq_group(message: str) -> None:
    url = os.environ.get("QQ_ONEBOT_URL", "").strip()
    token = os.environ.get("QQ_ONEBOT_TOKEN", "").strip()
    group_raw = os.environ.get("QQ_TARGET_GROUP_ID", str(ALLOWED_GROUP_ID)).strip()

    if not url or not token:
        raise RuntimeError("QQ_ONEBOT_URL or QQ_ONEBOT_TOKEN missing")
    if group_raw != str(ALLOWED_GROUP_ID):
        raise PermissionError(f"Refused: target group {group_raw} != locked group {ALLOWED_GROUP_ID}")

    payload = json.dumps(
        {"group_id": ALLOWED_GROUP_ID, "message": message, "auto_escape": True},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = json.loads(resp.read(2048).decode("utf-8", errors="replace"))
        if resp.status != 200 or body.get("retcode") != 0:
            raise RuntimeError(f"OneBot error status={resp.status} retcode={body.get('retcode')}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="Force send ignoring cooldown/dedup")
    parser.add_argument("--preview", action="store_true", help="Print formatted message without sending")
    args = parser.parse_args()

    snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    report_text = REPORT_PATH.read_text(encoding="utf-8") if REPORT_PATH.exists() else ""

    status, hard_outage = assess_severity(snapshot, report_text)
    _, unhealthy_list = classify_container_issues(snapshot)
    unhealthy_sig = ",".join(sorted(unhealthy_list))
    totals = (snapshot.get("database") or {}).get("totals") or {}
    cur_sched = int(totals.get("healthy_schedulable") or 0)
    cur_pool = int(totals.get("active_schedulable_total") if totals.get("active_schedulable_total") is not None else cur_sched)
    cur_err = int(totals.get("non_active_error") or 0)

    state = load_state()
    now = int(time.time())
    prev_status = state.get("last_notified_status", "OK")
    prev_hard = bool(state.get("last_notified_hard_outage", False))
    prev_ts = int(state.get("last_notified_ts", 0) or 0)
    prev_unhealthy_sig = str(state.get("last_unhealthy_sig") or "")
    prev_unhealthy_ts = int(state.get("last_unhealthy_ts", 0) or 0)
    prev_sched_raw = state.get("last_notified_schedulable")
    prev_sched = int(prev_sched_raw) if isinstance(prev_sched_raw, (int, float)) else None
    should_send = False
    reason = ""

    if args.force:
        should_send = True
        reason = "forced"
    elif hard_outage:
        should_send = True
        reason = "hard_service_outage"
    elif unhealthy_sig:
        if unhealthy_sig != prev_unhealthy_sig or (now - prev_unhealthy_ts) >= CONTAINER_UNHEALTHY_COOLDOWN_SECONDS:
            should_send = True
            reason = "container_unhealthy"
        else:
            reason = f"container_unhealthy_cooldown({unhealthy_sig})"
    elif status == "OK":
        if prev_hard or prev_status in ("WARN", "CRITICAL"):
            should_send = True
            reason = f"recovered_from_{prev_status}"
        elif prev_ts and (now - prev_ts) >= SUMMARY_INTERVAL_SECONDS:
            should_send = True
            reason = "summary_12h_elapsed"
        else:
            reason = "status_ok_silent"
    else:  # Soft WARN / stagnant CRITICAL (HTTP 200 + core containers healthy)
        if prev_hard:
            should_send = True
            reason = "recovered_from_hard_outage"
        elif prev_status == "OK" or not prev_ts:
            should_send = True
            reason = "new_warn"
        elif (now - prev_ts) >= SUMMARY_INTERVAL_SECONDS:
            should_send = True
            reason = "summary_12h_elapsed"
        else:
            delta = (cur_sched - prev_sched) if prev_sched is not None else 0
            reason = f"minor_delta_skipped(status={status},delta={delta:+d})"

    ts_str = snapshot.get("checked_at", str(now))
    if args.preview:
        print(f"[preview] should_send={should_send} reason={reason} hard_outage={hard_outage}")
        print(format_qq_message(status, hard_outage, reason if should_send else "summary_12h_elapsed", snapshot, prev_sched))
        return 0

    if not should_send:
        print(f"[{ts_str}] qq_notify=skipped reason={reason} status={status} sched={cur_sched} pool={cur_pool} err={cur_err}")
        return 0

    msg = format_qq_message(status, hard_outage, reason, snapshot, prev_sched)
    send_qq_group(msg)
    save_state(
        {
            "last_notified_status": status,
            "last_notified_hard_outage": hard_outage,
            "last_unhealthy_sig": unhealthy_sig,
            "last_unhealthy_ts": now if unhealthy_sig else 0,
            "last_notified_schedulable": cur_sched,
            "last_notified_pool_total": cur_pool,
            "last_notified_error_total": cur_err,
            "last_notified_ts": now,
            "last_checked_at": ts_str,
            "group_id": ALLOWED_GROUP_ID,
        }
    )
    print(f"[{ts_str}] qq_notify=sent group={ALLOWED_GROUP_ID} reason={reason} status={status} sched={cur_sched} pool={cur_pool} err={cur_err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
