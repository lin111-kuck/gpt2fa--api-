#!/usr/bin/env python3
"""5-minute Sub2API active upstream balance (<$5) & declared rate-multiplier change monitor."""
from __future__ import annotations

import argparse
import datetime as dt
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import json
import math
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))

from common.io_utils import redact_secrets
from common.quarantine import (
    load_no_report_group_filter,
    load_quarantine_group_filter,
    sql_account_not_in_report_excluded_groups,
)

WORKDIR = Path(__file__).resolve().parent
CONFIG_PATH = next(
    (p for p in (Path("/etc/sub2api-ops/balance_watch.json"), Path("/opt/sub2api-balance-watch/config.json"), WORKDIR / "config.json") if p.is_file()),
    WORKDIR / "config.json",
)
ENV_PATH = Path(os.environ.get("SUB2API_OPS_ENV", "/etc/sub2api-ops/secrets.env"))
if not ENV_PATH.is_file():
    ENV_PATH = Path("/opt/sub2api-check/.env")
LOGDIR = Path("/var/log/sub2api-balance-watch")
STATE_PATH = LOGDIR / "state.json"
WATCH_LOG = LOGDIR / "watch.log"
LOCK_PATH = Path("/run/sub2api-balance-watch.lock")
ALLOWED_GROUP_ID = 1108970818
CST = dt.timezone(dt.timedelta(hours=8))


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


def fetch_active_probed_accounts(max_age_days: int, cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    q_ids, q_names = load_quarantine_group_filter(cfg)
    nr_ids, nr_names = load_no_report_group_filter(cfg)
    acct_not_q = sql_account_not_in_report_excluded_groups(
        "accounts",
        quarantine_ids=q_ids,
        quarantine_names=q_names,
        no_report_ids=nr_ids,
        no_report_names=nr_names,
    )
    rows = pg_query_json(
        f"""
        SELECT
          id,
          name,
          platform,
          type,
          status,
          schedulable,
          error_message,
          temp_unschedulable_reason,
          to_char(updated_at AT TIME ZONE 'Asia/Shanghai', 'MM-DD HH24:MI') AS updated_cst,
          extra->'upstream_billing_probe'->>'status' AS probe_status,
          extra->'upstream_billing_probe'->'balance'->>'status' AS bal_status,
          COALESCE(NULLIF(extra->'upstream_billing_probe'->'balance'->'data'->>'unit', ''), 'USD') AS unit,
          (extra->'upstream_billing_probe'->'balance'->'data'->>'unlimited') = 'true' AS is_unlimited,
          NULLIF(extra->'upstream_billing_probe'->'balance'->'data'->>'remaining', '')::float AS remaining,
          to_char(
            (extra->'upstream_billing_probe'->'balance'->>'received_at')::timestamptz AT TIME ZONE 'Asia/Shanghai',
            'MM-DD HH24:MI'
          ) AS received_cst,
          ((extra->'upstream_billing_probe'->'balance'->>'received_at')::timestamptz > NOW() - INTERVAL '{int(max_age_days)} days') AS is_bal_fresh,
          NULLIF(extra->>'cost_multiplier', '')::float AS cost_multiplier,
          (extra->>'upstream_billing_rate_sync_enabled') = 'true' AS rate_sync_enabled,
          NULLIF(extra->'upstream_billing_probe'->'data'->>'resolved_rate_multiplier', '')::float AS resolved_rate,
          NULLIF(extra->'upstream_billing_probe'->'data'->>'effective_rate_multiplier', '')::float AS effective_rate,
          NULLIF(extra->'upstream_billing_probe'->'data'->>'group_rate_multiplier', '')::float AS group_rate,
          (extra->'upstream_billing_probe'->'data'->>'peak_rate_enabled') = 'true' AS peak_rate_enabled,
          to_char(
            (extra->'upstream_billing_probe'->'data'->>'observed_at')::timestamptz AT TIME ZONE 'Asia/Shanghai',
            'MM-DD HH24:MI'
          ) AS rate_observed_cst,
          ((extra->'upstream_billing_probe'->'data'->>'observed_at')::timestamptz > NOW() - INTERVAL '{int(max_age_days)} days') AS is_rate_fresh
        FROM accounts
        WHERE deleted_at IS NULL
          AND (type = 'apikey' OR extra ? 'upstream_billing_probe')
          AND {acct_not_q}
        ORDER BY id ASC
        """
    )
    return rows


def float_differs(a: float | None, b: float | None, tol: float = 1e-9) -> bool:
    if a is None and b is None:
        return False
    if a is None or b is None:
        return True
    return not math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=tol)


def fmt_mult(val: float | None) -> str:
    if val is None:
        return "-"
    s = f"{float(val):.6f}".rstrip("0").rstrip(".")
    return f"{s}x"


def evaluate_balance_events(
    accounts: list[dict[str, Any]],
    state: dict[str, Any],
    cfg: dict[str, Any],
    now_ts: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Evaluate active+schedulable account balances (<5) and recovery transitions."""
    th = float(cfg.get("threshold", 5.0))
    crit_th = float(cfg.get("critical_threshold", 1.0))
    repeat_sec = int(float(cfg.get("repeat_reminder_hours", 12)) * 3600)

    tracked: dict[str, Any] = dict(state.get("tracked") or {})
    eligible = [
        a for a in accounts
        if (a.get("status") or "active") == "active"
        and a.get("schedulable") is True
        and a.get("bal_status") == "ok"
        and not a.get("is_unlimited")
        and a.get("remaining") is not None
        and a.get("is_bal_fresh") is True
    ]
    by_id = {str(a["id"]): a for a in sorted(eligible, key=lambda x: (float(x["remaining"]), int(x["id"])))}

    to_alert: list[dict[str, Any]] = []
    to_recover: list[dict[str, Any]] = []

    for aid, acct in by_id.items():
        bal = float(acct["remaining"])
        prev = tracked.get(aid) or {}
        if bal < th:
            is_new = not bool(prev.get("alerting"))
            last_ts = int(prev.get("last_alert_ts", 0) or 0)
            escalated_crit = bal < crit_th and not bool(prev.get("critical_notified"))
            repeat_due = (now_ts - last_ts) >= repeat_sec if last_ts > 0 else True

            if is_new or escalated_crit or repeat_due:
                tag = "新增低余额" if is_new else ("即将归零(<1)" if escalated_crit else "持续低余额提醒")
                to_alert.append({**acct, "alert_tag": tag})
                tracked[aid] = {
                    "name": acct["name"],
                    "platform": acct["platform"],
                    "alerting": True,
                    "last_alert_ts": now_ts,
                    "last_balance": bal,
                    "critical_notified": bool(prev.get("critical_notified")) or (bal < crit_th),
                }
            else:
                tracked[aid] = {**prev, "name": acct["name"], "last_balance": bal}
        else:
            if prev.get("alerting"):
                to_recover.append(acct)
            tracked.pop(aid, None)

    for old_aid in list(tracked.keys()):
        if old_aid not in by_id:
            tracked.pop(old_aid, None)

    return to_alert, to_recover, tracked


def evaluate_rate_events(
    accounts: list[dict[str, Any]],
    state: dict[str, Any],
    cfg: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect upstream declared rate-multiplier changes on active probed accounts."""
    if not cfg.get("rate_watch_enabled", True):
        return [], dict(state.get("rates") or {})

    prev_rates: dict[str, Any] = dict(state.get("rates") or {})
    new_rates: dict[str, Any] = {}
    changes: list[dict[str, Any]] = []

    for acct in accounts:
        if (acct.get("status") or "active") != "active" or acct.get("schedulable") is not True:
            continue
        if acct.get("probe_status") != "ok" or not acct.get("is_rate_fresh"):
            continue
        if acct.get("resolved_rate") is None and acct.get("effective_rate") is None and acct.get("group_rate") is None:
            continue

        aid = str(acct["id"])
        cur_snap = {
            "name": acct["name"],
            "platform": acct["platform"],
            "resolved_rate": acct.get("resolved_rate"),
            "effective_rate": acct.get("effective_rate"),
            "group_rate": acct.get("group_rate"),
            "peak_rate_enabled": bool(acct.get("peak_rate_enabled")),
            "observed_cst": acct.get("rate_observed_cst"),
        }
        new_rates[aid] = cur_snap

        old_snap = prev_rates.get(aid)
        if not old_snap:
            continue  # First time seeing this account -> silently set baseline

        changed_parts: list[str] = []
        if float_differs(old_snap.get("resolved_rate"), cur_snap["resolved_rate"]):
            changed_parts.append(f"声明基准倍率 {fmt_mult(old_snap.get('resolved_rate'))} → {fmt_mult(cur_snap['resolved_rate'])}")
        if float_differs(old_snap.get("effective_rate"), cur_snap["effective_rate"]):
            # Only repeat if effective differs from resolved or resolved did not already capture it
            if float_differs(cur_snap["effective_rate"], cur_snap["resolved_rate"]) or not changed_parts:
                changed_parts.append(f"当前实际倍率 {fmt_mult(old_snap.get('effective_rate'))} → {fmt_mult(cur_snap['effective_rate'])}")
        if float_differs(old_snap.get("group_rate"), cur_snap["group_rate"]):
            changed_parts.append(f"分组默认倍率 {fmt_mult(old_snap.get('group_rate'))} → {fmt_mult(cur_snap['group_rate'])}")
        if bool(old_snap.get("peak_rate_enabled")) != cur_snap["peak_rate_enabled"]:
            changed_parts.append(f"高峰倍率开关 {'关闭→开启' if cur_snap['peak_rate_enabled'] else '开启→关闭'}")

        if changed_parts:
            changes.append({**acct, "old_snap": old_snap, "changed_parts": changed_parts})

    return changes, new_rates


def evaluate_upstream_errors(
    accounts: list[dict[str, Any]],
    state: dict[str, Any],
    cfg: dict[str, Any],
    now_ts: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect newly errored (or error-changed) upstream apikey accounts and extract redacted reason."""
    if not cfg.get("upstream_error_watch_enabled", True):
        return [], dict(state.get("upstream_errors") or {})

    has_baseline = "upstream_errors" in state
    prev_errors: dict[str, Any] = dict(state.get("upstream_errors") or {})
    new_errors: dict[str, Any] = {}
    alerts: list[dict[str, Any]] = []

    for acct in accounts:
        if acct.get("type") != "apikey":
            continue
        status = acct.get("status") or "active"
        if status == "active":
            continue

        aid = str(acct["id"])
        raw_reason = acct.get("error_message") or acct.get("temp_unschedulable_reason") or ""
        reason = redact_secrets(raw_reason, limit=180) or f"账号状态异常 (status={status})"
        sig = f"{status}:{reason[:120]}"
        prev = prev_errors.get(aid) or {}

        should_alert = has_baseline and (aid not in prev_errors or prev.get("sig") != sig)
        if should_alert:
            alert_tag = "新报错" if aid not in prev_errors else "报错变更"
            alerts.append({**acct, "error_reason": reason, "alert_tag": alert_tag})

        new_errors[aid] = {
            "name": acct["name"],
            "platform": acct["platform"],
            "status": status,
            "sig": sig,
            "reason": reason,
            "first_seen_ts": int(prev.get("first_seen_ts") or now_ts),
            "last_alert_ts": now_ts if should_alert else int(prev.get("last_alert_ts") or 0),
        }

    return alerts, new_errors


def format_unit(unit: str) -> str:
    return "$" if str(unit).upper() == "USD" else ("¥" if str(unit).upper() in ("CNY", "RMB") else f"{unit} ")


def format_qq_message(
    alerts: list[dict[str, Any]],
    recoveries: list[dict[str, Any]],
    rate_changes: list[dict[str, Any]],
    th: float,
    now_cst: str,
    upstream_errors: list[dict[str, Any]] | None = None,
) -> str:
    lines: list[str] = []
    if alerts:
        lines.append(f"[Sub2API 上游余额不足提醒] {now_cst}")
        lines.append(f"以下在用账号的后台余额已低于 ${th:g}（共 {len(alerts)} 个），请及时充值或准备备用号：")
        for a in alerts[:10]:
            sym = format_unit(a.get("unit", "USD"))
            tag = f" 【{a['alert_tag']}】" if a.get("alert_tag") != "新增低余额" else ""
            lines.append(
                f"- #{a['id']}「{a['name']}」({a['platform']}): 剩余 {sym}{float(a['remaining']):.2f}{tag}（更新于 {a.get('received_cst') or '-'}）"
            )
        if len(alerts) > 10:
            lines.append(f"…其余还有 {len(alerts) - 10} 个，请到后台账号列表查看。")

    if rate_changes:
        if lines:
            lines.append("")
        lines.append(f"[Sub2API 上游倍率变动提醒] {now_cst}")
        lines.append(f"检测到以下 {len(rate_changes)} 个账号的上游渠道声明倍率有变化，请核对成本与定价：")
        for rc in rate_changes[:10]:
            state_label = "使用中" if rc.get("schedulable") else "当前暂停"
            desc = "，".join(rc["changed_parts"])
            sync_note = ""
            if rc.get("rate_sync_enabled"):
                sync_note = "；已开自动同步倍率"
            elif rc.get("cost_multiplier") is not None and float_differs(rc.get("cost_multiplier"), rc.get("resolved_rate")):
                sync_note = f"；你后台成本倍率仍是 {fmt_mult(rc.get('cost_multiplier'))}(未自动同步)"
            lines.append(
                f"- #{rc['id']}「{rc['name']}」({rc['platform']}，{state_label}): {desc}{sync_note}（探测于 {rc.get('rate_observed_cst') or '-'}）"
            )

    if upstream_errors:
        if lines:
            lines.append("")
        lines.append(f"[Sub2API 上游报错提醒] {now_cst}")
        lines.append(f"检测到以下 {len(upstream_errors)} 个上游渠道发生报错，请及时排查或处理：")
        for ue in upstream_errors[:10]:
            sched_note = "仍可调度" if ue.get("schedulable") else "已暂停调度"
            tag = f"【{ue['alert_tag']}】" if ue.get("alert_tag") and ue.get("alert_tag") != "新报错" else ""
            updated_note = f"（更新于 {ue.get('updated_cst')}）" if ue.get("updated_cst") else ""
            lines.append(
                f"- #{ue['id']}「{ue['name']}」({ue['platform']}，status={ue.get('status')}，{sched_note}){tag}: {ue.get('error_reason')}{updated_note}"
            )
        if len(upstream_errors) > 10:
            lines.append(f"…其余还有 {len(upstream_errors) - 10} 个，请到后台账号列表查看。")

    if recoveries:
        if lines:
            lines.append("")
        lines.append(f"[Sub2API 上游余额已补充] {now_cst}")
        for r in recoveries[:8]:
            sym = format_unit(r.get("unit", "USD"))
            lines.append(f"- #{r['id']}「{r['name']}」({r['platform']}) 余额已回升至 {sym}{float(r['remaining']):.2f}")

    return "\n".join(lines)[:2400]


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Sub2API Upstream Balance & Declared Rate Watch")
    parser.add_argument("--dry-run", action="store_true", help="Check and print preview without sending QQ or updating state")
    args = parser.parse_args()

    cfg = load_json(CONFIG_PATH, {})
    if not cfg.get("enabled", True) and not args.dry_run:
        return 0

    lock_f = open(LOCK_PATH, "w")
    if fcntl is not None:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0

    try:
        now_utc = dt.datetime.now(dt.timezone.utc)
        now_ts = int(now_utc.timestamp())
        now_cst = now_utc.astimezone(CST).strftime("%Y-%m-%d %H:%M:%S")
        env_map = load_env_file(ENV_PATH)
        state = load_json(STATE_PATH, {"tracked": {}, "rates": {}, "last_check_ts": 0})

        accounts = fetch_active_probed_accounts(int(cfg.get("probe_max_age_days", 7)), cfg=cfg)
        alerts, recoveries, new_tracked = evaluate_balance_events(accounts, state, cfg, now_ts)
        rate_changes, new_rates = evaluate_rate_events(accounts, state, cfg)
        upstream_errors, new_errors = evaluate_upstream_errors(accounts, state, cfg, now_ts)

        new_state = {
            "tracked": new_tracked,
            "rates": new_rates,
            "upstream_errors": new_errors,
            "last_check_ts": now_ts,
        }

        if args.dry_run:
            th = float(cfg.get("threshold", 5.0))
            print(
                f"[DRY-RUN] upstream_accts={len(accounts)} bal_alerts={len(alerts)} bal_rec={len(recoveries)} "
                f"rate_changes={len(rate_changes)} upstream_errors={len(upstream_errors)} "
                f"tracked_rates={len(new_rates)} tracked_errors={len(new_errors)}"
            )
            if alerts or recoveries or rate_changes or upstream_errors:
                print("--- QQ PREVIEW ---")
                print(format_qq_message(alerts, recoveries, rate_changes, th, now_cst, upstream_errors=upstream_errors))
            return 0

        if alerts or recoveries or rate_changes or upstream_errors:
            msg = format_qq_message(
                alerts,
                recoveries,
                rate_changes,
                float(cfg.get("threshold", 5.0)),
                now_cst,
                upstream_errors=upstream_errors,
            )
            ok, qq_res = send_qq(msg, env_map, int(cfg.get("qq_target_group_id", ALLOWED_GROUP_ID)))
            if ok:
                save_json_atomic(STATE_PATH, new_state, 0o600)
            append_log(
                f"[{now_cst}] NOTIFY bal_alerts={len(alerts)} bal_rec={len(recoveries)} "
                f"rate_changes={len(rate_changes)} upstream_errors={len(upstream_errors)} qq_ok={ok} ({qq_res})"
            )
            return 0

        save_json_atomic(STATE_PATH, new_state, 0o600)
        append_log(
            f"[{now_cst}] OK upstream_accts={len(accounts)} low_tracked={len(new_tracked)} "
            f"rates_tracked={len(new_rates)} errors_tracked={len(new_errors)}"
        )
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
