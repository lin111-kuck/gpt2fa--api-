#!/usr/bin/env python3
"""Daily 12:00 CST OpenAI OAuth error-account relogin, ban/free group quarantine, AI analysis & QQ reporter."""
from __future__ import annotations

import argparse
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))

from common.io_utils import load_ops_env
from common.ledger import record_change
from common.proxy_capacity import DEFAULT_CAPACITY_TIERS, normalize_capacity_tiers
from common.qq_notify import ALLOWED_GROUP_ID, send_qq_group as _send_qq_group, upload_qq_group_file
from common.vip_relogin_queue import DEFAULT_VIP_QUEUE_PATH, pop_vip_relogin_items, remove_vip_relogin_ids
from proxy_failover import ProxyFailoverManager, is_proxy_failover_code, load_watchdog_capacity_tiers
from relogin_engine import BAN_CONFIRMED_CODES, format_created_at_cst, run_relogin_batch

TZ_SHANGHAI = timezone(timedelta(hours=8))
BASE_DIR = Path(__file__).resolve().parent
INVOKED_DIR = Path(os.path.abspath(__file__)).parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
SKILLS_ROOT = Path(os.environ.get("SUB2API_SKILLS_DIR", "/opt/sub2api-daily-relogin/skills/skills/sub2api-account-ops"))
RELOGIN_ONE_PY = SKILLS_ROOT / "scripts" / "relogin_one.py"
HELPER_RUN_PY = INVOKED_DIR / "helper" / "helper_run.py"
VENV_PYTHON = Path("/opt/sub2api-login/current/.venv/bin/python")
OPENCODE_BIN = Path("/root/.opencode/bin/opencode")
OPENCODE_DIR = BASE_DIR / "opencode-runner"
LOG_DIR = Path("/var/log/sub2api-daily-relogin")
QUEUE_STATE_PATH = LOG_DIR / "relogin-queue-state.json"
RELOGIN_CFG_PATH = Path("/etc/sub2api-login/relogin.json")
WORK_ROOT = Path("/var/lib/sub2api-profile-login")
ENV_PATH = Path("/opt/sub2api-check/.env")
LOCK_PATH = Path("/run/sub2api-daily-relogin.lock")
CONFIG_PATHS = (
    Path("/etc/sub2api-ops/daily_relogin.json"),
    BASE_DIR / "config.json",
)
DEFAULT_FREE_GROUP_NAME = "free分组"
DEFAULT_BANNED_GROUP_NAME = "已封号"

# Persistent non-ban failures that cannot self-heal every 2 hours and would starve the queue if retried blindly.
STICKY_FAILURE_CODES = frozenset({
    "portal_credentials_invalid",
    "existing_identity_conflict",
    "invalid_password",
    "incorrect_password",
    "invalid_username_or_password",
    "mfa_invalid_code",
    "totp_secret_required",
    "factor_binding_required",
    "phone_required",
    "workspace_selection_required",
    "workspace_not_found",
    "workspace_mismatch",
    "workspace_plan_mismatch",
    "workspace_data_missing",
    "plan_downgrade_blocked",
    "identity_mismatch",
    "unknown_plan",
})
# Slow mailbox OTP timeout codes (each consumes ~4-5 min of worker budget).
MAILBOX_FAILURE_CODES = frozenset({
    "mailbox",
    "mailbox_required",
    "portal_unconfirmed",
    "portal_pending",
    "mailboxerror",
})

PRIMARY_MODEL = "sub2api-local/gpt-6.1-terra"
FALLBACK_MODEL = "opencode/hy4-flash-free"


def load_env_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def docker_env(container: str) -> dict[str, str]:
    raw = subprocess.check_output(["docker", "inspect", container], text=True)
    env_list = json.loads(raw)[0]["Config"]["Env"]
    return dict(item.split("=", 1) for item in env_list if "=" in item)


def pg_query_json(pg_env: dict[str, str], query_sql: str) -> Any:
    user = pg_env.get("POSTGRES_USER", "postgres")
    db = pg_env.get("POSTGRES_DB", "sub2api")
    out = subprocess.check_output(
        ["docker", "exec", "-i", "postgres15", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db, "-Atq"],
        input=query_sql.encode("utf-8"),
        stderr=subprocess.PIPE,
    ).decode("utf-8").strip()
    return json.loads(out) if out else []


def private_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    tmp.chmod(0o600)
    os.replace(tmp, path)


def load_admin_client():
    sys.path.insert(0, "/opt/sub2api-profile-login/current")
    import batch_login as batch
    sub_env = docker_env("sub2api")
    c = batch.SafeClient("http://127.0.0.1:8080", sub_env["ADMIN_EMAIL"], sub_env["ADMIN_PASSWORD"], "", 30, direct=True)
    c.login()
    c.password = None
    sub_env.clear()
    return c


def load_daily_relogin_config(
    config_paths: tuple[Path, ...] = CONFIG_PATHS,
) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "free_group_name": DEFAULT_FREE_GROUP_NAME,
        "free_group_id": None,
        "banned_group_name": DEFAULT_BANNED_GROUP_NAME,
        "banned_group_id": None,
        "model_sync_enabled": True,
        "model_sync_apply": True,
        "quarantine_proxy_cleanup_enabled": True,
        "relogin_engine_mode": "v2_inplace",
        "max_concurrency": 2,
        "extra_403_attempts": 1,
        "allow_upstream_id_change": True,
        "max_runtime_seconds": 0,
        "quiet_when_idle": True,
        "preflight_skip_missing_credentials": True,
        "sticky_failure_cooldown_hours": 24,
        "mailbox_failure_cooldown_hours": 12,
        "transient_repeat_cooldown_hours": 4,
    }
    for path in config_paths:
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in ("free_group_name", "free_group_id", "banned_group_name", "banned_group_id", "relogin_engine_mode"):
                if k in data and data[k] not in (None, ""):
                    cfg[k] = data[k]
            for ik in (
                "max_concurrency",
                "extra_403_attempts",
                "max_runtime_seconds",
                "sticky_failure_cooldown_hours",
                "mailbox_failure_cooldown_hours",
                "transient_repeat_cooldown_hours",
            ):
                if ik in data and isinstance(data[ik], int) and not isinstance(data[ik], bool):
                    cfg[ik] = data[ik]
            for bk in (
                "model_sync_enabled",
                "model_sync_apply",
                "quarantine_proxy_cleanup_enabled",
                "allow_upstream_id_change",
                "quiet_when_idle",
                "preflight_skip_missing_credentials",
            ):
                if bk in data and isinstance(data[bk], bool):
                    cfg[bk] = data[bk]
            break
    return cfg


def _match_quarantine_group(
    groups: list[dict[str, Any]],
    *,
    role: str,
    group_id: int | None,
    group_name: str,
) -> dict[str, Any]:
    if group_id is not None:
        matches = [g for g in groups if int(g["id"]) == int(group_id)]
        label = f"id={group_id}"
    else:
        matches = [g for g in groups if str(g.get("name") or "").strip() == str(group_name).strip()]
        label = f"name={group_name}"
    if not matches:
        raise RuntimeError(f"quarantine_group_not_found:{role}:{label}")
    if len(matches) > 1:
        raise RuntimeError(f"quarantine_group_ambiguous:{role}:{label}")
    grp = matches[0]
    if str(grp.get("status") or "").strip().lower() != "active":
        raise RuntimeError(f"quarantine_group_inactive:{role}:{grp['id']}:{grp.get('status')}")
    if str(grp.get("platform") or "").strip().lower() != "openai":
        raise RuntimeError(f"quarantine_group_platform_mismatch:{role}:{grp['id']}:{grp.get('platform')}")
    return {
        "id": int(grp["id"]),
        "name": str(grp.get("name") or ""),
        "platform": str(grp.get("platform") or ""),
        "status": str(grp.get("status") or ""),
        "is_exclusive": bool(grp.get("is_exclusive")),
    }


def resolve_quarantine_groups(
    pg_env: dict[str, str],
    cfg: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    conf = cfg or load_daily_relogin_config()
    rows = pg_query_json(
        pg_env,
        """
        SELECT COALESCE(json_agg(g ORDER BY g.id), '[]'::json) FROM (
          SELECT id, name, platform, status, is_exclusive
          FROM groups
          WHERE deleted_at IS NULL
        ) g;
        """,
    )
    free_gid = int(conf["free_group_id"]) if conf.get("free_group_id") is not None else None
    banned_gid = int(conf["banned_group_id"]) if conf.get("banned_group_id") is not None else None
    return {
        "free": _match_quarantine_group(
            rows,
            role="free",
            group_id=free_gid,
            group_name=str(conf.get("free_group_name") or DEFAULT_FREE_GROUP_NAME),
        ),
        "banned": _match_quarantine_group(
            rows,
            role="banned",
            group_id=banned_gid,
            group_name=str(conf.get("banned_group_name") or DEFAULT_BANNED_GROUP_NAME),
        ),
    }


def fetch_active_openai_oauth_model_mapping_accounts(
    pg_env: dict[str, str],
    excluded_group_ids: tuple[int, ...] = (),
) -> list[dict[str, Any]]:
    """Fetch active non-quarantine OpenAI OAuth accounts that have an explicit non-empty model_mapping whitelist."""
    excl_clause = ""
    if excluded_group_ids:
        id_list = ",".join(str(int(gid)) for gid in excluded_group_ids)
        excl_clause = f"""
        AND NOT EXISTS (
          SELECT 1 FROM account_groups ag
          WHERE ag.account_id = a.id
            AND ag.group_id IN ({id_list})
        )"""
    sql = f"""
    SELECT COALESCE(json_agg(x ORDER BY x.id ASC), '[]'::json) FROM (
      SELECT a.id, a.name, a.status, a.schedulable,
             ARRAY(SELECT jsonb_object_keys(a.credentials->'model_mapping') ORDER BY 1) AS model_mapping_keys
      FROM accounts a
      WHERE a.deleted_at IS NULL
        AND a.parent_account_id IS NULL
        AND a.platform = 'openai'
        AND a.type = 'oauth'
        AND a.status = 'active'
        AND a.credentials ? 'model_mapping'
        AND jsonb_typeof(a.credentials->'model_mapping') = 'object'
        AND a.credentials->'model_mapping' <> '{{}}'::jsonb{excl_clause}
    ) x;
    """
    return pg_query_json(pg_env, sql)


def compute_missing_upstream_models(
    current_keys: list[str] | set[str],
    upstream_models: list[str],
) -> list[str]:
    """Return sorted upstream model IDs missing from an account's explicit model_mapping whitelist."""
    cur_set = {str(k).strip() for k in (current_keys or []) if str(k).strip()}
    up_set = {str(m).strip() for m in (upstream_models or []) if str(m).strip()}
    return sorted(up_set - cur_set)


def _extract_sync_upstream_data(resp: Any) -> dict[str, Any]:
    if not isinstance(resp, dict):
        return {}
    if isinstance(resp.get("data"), dict) and "models" in resp["data"]:
        return resp["data"]
    return resp


def check_and_sync_upstream_models(
    accounts: list[dict[str, Any]],
    admin_client: Any,
    *,
    dry_run: bool = False,
    apply_sync: bool = True,
    deadline: float | None = None,
) -> list[dict[str, Any]]:
    """Check active OpenAI OAuth accounts with explicit model_mapping against upstream models and apply sync when missing."""
    results: list[dict[str, Any]] = []
    synced_ledger_items: list[dict[str, Any]] = []
    synced_before_backup: list[dict[str, Any]] = []

    for acct in accounts:
        aid = int(acct["id"])
        name = str(acct.get("name") or "")
        cur_keys = list(acct.get("model_mapping_keys") or [])
        if deadline is not None and time.monotonic() >= deadline:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "deferred_timeout",
                "current_count": len(cur_keys),
                "missing_models": [],
            })
            continue
        try:
            probe_resp = admin_client.request(
                "POST",
                f"/api/v1/admin/accounts/{aid}/models/sync-upstream",
                {"apply": False},
            )
            data = _extract_sync_upstream_data(probe_resp)
            upstream_models = [str(m).strip() for m in (data.get("models") or []) if str(m).strip()]
            if not upstream_models:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "upstream_empty",
                    "current_count": len(cur_keys),
                    "upstream_count": 0,
                    "missing_models": [],
                })
                continue
            missing = compute_missing_upstream_models(cur_keys, upstream_models)
            if not missing:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "already_synced",
                    "current_count": len(cur_keys),
                    "upstream_count": len(upstream_models),
                    "missing_models": [],
                })
                continue
            if dry_run or not apply_sync:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "dry_run_would_sync",
                    "current_count": len(cur_keys),
                    "upstream_count": len(upstream_models),
                    "missing_models": missing,
                })
                continue
            admin_client.request(
                "POST",
                f"/api/v1/admin/accounts/{aid}/models/sync-upstream",
                {"apply": True},
            )
            item = {
                "account_id": aid,
                "name": name,
                "status": "synced",
                "current_count": len(cur_keys),
                "upstream_count": len(upstream_models),
                "missing_models": missing,
            }
            results.append(item)
            synced_ledger_items.append(item)
            synced_before_backup.append({
                "account_id": aid,
                "name": name,
                "prev_model_mapping_keys": cur_keys,
                "added_upstream_models": missing,
            })
        except Exception as exc:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "sync_failed",
                "current_count": len(cur_keys),
                "missing_models": [],
                "error": f"{type(exc).__name__}:{str(exc)[:100]}",
            })

    if synced_ledger_items and not dry_run:
        all_added = sorted({m for it in synced_ledger_items for m in it["missing_models"]})
        try:
            ledger_res = record_change(
                actor="daily_relogin",
                action="model_sync_upstream",
                summary_zh=f"每日巡检自动同步 {len(synced_ledger_items)} 个活跃 OpenAI OAuth 账号的上游模型（补齐: {', '.join(all_added[:6])}）",
                items=synced_ledger_items,
                backup_data={"before_accounts": synced_before_backup},
            )
            cid = str(ledger_res.get("change_id") or "")
            for it in synced_ledger_items:
                it["change_id"] = cid
        except Exception:
            pass

    return results


def fetch_error_openai_oauth_accounts(
    pg_env: dict[str, str],
    excluded_group_ids: tuple[int, ...] = (),
) -> list[dict[str, Any]]:
    excl_clause = ""
    if excluded_group_ids:
        id_list = ",".join(str(int(gid)) for gid in excluded_group_ids)
        excl_clause = f"""
        AND NOT EXISTS (
          SELECT 1 FROM account_groups ag
          WHERE ag.account_id = a.id
            AND ag.group_id IN ({id_list})
        )"""
    sql = f"""
    SELECT COALESCE(json_agg(x ORDER BY x.id DESC), '[]'::json) FROM (
      SELECT a.id, a.name, a.status, a.schedulable, a.proxy_id, a.created_at,
             a.updated_at AS account_updated_at,
             a.credentials->>'email' AS cred_email,
             left(coalesce(a.error_message, ''), 160) AS error_preview,
             p.name AS proxy_name, p.status AS proxy_status,
             p.host AS proxy_host, p.port AS proxy_port,
             (rc.account_id IS NOT NULL) AS has_reauth_cfg,
             rc.login_email AS reauth_login_email,
             rc.updated_at AS reauth_updated_at,
             (coalesce(rc.password_ciphertext, '') <> '') AS has_pw,
             (coalesce(rc.totp_secret_ciphertext, '') <> '') AS has_totp,
             (coalesce(rc.otp_url_ciphertext, '') <> '') AS has_otp_url,
             coalesce(tg.auto_relogin_exhausted, false) AS auto_relogin_exhausted
      FROM accounts a
      LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
      LEFT JOIN openai_oauth_reauth_configs rc ON rc.account_id = a.id
      LEFT JOIN account_token_guard_v2_accounts tg ON tg.account_id = a.id
      WHERE a.deleted_at IS NULL
        AND a.platform = 'openai'
        AND a.type = 'oauth'
        AND a.status = 'error'{excl_clause}
    ) x;
    """
    return pg_query_json(pg_env, sql)


def fetch_error_openai_oauth_accounts_by_ids(
    pg_env: dict[str, str],
    account_ids: list[int] | set[int],
    excluded_group_ids: tuple[int, ...] = (),
) -> list[dict[str, Any]]:
    ids = sorted({int(x) for x in (account_ids or [])})
    if not ids:
        return []
    id_in = ",".join(str(x) for x in ids)
    excl_clause = ""
    if excluded_group_ids:
        ex_list = ",".join(str(int(gid)) for gid in excluded_group_ids)
        excl_clause = f"""
        AND NOT EXISTS (
          SELECT 1 FROM account_groups ag
          WHERE ag.account_id = a.id
            AND ag.group_id IN ({ex_list})
        )"""
    sql = f"""
    SELECT COALESCE(json_agg(x ORDER BY x.id DESC), '[]'::json) FROM (
      SELECT a.id, a.name, a.status, a.schedulable, a.proxy_id, a.created_at,
             a.updated_at AS account_updated_at,
             a.credentials->>'email' AS cred_email,
             left(coalesce(a.error_message, ''), 160) AS error_preview,
             p.name AS proxy_name, p.status AS proxy_status,
             p.host AS proxy_host, p.port AS proxy_port,
             (rc.account_id IS NOT NULL) AS has_reauth_cfg,
             rc.login_email AS reauth_login_email,
             rc.updated_at AS reauth_updated_at,
             (coalesce(rc.password_ciphertext, '') <> '') AS has_pw,
             (coalesce(rc.totp_secret_ciphertext, '') <> '') AS has_totp,
             (coalesce(rc.otp_url_ciphertext, '') <> '') AS has_otp_url,
             coalesce(tg.auto_relogin_exhausted, false) AS auto_relogin_exhausted
      FROM accounts a
      LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
      LEFT JOIN openai_oauth_reauth_configs rc ON rc.account_id = a.id
      LEFT JOIN account_token_guard_v2_accounts tg ON tg.account_id = a.id
      WHERE a.deleted_at IS NULL
        AND a.id IN ({id_in})
        AND a.platform = 'openai'
        AND a.type = 'oauth'
        AND a.status = 'error'{excl_clause}
    ) x;
    """
    return pg_query_json(pg_env, sql)


def format_vip_relogin_result_message(
    outcomes: list[dict[str, Any]],
    *,
    preempted: bool = False,
    ts_cst: str = "",
) -> str:
    """Format concise QQ group notification for Business 401 instant/preempted auto-relogin results."""
    stamp = ts_cst or datetime.now(TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S")
    title = "[Sub2API Business 401 优先插队补登结果]" if preempted else "[Sub2API Business 401 自动补登结果]"
    lines = [f"{title} {stamp.replace(' CST', '')}"]
    for row in outcomes:
        aid = int(row["account_id"])
        name = str(row.get("name") or "")
        st = str(row.get("status") or "failed")
        code = str(row.get("code") or "")
        raw_code = str(row.get("raw_code") or "")
        if st == "succeeded":
            cls = str(row.get("classification") or "")
            plan = str(row.get("plan_type") or "")
            pid = row.get("proxy_id")
            old_pid = row.get("old_proxy_id")
            pname = str(row.get("proxy_name") or "")
            ip = str(row.get("exit_ip") or "")
            lat = row.get("latency_ms")
            if cls == "free":
                lines.append(f"- ⚠️ #{aid}「{name}」登录后识别为 free，已移入 free 分组并暂停调度")
            else:
                route_bits: list[str] = []
                if pid is not None:
                    if old_pid is not None and old_pid != pid:
                        route_bits.append(f"已换代理 #{old_pid}→#{pid}")
                    else:
                        route_bits.append(f"沿用代理 #{pid}")
                if pname:
                    route_bits.append(pname)
                if ip:
                    route_bits.append(f"出口 {ip}")
                if lat is not None:
                    route_bits.append(f"OpenAI {lat}ms")
                route_txt = f"（{'，'.join(route_bits)}）" if route_bits else ""
                plan_txt = f"[{plan}] " if plan else ""
                lines.append(f"- ✅ #{aid}「{name}」{plan_txt}已自动补登恢复可用{route_txt}")
        elif st == "moved_banned":
            ban_c = raw_code or code or "banned"
            grp = str(row.get("target_group_name") or DEFAULT_BANNED_GROUP_NAME)
            lines.append(f"- ⛔ #{aid}「{name}」确认封禁({ban_c})，已移入「{grp}」并解绑代理")
        elif st == "skipped":
            reason = row.get("reason_zh") or reason_label_zh(code, raw_code, str(row.get("stage") or ""))
            lines.append(f"- ⏭️ #{aid}「{name}」跳过：{reason}")
        else:
            reason = row.get("reason_zh") or reason_label_zh(code, raw_code, str(row.get("stage") or ""))
            lines.append(f"- ❌ #{aid}「{name}」自动补登失败（{reason}），已进入冷却防重复重试，请按需人工核查")
    return "\n".join(lines)[:2300]


def _parse_ts(raw: Any) -> float:
    if raw is None or raw == "":
        return 0.0
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    if not text:
        return 0.0
    if text.endswith(" CST"):
        try:
            dt_obj = datetime.strptime(text[:-4].strip(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ_SHANGHAI)
            return dt_obj.timestamp()
        except ValueError:
            pass
    try:
        dt_obj = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt_obj.tzinfo is None:
            dt_obj = dt_obj.replace(tzinfo=timezone.utc)
        return dt_obj.timestamp()
    except ValueError:
        return 0.0


def load_relogin_mailboxes(relogin_cfg_path: Path = RELOGIN_CFG_PATH) -> dict[str, str]:
    """Read configured mailbox lookup map (email -> https url) solely for local credential-presence checks."""
    if not relogin_cfg_path.is_file():
        return {}
    try:
        data = json.loads(relogin_cfg_path.read_text(encoding="utf-8"))
        raw = data.get("mailboxes") if isinstance(data, dict) else {}
        if not isinstance(raw, dict):
            return {}
        return {
            str(k).strip().lower(): str(v).strip()
            for k, v in raw.items()
            if str(k).strip() and isinstance(v, str) and str(v).strip().startswith("https://")
        }
    except Exception:
        return {}


def target_has_relogin_credentials(target: dict[str, Any], mailboxes: dict[str, str] | None = None) -> bool:
    """Return True if an error target has usable local relogin credentials (pw+totp or otp_url/mailbox)."""
    if not target.get("has_reauth_cfg"):
        return False
    if target.get("has_pw") and target.get("has_totp"):
        return True
    if target.get("has_otp_url"):
        return True
    if mailboxes:
        login_email = str(target.get("reauth_login_email") or target.get("cred_email") or "").strip().lower()
        if login_email and str(mailboxes.get(login_email) or "").startswith("https://"):
            return True
    return False


def partition_missing_credentials(
    targets: list[dict[str, Any]],
    *,
    mailboxes: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split error targets into (has_creds_targets, preflight_missing_outcomes) without hitting Admin API."""
    eligible: list[dict[str, Any]] = []
    missing_outcomes: list[dict[str, Any]] = []
    for t in targets:
        if target_has_relogin_credentials(t, mailboxes=mailboxes):
            eligible.append(t)
            continue
        email = str(t.get("reauth_login_email") or t.get("cred_email") or "").strip().lower()
        missing_outcomes.append({
            "account_id": int(t["id"]),
            "name": str(t.get("name") or ""),
            "listed_email": email,
            "email": email,
            "created_at_cst": format_created_at_cst(t.get("created_at")),
            "status": "failed",
            "stage": "preflight",
            "code": "credentials_missing",
            "raw_code": "credentials_missing",
            "upstream_status": None,
            "proxy_id": t.get("proxy_id"),
            "proxy_name": str(t.get("proxy_name") or ""),
            "proxy_status": str(t.get("proxy_status") or ""),
            "extra_403_attempts": 0,
            "preflight_skipped_worker": True,
            "reason_zh": reason_label_zh("credentials_missing", "credentials_missing", "preflight"),
        })
    return eligible, missing_outcomes


def _cooldown_seconds_for_failure(
    code: str,
    fail_streak: int,
    *,
    sticky_cooldown_hours: int,
    mailbox_cooldown_hours: int,
    transient_repeat_cooldown_hours: int,
) -> float:
    c = str(code or "").strip().lower()
    if c in STICKY_FAILURE_CODES:
        return max(0, int(sticky_cooldown_hours)) * 3600.0
    if c in MAILBOX_FAILURE_CODES:
        return max(0, int(mailbox_cooldown_hours)) * 3600.0
    if fail_streak >= 3:
        return max(0, int(transient_repeat_cooldown_hours)) * 3600.0
    return 0.0


def seed_queue_state_from_summary(
    summary: dict[str, Any],
    *,
    sticky_cooldown_hours: int = 24,
    mailbox_cooldown_hours: int = 12,
    transient_repeat_cooldown_hours: int = 4,
) -> dict[str, Any]:
    """Bootstrap queue cooldown state from the latest non-dry-run summary JSON so known blockers do not stall first run."""
    accounts: dict[str, dict[str, Any]] = {}
    if not isinstance(summary, dict) or summary.get("dry_run"):
        return {"version": 1, "seeded_from": "", "accounts": accounts}
    base_ts = _parse_ts(summary.get("run_at_cst"))
    if base_ts <= 0:
        return {"version": 1, "seeded_from": "", "accounts": accounts}
    for grp in summary.get("failed_groups") or []:
        code = str(grp.get("code") or "").strip().lower()
        stage = str(grp.get("stage") or "").strip()
        if not code or code in ("credentials_missing", "deferred_timeout"):
            continue
        cd_sec = _cooldown_seconds_for_failure(
            code,
            1,
            sticky_cooldown_hours=sticky_cooldown_hours,
            mailbox_cooldown_hours=mailbox_cooldown_hours,
            transient_repeat_cooldown_hours=transient_repeat_cooldown_hours,
        )
        for acct in grp.get("accounts") or []:
            aid = acct.get("account_id")
            if aid is None:
                continue
            accounts[str(int(aid))] = {
                "last_attempt_ts": base_ts,
                "last_status": "failed",
                "last_code": code,
                "last_stage": stage,
                "fail_streak": 1,
                "cooldown_until_ts": (base_ts + cd_sec) if cd_sec > 0 else 0.0,
            }
    return {
        "version": 1,
        "seeded_from": str(summary.get("run_id") or ""),
        "accounts": accounts,
    }


def load_queue_state(
    state_path: Path = QUEUE_STATE_PATH,
    *,
    fallback_summary_path: Path | None = None,
    sticky_cooldown_hours: int = 24,
    mailbox_cooldown_hours: int = 12,
    transient_repeat_cooldown_hours: int = 4,
) -> dict[str, Any]:
    if state_path.is_file():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("accounts"), dict):
                return data
        except Exception:
            pass
    if fallback_summary_path is not None and fallback_summary_path.is_file():
        try:
            summary = json.loads(fallback_summary_path.read_text(encoding="utf-8"))
            return seed_queue_state_from_summary(
                summary,
                sticky_cooldown_hours=sticky_cooldown_hours,
                mailbox_cooldown_hours=mailbox_cooldown_hours,
                transient_repeat_cooldown_hours=transient_repeat_cooldown_hours,
            )
        except Exception:
            pass
    return {"version": 1, "seeded_from": "", "accounts": {}}


def plan_relogin_queue(
    targets: list[dict[str, Any]],
    queue_state: dict[str, Any],
    *,
    now_ts: float,
    ignore_cooldown: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Order runnable error targets fairly (fresh/deferred first) and skip accounts in failure cooldown."""
    acct_map = queue_state.get("accounts") if isinstance(queue_state, dict) else {}
    if not isinstance(acct_map, dict):
        acct_map = {}

    runnable_ranked: list[tuple[tuple[int, float, int], dict[str, Any]]] = []
    cooldown_skipped: list[dict[str, Any]] = []

    for t in targets:
        aid = int(t["id"])
        rec = acct_map.get(str(aid)) if isinstance(acct_map.get(str(aid)), dict) else None
        last_attempt_ts = float((rec or {}).get("last_attempt_ts") or 0.0)
        cooldown_until_ts = float((rec or {}).get("cooldown_until_ts") or 0.0)
        last_status = str((rec or {}).get("last_status") or "").strip().lower()
        last_code = str((rec or {}).get("last_code") or "").strip().lower()
        fail_streak = int((rec or {}).get("fail_streak") or 0)

        # If operator updated reauth config after the previous failure, immediately clear cooldown and prioritize.
        reauth_updated_ts = _parse_ts(t.get("reauth_updated_at"))
        config_updated = bool(rec and last_attempt_ts > 0 and reauth_updated_ts > last_attempt_ts + 1.0)
        if config_updated:
            rec = None
            last_attempt_ts = 0.0
            cooldown_until_ts = 0.0
            last_status = ""
            last_code = ""
            fail_streak = 0

        if not ignore_cooldown and cooldown_until_ts > now_ts:
            until_cst = datetime.fromtimestamp(cooldown_until_ts, TZ_SHANGHAI).strftime("%m-%d %H:%M")
            cooldown_skipped.append({
                "account_id": aid,
                "name": str(t.get("name") or ""),
                "status": "skipped",
                "stage": "queue_cooldown",
                "code": "failure_cooldown",
                "raw_code": last_code,
                "cooldown_until_cst": until_cst,
                "reason_zh": f"近期因 {last_code or 'failed'} 失败冷却中（至 {until_cst}），本轮暂跳过以优先处理其余账号",
            })
            continue

        if not rec or last_status in ("", "deferred_timeout", "succeeded"):
            bucket = 0
        elif last_code not in STICKY_FAILURE_CODES and last_code not in MAILBOX_FAILURE_CODES and fail_streak <= 2:
            bucket = 1
        else:
            bucket = 2
        runnable_ranked.append(((bucket, last_attempt_ts, -aid), t))

    runnable_ranked.sort(key=lambda pair: pair[0])
    return [t for _, t in runnable_ranked], cooldown_skipped


def update_queue_state_after_run(
    queue_state: dict[str, Any],
    outcomes: list[dict[str, Any]],
    *,
    now_ts: float,
    sticky_cooldown_hours: int = 24,
    mailbox_cooldown_hours: int = 12,
    transient_repeat_cooldown_hours: int = 4,
    active_error_ids: set[int] | None = None,
) -> dict[str, Any]:
    """Update persisted per-account failure streak, attempt time, and cooldown after a relogin run."""
    old_accts = queue_state.get("accounts") if isinstance(queue_state, dict) else {}
    accounts: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in (old_accts or {}).items() if isinstance(v, dict)
    }

    for row in outcomes:
        aid = row.get("account_id")
        if aid is None:
            continue
        key = str(int(aid))
        st = str(row.get("status") or "").strip().lower()
        code = str(row.get("raw_code") or row.get("code") or "").strip().lower()
        stage = str(row.get("stage") or "").strip()

        if st in ("succeeded", "moved_banned", "moved_free"):
            accounts.pop(key, None)
            continue
        if st == "skipped":
            # Keep existing cooldown untouched (e.g., failure_cooldown / busy).
            continue
        if st == "deferred_timeout":
            prev = accounts.get(key)
            if prev:
                prev["last_status"] = "deferred_timeout"
            continue
        if st == "failed":
            if code == "credentials_missing":
                accounts.pop(key, None)
                continue
            prev = accounts.get(key) or {}
            prev_code = str(prev.get("last_code") or "").strip().lower()
            streak = (int(prev.get("fail_streak") or 0) + 1) if prev_code == code else 1
            cd_sec = _cooldown_seconds_for_failure(
                code,
                streak,
                sticky_cooldown_hours=sticky_cooldown_hours,
                mailbox_cooldown_hours=mailbox_cooldown_hours,
                transient_repeat_cooldown_hours=transient_repeat_cooldown_hours,
            )
            accounts[key] = {
                "last_attempt_ts": now_ts,
                "last_status": "failed",
                "last_code": code,
                "last_stage": stage,
                "fail_streak": streak,
                "cooldown_until_ts": (now_ts + cd_sec) if cd_sec > 0 else 0.0,
            }

    if active_error_ids is not None:
        stale_cutoff = now_ts - 7 * 86400.0
        for key in list(accounts.keys()):
            try:
                kid = int(key)
            except ValueError:
                accounts.pop(key, None)
                continue
            if kid not in active_error_ids:
                rec = accounts[key]
                if float(rec.get("last_attempt_ts") or 0.0) < stale_cutoff:
                    accounts.pop(key, None)

    return {
        "version": 1,
        "updated_at_cst": datetime.fromtimestamp(now_ts, TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S CST"),
        "seeded_from": str((queue_state or {}).get("seeded_from") or ""),
        "accounts": accounts,
    }


def extract_plan_type(account: dict[str, Any]) -> str:
    creds = account.get("credentials") or {}
    if isinstance(creds, dict):
        for key in ("plan_type", "chatgpt_plan_type"):
            val = creds.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    raw = account.get("plan_type")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().lower()
    return ""


def is_free_openai_oauth(account: dict[str, Any]) -> bool:
    return (
        str(account.get("platform") or "").strip().lower() == "openai"
        and str(account.get("type") or "").strip().lower() == "oauth"
        and extract_plan_type(account) == "free"
    )


def fetch_free_openai_oauth_accounts(
    pg_env: dict[str, str],
    free_group_id: int | None = None,
    banned_group_id: int | None = None,
) -> list[dict[str, Any]]:
    extra_clauses = ""
    if free_group_id is not None:
        fgid = int(free_group_id)
        extra_clauses += f"""
        AND NOT (
          a.schedulable IS FALSE
          AND a.proxy_id IS NULL
          AND EXISTS (
            SELECT 1 FROM account_groups ag
            WHERE ag.account_id = a.id AND ag.group_id = {fgid}
          )
          AND NOT EXISTS (
            SELECT 1 FROM account_groups ag
            WHERE ag.account_id = a.id AND ag.group_id <> {fgid}
          )
        )"""
    if banned_group_id is not None:
        bgid = int(banned_group_id)
        extra_clauses += f"""
        AND NOT EXISTS (
          SELECT 1 FROM account_groups ag
          WHERE ag.account_id = a.id AND ag.group_id = {bgid}
        )"""
    sql = f"""
    SELECT COALESCE(json_agg(x ORDER BY x.id DESC), '[]'::json) FROM (
      SELECT a.id, a.name, a.status, a.schedulable, a.proxy_id,
             a.credentials->>'email' AS cred_email,
             lower(trim(coalesce(
               nullif(a.credentials->>'plan_type', ''),
               nullif(a.credentials->>'chatgpt_plan_type', ''),
               ''
             ))) AS plan_type,
             a.credentials->>'subscription_expires_at' AS subscription_expires_at,
             p.name AS proxy_name, p.status AS proxy_status
      FROM accounts a
      LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
      WHERE a.deleted_at IS NULL
        AND a.platform = 'openai'
        AND a.type = 'oauth'
        AND lower(trim(coalesce(
          nullif(a.credentials->>'plan_type', ''),
          nullif(a.credentials->>'chatgpt_plan_type', ''),
          ''
        ))) = 'free'{extra_clauses}
    ) x;
    """
    return pg_query_json(pg_env, sql)


def is_confirmed_ban(code: str, raw_code: str) -> bool:
    for c in (code, raw_code):
        if c and c.strip().lower() in BAN_CONFIRMED_CODES:
            return True
    return False


def fetch_quarantine_accounts_with_proxy(
    pg_env: dict[str, str],
    *,
    free_group_id: int | None = None,
    banned_group_id: int | None = None,
) -> list[dict[str, Any]]:
    """Fetch non-deleted accounts in free/banned quarantine groups that still have proxy_id bound."""
    target_ids = sorted({int(g) for g in (free_group_id, banned_group_id) if g is not None})
    if not target_ids:
        return []
    id_list = ",".join(str(g) for g in target_ids)
    sql = f"""
    SELECT COALESCE(json_agg(x ORDER BY x.id DESC), '[]'::json) FROM (
      SELECT
        a.id,
        a.name,
        a.platform,
        a.type,
        a.status,
        a.schedulable,
        a.proxy_id,
        p.name AS proxy_name,
        p.status AS proxy_status,
        ARRAY(
          SELECT ag2.group_id FROM account_groups ag2
          JOIN groups g2 ON g2.id = ag2.group_id
          WHERE ag2.account_id = a.id AND g2.deleted_at IS NULL
          ORDER BY ag2.group_id
        ) AS group_ids,
        ARRAY(
          SELECT g2.name FROM account_groups ag2
          JOIN groups g2 ON g2.id = ag2.group_id
          WHERE ag2.account_id = a.id AND g2.deleted_at IS NULL
          ORDER BY ag2.group_id
        ) AS group_names
      FROM accounts a
      LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
      WHERE a.deleted_at IS NULL
        AND a.proxy_id IS NOT NULL
        AND EXISTS (
          SELECT 1 FROM account_groups ag
          WHERE ag.account_id = a.id
            AND ag.group_id IN ({id_list})
        )
    ) x;
    """
    return pg_query_json(pg_env, sql)


def cleanup_quarantine_group_proxies(
    accounts: list[dict[str, Any]],
    admin_client: Any,
    *,
    quarantine_group_ids: tuple[int, ...],
    dry_run: bool = False,
    deadline: float | None = None,
) -> list[dict[str, Any]]:
    """Unbind proxies from accounts belonging strictly to quarantine groups (free/banned) via Admin API."""
    allowed_gids = {int(g) for g in quarantine_group_ids if g is not None}
    results: list[dict[str, Any]] = []
    cleared_items: list[dict[str, Any]] = []
    cleared_before_backup: list[dict[str, Any]] = []

    for acct in accounts:
        aid = int(acct["id"])
        name = str(acct.get("name") or "")
        prev_proxy_id = acct.get("proxy_id")
        proxy_name = str(acct.get("proxy_name") or "")
        group_names = [str(g) for g in (acct.get("group_names") or [])]
        raw_gids = [int(g) for g in (acct.get("group_ids") or [])]
        outside_gids = [g for g in raw_gids if g not in allowed_gids]

        if outside_gids:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "skipped_multi_group",
                "prev_proxy_id": int(prev_proxy_id) if prev_proxy_id is not None else None,
                "proxy_name": proxy_name,
                "group_ids": raw_gids,
                "group_names": group_names,
                "error": f"also_in_non_quarantine_groups:{outside_gids}",
            })
            continue

        if dry_run:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "dry_run_would_clear",
                "prev_proxy_id": int(prev_proxy_id) if prev_proxy_id is not None else None,
                "proxy_name": proxy_name,
                "group_ids": raw_gids,
                "group_names": group_names,
            })
            continue

        if deadline is not None and time.monotonic() >= deadline:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "deferred_timeout",
                "prev_proxy_id": int(prev_proxy_id) if prev_proxy_id is not None else None,
                "proxy_name": proxy_name,
                "group_ids": raw_gids,
                "group_names": group_names,
            })
            continue

        try:
            fresh = admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
            fresh_gids = [int(g) for g in (fresh.get("group_ids") or [])]
            fresh_outside = [g for g in fresh_gids if g not in allowed_gids]
            if not fresh_gids or fresh_outside:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "skipped_multi_group" if fresh_outside else "cleanup_failed",
                    "prev_proxy_id": fresh.get("proxy_id"),
                    "proxy_name": proxy_name,
                    "group_ids": fresh_gids,
                    "group_names": group_names,
                    "error": f"also_in_non_quarantine_groups:{fresh_outside}" if fresh_outside else "empty_group_ids",
                })
                continue
            fresh_pid = fresh.get("proxy_id")
            if fresh_pid is None:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "already_cleared",
                    "prev_proxy_id": None,
                    "proxy_name": proxy_name,
                    "group_ids": fresh_gids,
                    "group_names": group_names,
                })
                continue

            before_state = {
                "account_id": aid,
                "name": str(fresh.get("name") or name),
                "prev_proxy_id": int(fresh_pid),
                "prev_group_ids": fresh_gids,
                "prev_schedulable": bool(fresh.get("schedulable")),
                "prev_status": str(fresh.get("status") or ""),
                "cleared_at_cst": datetime.now(TZ_SHANGHAI).isoformat(),
            }
            admin_client.request("PUT", f"/api/v1/admin/accounts/{aid}", {"proxy_id": 0})
            verify = admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
            if verify.get("proxy_id") is not None:
                results.append({
                    "account_id": aid,
                    "name": name,
                    "status": "cleanup_failed",
                    "prev_proxy_id": int(fresh_pid),
                    "proxy_name": proxy_name,
                    "group_ids": fresh_gids,
                    "group_names": group_names,
                    "error": "clear_proxy_verify_failed",
                })
                continue

            item = {
                "account_id": aid,
                "name": str(fresh.get("name") or name),
                "status": "cleared",
                "prev_proxy_id": int(fresh_pid),
                "proxy_name": proxy_name,
                "group_ids": fresh_gids,
                "group_names": group_names,
            }
            results.append(item)
            cleared_items.append({
                "account_id": aid,
                "name": item["name"],
                "prev_proxy_id": int(fresh_pid),
                "group_ids": fresh_gids,
                "group_names": group_names,
            })
            cleared_before_backup.append(before_state)
        except Exception as exc:
            results.append({
                "account_id": aid,
                "name": name,
                "status": "cleanup_failed",
                "prev_proxy_id": int(prev_proxy_id) if prev_proxy_id is not None else None,
                "proxy_name": proxy_name,
                "group_ids": raw_gids,
                "group_names": group_names,
                "error": f"{type(exc).__name__}:{str(exc)[:100]}",
            })

    if cleared_items:
        change_id = ""
        try:
            ledger_res = record_change(
                actor="daily_relogin",
                action="quarantine_proxy_cleanup",
                summary_zh=f"每日清理隔离分组（free/已封号）残留代理：共解绑 {len(cleared_items)} 个账号",
                items=cleared_items,
                backup_data={"before_accounts": cleared_before_backup},
            )
            change_id = str(ledger_res.get("change_id") or "")
        except Exception:
            pass
        if change_id:
            for r in results:
                if r.get("status") == "cleared":
                    r["change_id"] = change_id

    return results


def _move_account_to_quarantine_group(
    admin_client: Any,
    aid: int,
    target_group_id: int,
    target_group_name: str,
    verify_fn: Any,
) -> tuple[bool, dict[str, Any] | None, str]:
    acct = admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
    ok, reason = verify_fn(acct)
    if not ok:
        return False, None, reason

    prev_group_ids = [int(g) for g in (acct.get("group_ids") or [])]
    prev_groups = [
        {"id": g.get("id"), "name": g.get("name")}
        for g in (acct.get("groups") or [])
        if isinstance(g, dict)
    ]
    prev_proxy_id = acct.get("proxy_id")
    before_state = {
        "account_id": int(aid),
        "name": acct.get("name") or "",
        "prev_group_ids": prev_group_ids,
        "prev_groups": prev_groups,
        "prev_proxy_id": int(prev_proxy_id) if prev_proxy_id is not None else None,
        "prev_schedulable": bool(acct.get("schedulable")),
        "prev_status": acct.get("status") or "",
        "target_group_id": int(target_group_id),
        "target_group_name": target_group_name,
        "moved_at_cst": datetime.now(TZ_SHANGHAI).isoformat(),
    }

    gid = int(target_group_id)
    update_payload: dict[str, Any] = {}
    if sorted(prev_group_ids) != [gid]:
        update_payload["group_ids"] = [gid]
    if prev_proxy_id is not None:
        update_payload["proxy_id"] = 0
    if update_payload:
        admin_client.request("PUT", f"/api/v1/admin/accounts/{aid}", update_payload)
    if acct.get("schedulable") is not False:
        admin_client.request("POST", f"/api/v1/admin/accounts/{aid}/schedulable", {"schedulable": False})

    verify = admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
    verified_groups = sorted(int(g) for g in (verify.get("group_ids") or []))
    if verified_groups != [gid] or verify.get("schedulable") is not False or verify.get("proxy_id") is not None:
        return False, before_state, "move_verify_failed"
    return True, before_state, "moved"


def move_banned_account(
    admin_client: Any,
    aid: int,
    banned_group_id: int,
    banned_group_name: str = DEFAULT_BANNED_GROUP_NAME,
) -> tuple[bool, dict[str, Any] | None, str]:
    def _verify_banned(acct: dict[str, Any]) -> tuple[bool, str]:
        if acct.get("platform") != "openai" or acct.get("type") != "oauth":
            return False, f"refused_platform_type_{acct.get('platform')}_{acct.get('type')}"
        if acct.get("status") != "error":
            return False, f"refused_status_{acct.get('status')}"
        return True, ""

    return _move_account_to_quarantine_group(
        admin_client,
        aid,
        banned_group_id,
        banned_group_name,
        _verify_banned,
    )


def move_free_account(
    admin_client: Any,
    aid: int,
    free_group_id: int,
    free_group_name: str = DEFAULT_FREE_GROUP_NAME,
) -> tuple[bool, dict[str, Any] | None, str]:
    def _verify_free(acct: dict[str, Any]) -> tuple[bool, str]:
        if acct.get("platform") != "openai" or acct.get("type") != "oauth":
            return False, f"refused_platform_type_{acct.get('platform')}_{acct.get('type')}"
        plan = extract_plan_type(acct)
        if plan != "free":
            return False, f"refused_plan_{plan or 'unknown'}"
        return True, ""

    return _move_account_to_quarantine_group(
        admin_client,
        aid,
        free_group_id,
        free_group_name,
        _verify_free,
    )


def _classify_run_state(aid: int, batch_dir: Path, rc: int, timed_out: bool = False, timeout_sec: int = 720) -> dict[str, Any] | None:
    """Inspect run-state.json after relogin_one exits or times out, failing closed if deletion may have occurred."""
    state_path = batch_dir / "run-state.json"
    if not state_path.is_file():
        return None
    try:
        st = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception:
        return {
            "account_id": aid,
            "status": "halted",
            "stage": "unknown",
            "code": "state_parse_error",
            "raw_code": "",
            "reason_zh": "run-state.json 解析失败，无法确认是否已删号，已中止批次保护记录",
            "record_restored": False,
        }
    results = st.get("results") or []
    if results:
        return results[-1]
    cur = st.get("current")
    if isinstance(cur, dict):
        needs_restore = bool(cur.get("needs_restore"))
        needs_review = bool(cur.get("needs_review"))
        was_deleted = bool(cur.get("deleted"))
        if needs_restore or needs_review or (timed_out and was_deleted):
            code = "restore_failed" if needs_restore else ("write_requires_review" if needs_review else "timeout_after_delete")
            return {
                "account_id": aid,
                "status": "halted",
                "stage": cur.get("stage", "unknown"),
                "code": code,
                "raw_code": "",
                "reason_zh": (
                    f"单号重登超过 {timeout_sec}s 且可能已删号，为防记录丢失已中止批次，请人工核查恢复"
                    if timed_out and was_deleted and not (needs_restore or needs_review)
                    else "脚本异常中断且存在待恢复状态，已中止批次，请核查批次状态"
                ),
                "record_restored": False,
            }
        return {
            "account_id": aid,
            "status": "failed",
            "stage": cur.get("stage", "unknown"),
            "code": "runner_timeout" if timed_out else f"rc_{rc}",
            "raw_code": "",
            "reason_zh": (
                f"单号重登超过 {timeout_sec}s 未完成（未删号，已跳过继续后续账号）"
                if timed_out
                else "脚本异常中断，请核查批次状态"
            ),
            "record_restored": False,
        }
    return None


def run_one_relogin(aid: int, batch_dir: Path, timeout_sec: int = 720) -> tuple[int, dict[str, Any]]:
    cmd = [
        str(VENV_PYTHON),
        "-B",
        str(RELOGIN_ONE_PY),
        "--account-id",
        str(aid),
        "--batch-dir",
        str(batch_dir),
        "--helper-run-py",
        str(HELPER_RUN_PY),
    ]
    env = os.environ.copy()
    env["SUB2API_RELOGIN_BATCH_DIR"] = str(batch_dir)
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
        )
    except subprocess.TimeoutExpired:
        parsed = _classify_run_state(aid, batch_dir, rc=-1, timed_out=True, timeout_sec=timeout_sec)
        if parsed is not None:
            return -1, parsed
        return -1, {
            "account_id": aid,
            "status": "failed",
            "stage": "preflight",
            "code": "runner_timeout",
            "raw_code": "",
            "reason_zh": f"单号重登超过 {timeout_sec}s 未完成（未删号，已跳过继续后续账号）",
            "record_restored": False,
        }

    parsed = _classify_run_state(aid, batch_dir, rc=proc.returncode, timed_out=False, timeout_sec=timeout_sec)
    if parsed is not None:
        return proc.returncode, parsed
    err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or [""]
    return proc.returncode, {
        "account_id": aid,
        "status": "failed",
        "stage": "runner",
        "code": f"runner_rc_{proc.returncode}",
        "raw_code": "",
        "reason_zh": re.sub(r"https?://\S+", "[URL]", err_tail[0])[:160],
        "record_restored": False,
    }


def reason_label_zh(code: str, raw_code: str = "", stage: str = "") -> str:
    c = (raw_code or code or "").lower()
    if c in BAN_CONFIRMED_CODES:
        return f"账号明确停用/封禁（{c}）"
    mapping = {
        "security_check": "403 安全/风控验证拦截（非明确封号，建议换节点或浏览器核查）",
        "invalid_password": "账号密码被拒绝",
        "incorrect_password": "账号密码被拒绝",
        "invalid_username_or_password": "账号或密码被拒绝（401）",
        "mfa_invalid_code": "TOTP 两步验证码被拒绝",
        "totp_secret_required": "缺少 2FA 密钥",
        "factor_binding_required": "TOTP 绑定 factor 缺失或不一致",
        "exit_ip_mismatch": "代理实际出口 IP 与登记不一致（节点出口漂移）",
        "exit_detection_failed": "代理不可达或出口检测超时",
        "exit_country_mismatch": "代理实际出口国家与配置不一致",
        "exit_timezone_invalid": "代理出口时区无效",
        "unsupported_exit_country": "当前指纹库不支持该出口国家",
        "ip_capacity_unknown": "同站点已有绑定代理出口占用未知",
        "ip_capacity_exceeded": "目标出口 IP 账号容量已达上限",
        "credentials_missing": "缺少本地重登密码或 TOTP 配置",
        "portal_credentials_invalid": "接码门户凭据无效或无权限",
        "portal_unconfirmed": "邮箱换绑门户结果未确认",
        "mailbox_required": "需要邮箱验证码但未配置接码地址",
        "mailbox": "邮箱取码失败或超时",
        "phone_required": "触发手机号验证，无法自动完成",
        "workspace_selection_required": "存在多个可选工作区，需人工选择",
        "workspace_not_found": "原 Business/团队工作区不在当前授权列表中（疑似席位已失效或移除）",
        "workspace_mismatch": "OAuth 返回账户与目标工作区 ID 不一致（已拦截保护）",
        "workspace_plan_mismatch": "选中工作区后上游意外返回 Free 套餐（已拦截保护）",
        "workspace_data_missing": "授权页面未返回工作区列表，需人工核查",
        "identity_mismatch": "OAuth 登录后上游账号 ID 与原记录不一致（已回滚保护）",
        "rate_limited": "上游限流（429）",
        "sentinel": "Sentinel 风控挑战失败",
        "sentinel_http": "Sentinel 请求异常（需检查代理出口）",
        "network": "认证请求网络失败",
        "busy": "账号已有活动补登任务进行中",
        "account_not_error": "复核时账号已非 error 状态（已跳过）",
        "deferred_timeout": "本轮耗时达上限，延后至下次处理",
        "runner_timeout": "单号重登超时（未删号，已跳过继续后续账号）",
        "timeout_after_delete": "单号重登超时且可能已删号，已中止批次保护记录",
        "state_parse_error": "批次状态文件解析失败，已中止批次保护记录",
        "plan_downgrade_blocked": "检测到付费账号登录后变为 Free，已拦截保护未覆盖（需人工核对工作区）",
        "existing_identity_conflict": "目标邮箱或上游身份已对应另一条本地账号（未覆盖，详见明细）",
        "active_exit_changed": "登录过程中实测出口 IP 变化（已停止写入保护）",
        "retry_exit_not_changed": "403 重试未成功切换到不同出口 IP",
        "route_retest_failed": "写入前复测当前节点不合格（未按成功提交）",
        "exit_busy_timeout": "等待同出口互斥锁超时",
        "already_banned": "账号已在封号分组中（已跳过）",
        "unknown_plan": "登录后套餐类型未知（未写入为成功）",
        "insufficient_proxy_capacity": "无符合分档容量及 1000ms OpenAI 延迟要求的可用代理",
        "batch_halted": "批次因写入异常中止，未派发该账号",
        "failure_cooldown": "近期同类失败处于冷却期，本轮暂跳过优先处理其他账号",
    }
    return mapping.get(c, f"其他失败（阶段 {stage or 'unknown'}，码 {code or 'unknown'}）")


def _extract_opencode_text(raw_stdout: str) -> str:
    chunks: list[str] = []
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if isinstance(ev, dict) and ev.get("type") == "text":
            txt = (ev.get("part") or {}).get("text")
            if isinstance(txt, str) and txt.strip():
                chunks.append(txt)
    return "\n".join(chunks).strip()


def run_opencode_analysis(summary: dict[str, Any], env_vars: dict[str, str]) -> tuple[str, str]:
    if not OPENCODE_BIN.is_file():
        return "fallback-no-opencode", format_fallback_report(summary)

    env = os.environ.copy()
    env.update(env_vars)
    env["PATH"] = f"/root/.opencode/bin:{env.get('PATH', '')}"
    env.setdefault("XDG_CACHE_HOME", "/root/.cache")
    env.setdefault("XDG_CONFIG_HOME", "/root/.config")

    prompt = (
        "请严格按照已加载的 `sub2api-account-ops` 技能与 `DAILY_REPORT_RULES.md` 规范，"
        "基于以下本轮 2 小时报错账号补登（原位更新/2并发出口互斥/403换出口重试一次/分档软上限容量）及 Free/封号分组归档执行结果 JSON，"
        "分析失败原因并输出纯文本大白话 QQ 群战报（仅陈述 JSON 中存在的事实，不编造数字或账号）：\n\n"
        + json.dumps(summary, ensure_ascii=False, indent=2)
    )

    for model in (PRIMARY_MODEL, FALLBACK_MODEL):
        tmp_data = Path(tempfile.mkdtemp(prefix="opencode-relogin-", dir="/tmp"))
        try:
            env["XDG_DATA_HOME"] = str(tmp_data)
            cmd = [str(OPENCODE_BIN), "run", "--format", "json", "--pure", "--dir", str(OPENCODE_DIR), "-m", model]
            if model == FALLBACK_MODEL:
                cmd.extend(["--variant", "minimal"])
            cmd.append(prompt)
            proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90, env=env)
            if proc.returncode == 0:
                text = _extract_opencode_text(proc.stdout)
                if text:
                    return model, text
        except Exception:
            pass
        finally:
            shutil.rmtree(tmp_data, ignore_errors=True)

    return "fallback-template", format_fallback_report(summary)


def format_fallback_report(summary: dict[str, Any]) -> str:
    counts = summary["counts"]
    qgroups = summary.get("quarantine_groups") or {}
    free_gname = str((qgroups.get("free") or {}).get("name") or DEFAULT_FREE_GROUP_NAME)
    banned_gname = str((qgroups.get("banned") or {}).get("name") or DEFAULT_BANNED_GROUP_NAME)
    lines = [
        f"[Sub2API 定时补登与分组归档战报] {summary['run_at_cst']}",
        (
            f"模式: {'预览演练(未改账号)' if summary.get('dry_run') else '自动执行'} | "
            f"报错待补登: {counts['total_targets']} 个 | Free待归档目标: {counts.get('free_targets', 0)} 个"
        ),
        (
            f"补登结果: 成功 {counts['succeeded']} | 确认封号移入「{banned_gname}」 {counts.get('moved_banned', 0)} | "
            f"失败未恢复 {counts['failed']} | 跳过/延后 {counts['skipped'] + counts['deferred']}"
        ),
        (
            f"Free归档(「{free_gname}」): 已移入并暂停 {counts.get('moved_free', 0)} | 失败/拒绝 {counts.get('free_move_failed', 0)}"
            + (f" | 演练预计移入 {counts.get('free_dry_run', 0)}" if summary.get("dry_run") else "")
        ),
    ]
    if summary["succeeded_list"]:
        items = [f"#{x['account_id']}({x['name']})" for x in summary["succeeded_list"][:10]]
        extra = f" 等共{len(summary['succeeded_list'])}个" if len(summary["succeeded_list"]) > 10 else ""
        lines.append("补登恢复成功: " + ", ".join(items) + extra)

    if summary["failed_groups"]:
        lines.append("失败原因分类汇总（保留原分组，未删号）:")
        for grp in summary["failed_groups"]:
            lines.append(f"- {grp['reason_zh']}: {grp['count']} 个")
    elif counts["total_targets"] == 0:
        lines.append("当前没有需要处理的 OpenAI OAuth 报错账号。")

    if int(counts.get("skipped_cooldown") or 0) > 0:
        lines.append(
            f"失败冷却暂跳过: {counts['skipped_cooldown']} 个（优先处理其余待补登账号，修改配置或冷却到期后自动重试）"
        )

    free_failed = summary.get("free_failed_list") or []
    if free_failed:
        lines.append(f"Free 移组失败/拒绝: {len(free_failed)} 个")

    migrated = summary.get("proxy_migrated_list") or []
    if migrated:
        lines.append(f"代理故障自动切换（含同步时区）: {len(migrated)} 次")

    id_changed = summary.get("identity_changed_list") or []
    if id_changed:
        lines.append(f"上游身份 ID 变化（原位更新并留痕）: {len(id_changed)} 个")

    r403 = summary.get("retry_403_list") or []
    if r403:
        ok_403 = sum(1 for x in r403 if x.get("status") == "succeeded")
        lines.append(f"403 换出口重试: {len(r403)} 个（成功 {ok_403} 个）")

    special_errs = summary.get("special_error_list") or []
    if special_errs:
        c_pci = sum(1 for x in special_errs if x.get("code") == "portal_credentials_invalid")
        c_eic = sum(1 for x in special_errs if x.get("code") == "existing_identity_conflict")
        lines.append(f"特殊异常待核对（非封号，含后台录入时间）: portal_credentials_invalid {c_pci} 个｜existing_identity_conflict {c_eic} 个")

    ms_checked = int(counts.get("model_sync_checked") or 0)
    ms_applied = int(counts.get("model_sync_applied") or 0)
    ms_dry = int(counts.get("model_sync_dry_run") or 0)
    ms_failed = int(counts.get("model_sync_failed") or 0)
    ms_def = int(counts.get("model_sync_deferred") or 0)
    if ms_checked > 0 or ms_def > 0:
        def_hint = f"｜超时延后 {ms_def} 个" if ms_def > 0 else ""
        if summary.get("dry_run"):
            lines.append(f"上游模型同步巡检: 共查 {ms_checked} 个带白名单活跃号｜发现漏配待同步 {ms_dry} 个｜失败 {ms_failed} 个{def_hint}")
        else:
            ms_models = summary.get("model_sync_added_models") or []
            m_hint = f"（补齐: {', '.join(ms_models[:5])}）" if ms_models else ""
            lines.append(f"上游模型同步巡检: 共查 {ms_checked} 个带白名单活跃号｜自动补齐同步 {ms_applied} 个{m_hint}｜失败 {ms_failed} 个{def_hint}")

    pc_targets = int(counts.get("proxy_cleanup_targets") or 0)
    pc_cleared = int(counts.get("proxy_cleanup_cleared") or 0)
    pc_dry = int(counts.get("proxy_cleanup_dry_run") or 0)
    pc_skip = int(counts.get("proxy_cleanup_skipped_multi_group") or 0)
    pc_fail = int(counts.get("proxy_cleanup_failed") or 0)
    if pc_targets > 0:
        if summary.get("dry_run"):
            lines.append(
                f"隔离分组代理清理(「{free_gname}」/「{banned_gname}」): "
                f"发现绑定残留代理 {pc_targets} 个｜演练预计解绑 {pc_dry} 个｜混组跳过 {pc_skip} 个"
            )
        else:
            lines.append(
                f"隔离分组代理清理(「{free_gname}」/「{banned_gname}」): "
                f"发现残留代理 {pc_targets} 个｜已解绑 {pc_cleared} 个｜混组跳过 {pc_skip} 个｜失败 {pc_fail} 个"
            )
    elif counts.get("proxy_cleanup_ran"):
        lines.append(f"隔离分组代理清理(「{free_gname}」/「{banned_gname}」): 0 个残留代理绑定")

    docs = build_attachment_docs(summary)
    if docs and not summary.get("dry_run"):
        names = "、".join(name for name, _, _ in docs)
        lines.append(f"详细明细已整理为群文件上传：{names}")
    return "\n".join(lines)


def _md_cell(value: Any, max_len: int = 44) -> str:
    text = re.sub(r"[\r\n\t]+", " ", str(value or "")).strip().replace("|", "/")
    if max_len > 3 and len(text) > max_len:
        return text[: max_len - 1] + "…"
    return text or "-"


def format_cn_datetime_tag(summary: dict[str, Any]) -> str:
    raw_at = str(summary.get("run_at_cst") or "").strip()
    dt_obj: datetime | None = None
    for fmt in ("%Y-%m-%d %H:%M:%S CST", "%Y-%m-%d %H:%M:%S"):
        try:
            dt_obj = datetime.strptime(raw_at, fmt)
            break
        except ValueError:
            pass
    if dt_obj is None:
        raw_id = str(summary.get("run_id") or "").strip()
        try:
            dt_obj = datetime.strptime(raw_id, "%Y%m%d-%H%M%S")
        except ValueError:
            dt_obj = datetime.now(TZ_SHANGHAI)
    return f"{dt_obj.month}月{dt_obj.day}号{dt_obj.hour:02d}点{dt_obj.minute:02d}分"


def format_quarantined_accounts_table(summary: dict[str, Any]) -> str:
    banned = summary.get("banned_moved_list") or []
    free_moved = summary.get("free_moved_list") or []
    if not banned and not free_moved:
        return ""

    qgroups = summary.get("quarantine_groups") or {}
    free_gname = str((qgroups.get("free") or {}).get("name") or DEFAULT_FREE_GROUP_NAME)
    banned_gname = str((qgroups.get("banned") or {}).get("name") or DEFAULT_BANNED_GROUP_NAME)
    total = len(banned) + len(free_moved)
    dt_tag = format_cn_datetime_tag(summary)
    lines = [
        f"# {dt_tag}分组归档记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        f"- 合计归档：{total} 个（确认封禁移入「{banned_gname}」 {len(banned)} 个 / Free 移入「{free_gname}」 {len(free_moved)} 个，均已暂停调度，未删号）",
        "",
        "| ID | 名称/邮箱 | 归档类型 | 目标分组 | 原状态/封禁码 | 变更ID |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in banned:
        glabel = item.get("target_group_name") or banned_gname
        if item.get("target_group_id"):
            glabel = f"#{item['target_group_id']} {glabel}"
        ref = item.get("change_id") or "-"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 48)} | 封禁归档 | "
            f"{_md_cell(glabel, 28)} | {_md_cell(item.get('ban_code'), 28)} | {_md_cell(ref, 48)} |"
        )
    for item in free_moved:
        tag = "Free归档(补登后)" if item.get("after_relogin") else "Free归档"
        glabel = item.get("target_group_name") or free_gname
        if item.get("target_group_id"):
            glabel = f"#{item['target_group_id']} {glabel}"
        ref = item.get("change_id") or "-"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 48)} | {tag} | "
            f"{_md_cell(glabel, 28)} | {_md_cell(item.get('prev_status') or 'free', 28)} | {_md_cell(ref, 48)} |"
        )
    return "\n".join(lines) + "\n"


def format_failed_accounts_table(summary: dict[str, Any]) -> str:
    groups = summary.get("failed_groups") or []
    rows: list[tuple[dict[str, Any], str, str, str]] = []
    for grp in groups:
        code = str(grp.get("code") or "unknown")
        stage = str(grp.get("stage") or "unknown")
        reason_zh = str(grp.get("reason_zh") or "")
        for acct in grp.get("accounts") or []:
            rows.append((acct, code, stage, reason_zh))
    if not rows:
        return ""

    rows.sort(key=lambda item: int(item[0].get("account_id") or 0), reverse=True)
    dt_tag = format_cn_datetime_tag(summary)
    lines = [
        f"# {dt_tag}补登失败记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        f"- 合计失败：{len(rows)} 个（均保留原分组未移走、未删号）",
        "",
        "| ID | 名称/邮箱 | 阶段 | 错误码 | 绑定代理 | 原因说明 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for acct, code, stage, reason_zh in rows:
        pid = acct.get("proxy_id")
        pname = str(acct.get("proxy_name") or "").strip()
        pstatus = str(acct.get("proxy_status") or "").strip()
        if pid is not None:
            proxy_str = f"#{pid} {pname}".strip()
            if pstatus:
                proxy_str += f"({pstatus})"
        else:
            proxy_str = "无"
        err_str = code
        if acct.get("upstream_status"):
            err_str = f"{code} ({acct['upstream_status']})"
        if acct.get("move_error"):
            err_str += f" / 移组失败:{acct['move_error']}"
        lines.append(
            f"| #{acct.get('account_id')} | {_md_cell(acct.get('name'), 44)} | {_md_cell(stage, 18)} | "
            f"{_md_cell(err_str, 34)} | {_md_cell(proxy_str, 36)} | {_md_cell(acct.get('reason_zh') or reason_zh, 48)} |"
        )
    return "\n".join(lines) + "\n"


def format_proxy_migrated_table(summary: dict[str, Any]) -> str:
    rows = summary.get("proxy_migrated_list") or []
    if not rows:
        return ""

    dt_tag = format_cn_datetime_tag(summary)
    lines = [
        f"# {dt_tag}代理切换记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        f"- 合计切换：{len(rows)} 次（均已同步 OpenAI 请求时区并记入变更账本）",
        "",
        "| ID | 名称/邮箱 | 原故障原因 | 代理切换 | 时区调整 | 切换后补登结果 | 变更ID |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in rows:
        p_switch = f"#{item.get('from_proxy_id')} -> #{item.get('to_proxy_id')} {item.get('to_proxy_name') or ''}".strip()
        tz_switch = f"{item.get('old_tz') or '-'} -> {item.get('new_tz') or '-'}"
        res_txt = str(item.get("relogin_status") or "-")
        if item.get("relogin_code"):
            res_txt += f" ({item['relogin_code']})"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 60)} | "
            f"{_md_cell(item.get('reason_code'), 32)} | {_md_cell(p_switch, 60)} | "
            f"{_md_cell(tz_switch, 60)} | {_md_cell(res_txt, 32)} | {_md_cell(item.get('change_id'), 48)} |"
        )
    return "\n".join(lines) + "\n"


def format_model_sync_table(summary: dict[str, Any]) -> str:
    applied = summary.get("model_sync_applied_list") or []
    failed = summary.get("model_sync_failed_list") or []
    dry_list = summary.get("model_sync_dry_run_list") or []
    rows = applied + dry_list + failed
    if not rows:
        return ""

    dt_tag = format_cn_datetime_tag(summary)
    counts = summary.get("counts") or {}
    lines = [
        f"# {dt_tag}上游模型同步记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        f"- 巡检统计：共检查 {counts.get('model_sync_checked', 0)} 个带白名单活跃 OpenAI OAuth 账号，自动同步 {len(applied)} 个，演练待同步 {len(dry_list)} 个，失败 {len(failed)} 个",
        "",
        "| ID | 名称/邮箱 | 结果 | 漏配/补齐模型 | 备注/变更ID |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in rows:
        st = str(item.get("status") or "-")
        st_zh = {
            "synced": "已自动同步",
            "dry_run_would_sync": "演练待同步",
            "sync_failed": "同步失败",
        }.get(st, st)
        missing_str = ", ".join(item.get("missing_models") or []) or "-"
        note = item.get("change_id") or item.get("error") or "-"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 48)} | "
            f"{_md_cell(st_zh, 16)} | {_md_cell(missing_str, 56)} | {_md_cell(note, 48)} |"
        )
    return "\n".join(lines) + "\n"


def format_proxy_cleanup_table(summary: dict[str, Any]) -> str:
    rows = (
        (summary.get("proxy_cleanup_cleared_list") or [])
        + (summary.get("proxy_cleanup_dry_run_list") or [])
        + (summary.get("proxy_cleanup_skipped_list") or [])
        + (summary.get("proxy_cleanup_failed_list") or [])
    )
    if not rows:
        return ""

    dt_tag = format_cn_datetime_tag(summary)
    counts = summary.get("counts") or {}
    qgroups = summary.get("quarantine_groups") or {}
    free_gname = str((qgroups.get("free") or {}).get("name") or DEFAULT_FREE_GROUP_NAME)
    banned_gname = str((qgroups.get("banned") or {}).get("name") or DEFAULT_BANNED_GROUP_NAME)
    lines = [
        f"# {dt_tag}隔离分组代理清理记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        (
            f"- 清理统计：范围「{free_gname}」/「{banned_gname}」，发现残留代理 {counts.get('proxy_cleanup_targets', 0)} 个，"
            f"已解绑 {counts.get('proxy_cleanup_cleared', 0)} 个，演练预计解绑 {counts.get('proxy_cleanup_dry_run', 0)} 个，"
            f"混组跳过 {counts.get('proxy_cleanup_skipped_multi_group', 0)} 个，失败 {counts.get('proxy_cleanup_failed', 0)} 个"
        ),
        "",
        "| ID | 名称/邮箱 | 所属分组 | 原代理 | 处理结果 | 备注/变更ID |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in rows:
        st = str(item.get("status") or "-")
        st_zh = {
            "cleared": "已解绑代理",
            "dry_run_would_clear": "演练预计解绑",
            "skipped_multi_group": "跳过(含非隔离分组)",
            "cleanup_failed": "清理失败",
            "deferred_timeout": "超时延后",
        }.get(st, st)
        pid = item.get("prev_proxy_id")
        p_txt = f"#{pid} {item.get('proxy_name') or ''}".strip() if pid is not None else "-"
        g_txt = ", ".join(item.get("group_names") or []) or ",".join(str(x) for x in (item.get("group_ids") or []))
        note = item.get("change_id") or item.get("error") or "-"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 48)} | "
            f"{_md_cell(g_txt, 32)} | {_md_cell(p_txt, 40)} | {_md_cell(st_zh, 20)} | {_md_cell(note, 48)} |"
        )
    return "\n".join(lines) + "\n"


def format_special_errors_table(summary: dict[str, Any]) -> str:
    rows = summary.get("special_error_list") or []
    if not rows:
        return ""
    dt_tag = format_cn_datetime_tag(summary)
    lines = [
        f"# {dt_tag}特殊异常待核对记录",
        "",
        f"- 检查时间：{summary.get('run_at_cst', '')}",
        "- 说明：以下 `portal_credentials_invalid`（接码门户凭据被拒）与 `existing_identity_conflict`（邮箱/上游身份撞库）均**不是**封号；所列时间为**后台录入时间（`accounts.created_at`，非 OpenAI 注册时间）**。本表不含密码/2FA/接码URL，私密资料仅保存在服务器受限文件。",
        "",
        "| ID | 名称 | 清单邮箱 | 实际登录邮箱 | 后台录入时间(CST) | 错误码 | 阶段 | 冲突账号 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in rows:
        conflicts = item.get("conflict_accounts") or []
        c_txt = "；".join(
            f"#{c.get('account_id')} {c.get('name') or ''}({c.get('email') or ''})".strip()
            for c in conflicts[:4]
        ) or "-"
        if len(conflicts) > 4:
            c_txt += f" 等共{len(conflicts)}条"
        lines.append(
            f"| #{item.get('account_id')} | {_md_cell(item.get('name'), 32)} | "
            f"{_md_cell(item.get('listed_email'), 36)} | {_md_cell(item.get('login_email'), 36)} | "
            f"{_md_cell(item.get('created_at_cst'), 24)} | {_md_cell(item.get('code'), 30)} | "
            f"{_md_cell(item.get('stage'), 18)} | {_md_cell(c_txt, 56)} |"
        )
    return "\n".join(lines) + "\n"


def format_identity_and_403_table(summary: dict[str, Any]) -> str:
    id_rows = summary.get("identity_changed_list") or []
    r403_rows = summary.get("retry_403_list") or []
    if not id_rows and not r403_rows:
        return ""
    dt_tag = format_cn_datetime_tag(summary)
    lines = [f"# {dt_tag}身份变更与403重试记录", "", f"- 检查时间：{summary.get('run_at_cst', '')}"]
    if id_rows:
        lines.extend([
            "",
            f"## 上游身份 ID 变更（共 {len(id_rows)} 个，已按邮箱校验原位更新）",
            "",
            "| ID | 名称 | 邮箱 | 旧 account_id | 新 account_id | 旧 user_id | 新 user_id | 套餐 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for x in id_rows:
            lines.append(
                f"| #{x.get('account_id')} | {_md_cell(x.get('name'), 28)} | {_md_cell(x.get('email'), 32)} | "
                f"{_md_cell(x.get('old_chatgpt_account_id'), 28)} | {_md_cell(x.get('new_chatgpt_account_id'), 28)} | "
                f"{_md_cell(x.get('old_chatgpt_user_id'), 28)} | {_md_cell(x.get('new_chatgpt_user_id'), 28)} | "
                f"{_md_cell(x.get('plan_type'), 14)} |"
            )
    if r403_rows:
        lines.extend([
            "",
            f"## HTTP 403 换不同出口 IP 重试（共 {len(r403_rows)} 个）",
            "",
            "| ID | 名称 | 原代理(出口) | 重试代理(出口) | 最终结果 | 最终错误码 |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for x in r403_rows:
            old_p = f"#{x.get('first_403_proxy_id')}({x.get('first_403_exit_ip') or '-'})"
            new_p = f"#{x.get('proxy_id')}({x.get('exit_ip') or '-'})"
            lines.append(
                f"| #{x.get('account_id')} | {_md_cell(x.get('name'), 28)} | {_md_cell(old_p, 30)} | "
                f"{_md_cell(new_p, 30)} | {_md_cell(x.get('status'), 16)} | {_md_cell(x.get('code') or '-', 24)} |"
            )
    return "\n".join(lines) + "\n"


def build_attachment_docs(summary: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return list of (upload_filename, local_basename, markdown_content) for non-empty tables."""
    dt_tag = format_cn_datetime_tag(summary)
    docs: list[tuple[str, str, str]] = []
    quarantined_doc = format_quarantined_accounts_table(summary)
    if quarantined_doc:
        docs.append((f"{dt_tag}分组归档记录.md", "quarantined", quarantined_doc))
    failed_doc = format_failed_accounts_table(summary)
    if failed_doc:
        docs.append((f"{dt_tag}补登失败记录.md", "failed", failed_doc))
    special_doc = format_special_errors_table(summary)
    if special_doc:
        docs.append((f"{dt_tag}特殊异常待核对记录.md", "special_errors", special_doc))
    id_403_doc = format_identity_and_403_table(summary)
    if id_403_doc:
        docs.append((f"{dt_tag}身份变更与403重试记录.md", "identity_and_403", id_403_doc))
    migrated_doc = format_proxy_migrated_table(summary)
    if migrated_doc:
        docs.append((f"{dt_tag}代理切换记录.md", "migrated", migrated_doc))
    model_sync_doc = format_model_sync_table(summary)
    if model_sync_doc:
        docs.append((f"{dt_tag}模型同步记录.md", "model_sync", model_sync_doc))
    proxy_cleanup_doc = format_proxy_cleanup_table(summary)
    if proxy_cleanup_doc:
        docs.append((f"{dt_tag}隔离分组代理清理记录.md", "proxy_cleanup", proxy_cleanup_doc))
    return docs


def send_qq_group(env_vars: dict[str, str], message: str, *, retries: int = 3) -> None:
    last_detail = ""
    for attempt in range(max(1, retries)):
        ok, detail = _send_qq_group(message, env_vars=env_vars)
        if ok:
            return
        last_detail = detail
        if attempt + 1 < retries:
            time.sleep(3 * (attempt + 1))
    raise RuntimeError(last_detail)


def _upload_qq_file_with_retry(fname: str, content: str, env_vars: dict[str, str], retries: int = 2) -> tuple[bool, str]:
    last_detail = ""
    for attempt in range(max(1, retries)):
        ok, detail = upload_qq_group_file(fname, content, env_vars=env_vars)
        if ok:
            return True, detail
        last_detail = detail
        if attempt + 1 < retries:
            time.sleep(3 * (attempt + 1))
    return False, last_detail


def build_summary(
    run_id: str,
    run_at_cst: str,
    dry_run: bool,
    targets: list[dict[str, Any]],
    outcomes: list[dict[str, Any]],
    halted_reason: str = "",
    free_outcomes: list[dict[str, Any]] | None = None,
    proxy_migrations: list[dict[str, Any]] | None = None,
    quarantine_groups: dict[str, dict[str, Any]] | None = None,
    model_sync_outcomes: list[dict[str, Any]] | None = None,
    proxy_cleanup_outcomes: list[dict[str, Any]] | None = None,
    proxy_cleanup_ran: bool = False,
    special_error_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    succeeded_list = []
    banned_moved_list = []
    skipped_list = []
    deferred_list = []
    identity_changed_list = []
    retry_403_list = []
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for row in outcomes:
        if int(row.get("extra_403_attempts") or 0) > 0:
            retry_403_list.append({
                "account_id": row["account_id"],
                "name": row["name"],
                "first_403_proxy_id": row.get("first_403_proxy_id"),
                "first_403_exit_ip": row.get("first_403_exit_ip") or "",
                "proxy_id": row.get("proxy_id"),
                "exit_ip": row.get("exit_ip") or "",
                "status": row.get("status"),
                "code": row.get("raw_code") or row.get("code") or "",
            })
        if row.get("identity_changed") and row.get("status") == "succeeded":
            identity_changed_list.append({
                "account_id": row["account_id"],
                "name": row["name"],
                "email": row.get("email") or "",
                "old_chatgpt_account_id": row.get("old_chatgpt_account_id") or "",
                "new_chatgpt_account_id": row.get("new_chatgpt_account_id") or "",
                "old_chatgpt_user_id": row.get("old_chatgpt_user_id") or "",
                "new_chatgpt_user_id": row.get("new_chatgpt_user_id") or "",
                "plan_type": row.get("plan_type") or "",
            })
        st = row["status"]
        if st == "succeeded":
            succeeded_list.append({"account_id": row["account_id"], "name": row["name"]})
        elif st == "moved_banned":
            banned_moved_list.append({
                "account_id": row["account_id"],
                "name": row["name"],
                "ban_code": row["raw_code"] or row["code"],
                "target_group_id": row.get("target_group_id"),
                "target_group_name": row.get("target_group_name") or DEFAULT_BANNED_GROUP_NAME,
                "prev_group_ids": row.get("prev_group_ids") or [],
                "change_id": row.get("change_id") or "",
            })
        elif st == "skipped":
            skipped_list.append({
                "account_id": row["account_id"],
                "name": row["name"],
                "code": row["code"],
                "raw_code": row.get("raw_code") or "",
                "cooldown_until_cst": row.get("cooldown_until_cst") or "",
            })
        elif st == "deferred_timeout":
            deferred_list.append({"account_id": row["account_id"], "name": row["name"]})
        else:
            key = (row.get("raw_code") or row.get("code") or "unknown", row.get("stage") or "unknown")
            grouped[key].append({
                "account_id": row["account_id"],
                "name": row["name"],
                "proxy_id": row.get("proxy_id"),
                "proxy_name": row.get("proxy_name") or "",
                "proxy_status": row.get("proxy_status") or "",
                "upstream_status": row.get("upstream_status"),
                "reason_zh": row.get("reason_zh") or reason_label_zh(key[0], key[0], key[1]),
                "move_error": row.get("move_error", ""),
            })

    failed_groups = []
    for (code_key, stage_key), accts in sorted(grouped.items(), key=lambda x: (-len(x[1]), x[0])):
        failed_groups.append({
            "code": code_key,
            "stage": stage_key,
            "reason_zh": reason_label_zh(code_key, code_key, stage_key),
            "count": len(accts),
            "accounts": accts,
        })

    free_moved_list = []
    free_failed_list = []
    free_dry_run_list = []
    for frow in free_outcomes or []:
        fst = frow.get("status")
        if fst == "moved_free":
            free_moved_list.append({
                "account_id": frow["account_id"],
                "name": frow["name"],
                "prev_status": frow.get("prev_status") or "",
                "plan_type": frow.get("plan_type") or "free",
                "after_relogin": bool(frow.get("after_relogin")),
                "target_group_id": frow.get("target_group_id"),
                "target_group_name": frow.get("target_group_name") or DEFAULT_FREE_GROUP_NAME,
                "prev_group_ids": frow.get("prev_group_ids") or [],
                "change_id": frow.get("change_id") or "",
            })
        elif fst == "dry_run_would_move_free":
            free_dry_run_list.append({
                "account_id": frow["account_id"],
                "name": frow["name"],
                "prev_status": frow.get("prev_status") or "",
                "schedulable": bool(frow.get("schedulable")),
                "plan_type": frow.get("plan_type") or "free",
            })
        else:
            free_failed_list.append({
                "account_id": frow["account_id"],
                "name": frow["name"],
                "prev_status": frow.get("prev_status") or "",
                "plan_type": frow.get("plan_type") or "free",
                "after_relogin": bool(frow.get("after_relogin")),
                "error": frow.get("error") or "unknown",
            })

    qgroups = quarantine_groups or {
        "free": {"id": None, "name": DEFAULT_FREE_GROUP_NAME},
        "banned": {"id": None, "name": DEFAULT_BANNED_GROUP_NAME},
    }

    model_sync_rows = model_sync_outcomes or []
    ms_applied_list = [r for r in model_sync_rows if r.get("status") == "synced"]
    ms_dry_list = [r for r in model_sync_rows if r.get("status") == "dry_run_would_sync"]
    ms_failed_list = [r for r in model_sync_rows if r.get("status") == "sync_failed"]
    ms_deferred_list = [r for r in model_sync_rows if r.get("status") == "deferred_timeout"]
    ms_added_models = sorted({m for r in (ms_applied_list + ms_dry_list) for m in (r.get("missing_models") or [])})

    pc_rows = proxy_cleanup_outcomes or []
    pc_cleared_list = [r for r in pc_rows if r.get("status") == "cleared"]
    pc_dry_list = [r for r in pc_rows if r.get("status") == "dry_run_would_clear"]
    pc_skipped_list = [r for r in pc_rows if r.get("status") == "skipped_multi_group"]
    pc_failed_list = [r for r in pc_rows if r.get("status") in ("cleanup_failed", "deferred_timeout")]

    special_error_list = [
        {
            "account_id": r.get("account_id"),
            "name": r.get("name") or "",
            "listed_email": r.get("listed_email") or "",
            "login_email": r.get("login_email") or "",
            "created_at_cst": r.get("created_at_cst") or "",
            "code": r.get("code") or "",
            "stage": r.get("stage") or "",
            "material_source": r.get("material_source") or "",
            "conflict_accounts": r.get("conflict_accounts") or [],
        }
        for r in (special_error_records or [])
    ]

    return {
        "run_id": run_id,
        "run_at_cst": run_at_cst,
        "dry_run": dry_run,
        "halted_reason": halted_reason,
        "skill_source": "haidixiaofendui/skills (sub2api-account-ops)",
        "quarantine_groups": qgroups,
        "counts": {
            "total_targets": len(targets),
            "succeeded": len(succeeded_list),
            "moved_banned": len(banned_moved_list),
            "failed": sum(len(v) for v in grouped.values()),
            "skipped": len(skipped_list),
            "skipped_cooldown": sum(1 for x in skipped_list if x.get("code") == "failure_cooldown"),
            "preflight_missing_credentials": sum(
                1 for row in outcomes if row.get("preflight_skipped_worker") and row.get("code") == "credentials_missing"
            ),
            "deferred": len(deferred_list),
            "free_targets": len(free_outcomes or []),
            "moved_free": len(free_moved_list),
            "free_move_failed": len(free_failed_list),
            "free_dry_run": len(free_dry_run_list),
            "proxy_migrated": len(proxy_migrations or []),
            "identity_changed": len(identity_changed_list),
            "retry_403": len(retry_403_list),
            "special_errors": len(special_error_list),
            "model_sync_checked": len(model_sync_rows) - len(ms_deferred_list),
            "model_sync_applied": len(ms_applied_list),
            "model_sync_dry_run": len(ms_dry_list),
            "model_sync_failed": len(ms_failed_list),
            "model_sync_deferred": len(ms_deferred_list),
            "proxy_cleanup_ran": bool(proxy_cleanup_ran or pc_rows),
            "proxy_cleanup_targets": len([r for r in pc_rows if r.get("status") != "already_cleared"]),
            "proxy_cleanup_cleared": len(pc_cleared_list),
            "proxy_cleanup_dry_run": len(pc_dry_list),
            "proxy_cleanup_skipped_multi_group": len(pc_skipped_list),
            "proxy_cleanup_failed": len(pc_failed_list),
        },
        "succeeded_list": succeeded_list,
        "banned_moved_list": banned_moved_list,
        "skipped_list": skipped_list,
        "deferred_list": deferred_list,
        "failed_groups": failed_groups,
        "identity_changed_list": identity_changed_list,
        "retry_403_list": retry_403_list,
        "special_error_list": special_error_list,
        "free_moved_list": free_moved_list,
        "free_failed_list": free_failed_list,
        "free_dry_run_list": free_dry_run_list,
        "proxy_migrated_list": proxy_migrations or [],
        "model_sync_added_models": ms_added_models,
        "model_sync_applied_list": ms_applied_list,
        "model_sync_dry_run_list": ms_dry_list,
        "model_sync_failed_list": ms_failed_list,
        "proxy_cleanup_cleared_list": pc_cleared_list,
        "proxy_cleanup_dry_run_list": pc_dry_list,
        "proxy_cleanup_skipped_list": pc_skipped_list,
        "proxy_cleanup_failed_list": pc_failed_list,
    }


def resolve_run_deadline(
    cli_max_minutes: int | None,
    cfg: dict[str, Any] | None = None,
    *,
    now_mono: float | None = None,
) -> float | None:
    """Resolve monotonic soft deadline for a relogin run. <= 0 means run the full queue to completion."""
    base = time.monotonic() if now_mono is None else float(now_mono)
    if cli_max_minutes is not None:
        return None if int(cli_max_minutes) <= 0 else (base + int(cli_max_minutes) * 60.0)
    raw_sec = (cfg or {}).get("max_runtime_seconds", 0)
    try:
        max_sec = int(raw_sec)
    except (TypeError, ValueError):
        max_sec = 0
    return None if max_sec <= 0 else (base + float(max_sec))


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Rolling 2-hour Sub2API OpenAI OAuth relogin & group-quarantine runner.")
    parser.add_argument("--dry-run", action="store_true", help="Plan and test AI analysis only; do not relogin or move accounts.")
    parser.add_argument("--no-send", action="store_true", help="Do not send QQ message; print report to stdout.")
    parser.add_argument("--max-minutes", type=int, default=None, help="Optional soft runtime budget in minutes (0 = finish full queue; omitted uses config max_runtime_seconds).")
    parser.add_argument("--limit", type=int, default=0, help="Optional max accounts to process (0 = all).")
    parser.add_argument("--free-only", action="store_true", help="Only scan/move free accounts and report; skip error relogin.")
    parser.add_argument("--model-sync-only", action="store_true", help="Only check/sync upstream models for active OpenAI OAuth accounts and report.")
    parser.add_argument("--cleanup-proxies-only", action="store_true", help="Only unbind lingering proxies on accounts inside free/banned quarantine groups and report.")
    parser.add_argument("--force-send", action="store_true", help="Send QQ report even when all queues and actions are idle.")
    parser.add_argument("--ignore-cooldown", action="store_true", help="Ignore persisted per-account failure cooldowns for this run.")
    parser.add_argument("--vip-queue-only", action="store_true", help="Drain Business VIP 401 priority queue only (fast-lane instant relogin).")
    parser.add_argument("--account-ids", default="", help="Comma-separated specific error account IDs to relogin in targeted fast-lane mode.")
    parser.add_argument("--upload-files-from", default="", help="Generate and upload .md detail files from an existing summary JSON without relogin/group move.")
    args = parser.parse_args()

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(LOG_DIR, 0o700)

    lock_f = LOCK_PATH.open("w")
    if fcntl is not None:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Skipped: another daily-relogin run is already active.", flush=True)
            return 0

    now_cst = datetime.now(TZ_SHANGHAI)
    run_id = now_cst.strftime("%Y%m%d-%H%M%S")
    run_at_cst = now_cst.strftime("%Y-%m-%d %H:%M:%S CST")

    env_vars = load_ops_env() or load_env_file(ENV_PATH)

    if args.upload_files_from:
        src_summary = json.loads(Path(args.upload_files_from).read_text(encoding="utf-8"))
        docs = build_attachment_docs(src_summary)
        for fname, kind, content in docs:
            rid = str(src_summary.get("run_id") or "latest")
            p = LOG_DIR / f"{kind}-{rid}.md"
            p.write_text(content, encoding="utf-8")
            p.chmod(0o600)
            latest_p = LOG_DIR / f"latest-{kind}.md"
            latest_p.write_text(content, encoding="utf-8")
            latest_p.chmod(0o600)
            if args.no_send or args.dry_run:
                print(f"[DRY_RUN/NO_SEND] would_upload={fname} path={p} bytes={len(content.encode('utf-8'))}")
            else:
                ok, detail = upload_qq_group_file(fname, content, env_vars=env_vars)
                if not ok:
                    raise RuntimeError(f"upload_qq_group_file({fname}) failed: {detail}")
                print(f"uploaded={fname} detail={detail}", flush=True)
                time.sleep(1.0)
        return 0

    pg_env = docker_env("postgres15")
    cfg = load_daily_relogin_config()
    deadline = resolve_run_deadline(args.max_minutes, cfg)
    quarantine_groups = resolve_quarantine_groups(pg_env, cfg)
    free_group = quarantine_groups["free"]
    banned_group = quarantine_groups["banned"]

    explicit_ids = [int(tok.strip()) for tok in str(args.account_ids or "").split(",") if tok.strip().isdigit()]
    if args.vip_queue_only or explicit_ids:
        sticky_cd_h = int(cfg.get("sticky_failure_cooldown_hours", 24))
        mailbox_cd_h = int(cfg.get("mailbox_failure_cooldown_hours", 12))
        transient_cd_h = int(cfg.get("transient_repeat_cooldown_hours", 4))
        if args.vip_queue_only:
            popped_entries = pop_vip_relogin_items(queue_path=DEFAULT_VIP_QUEUE_PATH, max_items=20)
            req_ids = sorted({int(it["account_id"]) for it in popped_entries if it.get("account_id") is not None})
        else:
            req_ids = sorted(set(explicit_ids))
            remove_vip_relogin_ids(req_ids, queue_path=DEFAULT_VIP_QUEUE_PATH)

        if not req_ids:
            print(f"[{run_at_cst}] vip_queue_empty", flush=True)
            return 0

        vip_targets = fetch_error_openai_oauth_accounts_by_ids(
            pg_env,
            req_ids,
            excluded_group_ids=(free_group["id"], banned_group["id"]),
        )
        if not vip_targets:
            print(f"[{run_at_cst}] vip_targets_already_recovered req_ids={req_ids}", flush=True)
            return 0

        mailboxes = load_relogin_mailboxes()
        run_vip_targets, vip_missing = partition_missing_credentials(vip_targets, mailboxes=mailboxes)
        vip_outcomes: list[dict[str, Any]] = list(vip_missing)
        if args.dry_run:
            print(json.dumps({
                "mode": "vip_fast_lane_dry_run",
                "req_ids": req_ids,
                "runnable_ids": [t["id"] for t in run_vip_targets],
                "missing_cred_ids": [m["account_id"] for m in vip_missing],
            }, ensure_ascii=False))
            return 0

        if run_vip_targets:
            run_work_dir = WORK_ROOT / f"vip-{run_id}"
            run_work_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(run_work_dir, 0o700)
            cap_tiers = load_watchdog_capacity_tiers()
            vip_deadline = time.monotonic() + 600 if deadline is None else min(deadline, time.monotonic() + 600)
            batch_res = run_relogin_batch(
                run_vip_targets,
                batch_dir=run_work_dir,
                free_group_id=int(free_group["id"]),
                banned_group_id=int(banned_group["id"]),
                paid_group_id=15,
                max_concurrency=min(2, max(1, len(run_vip_targets))),
                extra_403_attempts=int(cfg.get("extra_403_attempts", 1)),
                allow_upstream_id_change=bool(cfg.get("allow_upstream_id_change", True)),
                capacity_tiers=cap_tiers,
                deadline=vip_deadline,
            )
            admin_client = load_admin_client()
            for res in batch_res.get("outcomes") or []:
                aid = int(res["account_id"])
                st = str(res.get("status") or "failed")
                code = str(res.get("code") or "")
                raw_code = str(res.get("raw_code") or "")
                tname = str(res.get("name") or "")
                if st == "failed" and is_confirmed_ban(code, raw_code):
                    moved_ok, before_state, move_msg = move_banned_account(
                        admin_client,
                        aid,
                        banned_group["id"],
                        banned_group["name"],
                    )
                    try:
                        admin_client.request(
                            "PATCH",
                            f"/api/v1/admin/account-ops/token-guard-v2/accounts/{aid}/switches",
                            {"enabled": False, "auto_relogin_enabled": False},
                        )
                    except Exception:
                        pass
                    if moved_ok and before_state is not None:
                        try:
                            record_change(
                                actor="daily_relogin_vip",
                                action="banned_quarantine",
                                summary_zh=f"VIP 自动补登确认封禁({raw_code or code})：账号 #{aid} ({tname}) 移入「{banned_group['name']}」、解绑代理并暂停调度",
                                items=[{
                                    "account_id": aid,
                                    "name": tname,
                                    "ban_code": raw_code or code,
                                    "prev_group_ids": before_state["prev_group_ids"],
                                    "prev_proxy_id": before_state.get("prev_proxy_id"),
                                    "target_group_id": banned_group["id"],
                                    "target_group_name": banned_group["name"],
                                }],
                                backup_data={"before_accounts": [before_state]},
                            )
                        except Exception:
                            pass
                        vip_outcomes.append({
                            "account_id": aid,
                            "name": tname,
                            "status": "moved_banned",
                            "stage": res.get("stage", ""),
                            "code": code,
                            "raw_code": raw_code,
                            "target_group_id": banned_group["id"],
                            "target_group_name": banned_group["name"],
                        })
                        continue
                    res["move_error"] = move_msg
                out_row = dict(res)
                out_row["reason_zh"] = res.get("reason_zh") or reason_label_zh(code, raw_code, str(res.get("stage", "")))
                vip_outcomes.append(out_row)

            # Sync upstream models for any newly recovered VIP accounts that carry an explicit model_mapping
            succ_ids = {int(r["account_id"]) for r in vip_outcomes if r.get("status") == "succeeded" and r.get("classification") != "free"}
            if succ_ids and cfg.get("model_sync_enabled", True):
                try:
                    ms_all = fetch_active_openai_oauth_model_mapping_accounts(
                        pg_env,
                        excluded_group_ids=(free_group["id"], banned_group["id"]),
                    )
                    ms_vip = [m for m in ms_all if int(m["id"]) in succ_ids]
                    if ms_vip:
                        check_and_sync_upstream_models(
                            ms_vip,
                            admin_client,
                            dry_run=False,
                            apply_sync=bool(cfg.get("model_sync_apply", True)),
                            deadline=time.monotonic() + 120,
                        )
                except Exception:
                    pass

        # Merge VIP outcomes into shared relogin-queue-state.json WITHOUT pruning other accounts
        try:
            qstate_cur = load_queue_state(
                QUEUE_STATE_PATH,
                fallback_summary_path=LOG_DIR / "latest-summary.json",
                sticky_cooldown_hours=sticky_cd_h,
                mailbox_cooldown_hours=mailbox_cd_h,
                transient_repeat_cooldown_hours=transient_cd_h,
            )
            qstate_next = update_queue_state_after_run(
                qstate_cur,
                vip_outcomes,
                now_ts=time.time(),
                sticky_cooldown_hours=sticky_cd_h,
                mailbox_cooldown_hours=mailbox_cd_h,
                transient_repeat_cooldown_hours=transient_cd_h,
                active_error_ids=None,
            )
            private_write_json(QUEUE_STATE_PATH, qstate_next)
        except Exception:
            pass

        vip_summary_path = LOG_DIR / f"vip-relogin-{run_id}.json"
        private_write_json(vip_summary_path, {
            "run_id": run_id,
            "run_at_cst": run_at_cst,
            "req_ids": req_ids,
            "outcomes": vip_outcomes,
        })

        notify_outcomes = [r for r in vip_outcomes if not (r.get("status") == "skipped" and r.get("code") == "account_not_error")]
        if notify_outcomes:
            msg = format_vip_relogin_result_message(notify_outcomes, preempted=False, ts_cst=run_at_cst)
            if args.no_send:
                print(msg)
            else:
                send_qq_group(env_vars, msg, retries=3)
        print(f"[{run_at_cst}] vip_fast_lane_done req_ids={req_ids} outcomes={[(r['account_id'], r.get('status'), r.get('code')) for r in vip_outcomes]}", flush=True)
        return 0

    if args.model_sync_only or args.cleanup_proxies_only:
        free_targets = []
        free_target_ids = set()
        targets = []
    else:
        free_targets = fetch_free_openai_oauth_accounts(
            pg_env,
            free_group_id=free_group["id"],
            banned_group_id=banned_group["id"],
        )
        if args.limit > 0:
            free_targets = free_targets[: args.limit]
        free_target_ids = {int(t["id"]) for t in free_targets}

        if args.free_only:
            targets = []
        else:
            all_error_targets = fetch_error_openai_oauth_accounts(
                pg_env,
                excluded_group_ids=(free_group["id"], banned_group["id"]),
            )
            targets = [t for t in all_error_targets if int(t["id"]) not in free_target_ids]
            if args.limit > 0:
                targets = targets[: args.limit]

    outcomes: list[dict[str, Any]] = []
    free_outcomes: list[dict[str, Any]] = []
    proxy_migrations: list[dict[str, Any]] = []
    model_sync_outcomes: list[dict[str, Any]] = []
    proxy_cleanup_outcomes: list[dict[str, Any]] = []
    special_error_records: list[dict[str, Any]] = []
    proxy_cleanup_ran = False
    halted_reason = ""

    def _handle_free_batch(batch: list[dict[str, Any]], admin_client: Any, *, after_relogin: bool) -> None:
        for ft in batch:
            faid = int(ft["id"])
            moved_ok, before_state, move_msg = move_free_account(
                admin_client,
                faid,
                free_group["id"],
                free_group["name"],
            )
            if moved_ok and before_state is not None:
                change_id = ""
                try:
                    ledger_res = record_change(
                        actor="daily_relogin",
                        action="free_quarantine",
                        summary_zh=f"账号 #{faid} ({ft['name']}) 已是 free({ft.get('status')}) 移入分组「{free_group['name']}」、解绑代理并暂停调度",
                        items=[{
                            "account_id": faid,
                            "name": ft["name"],
                            "plan_type": ft.get("plan_type") or "free",
                            "prev_status": ft.get("status") or "",
                            "after_relogin": after_relogin,
                            "prev_group_ids": before_state["prev_group_ids"],
                            "prev_proxy_id": before_state.get("prev_proxy_id"),
                            "prev_schedulable": before_state["prev_schedulable"],
                            "target_group_id": free_group["id"],
                            "target_group_name": free_group["name"],
                        }],
                        backup_data={"before_accounts": [before_state]},
                    )
                    change_id = str(ledger_res.get("change_id") or "")
                except Exception:
                    pass
                free_outcomes.append({
                    "account_id": faid,
                    "name": ft["name"],
                    "status": "moved_free",
                    "prev_status": ft.get("status") or "",
                    "plan_type": ft.get("plan_type") or "free",
                    "after_relogin": after_relogin,
                    "target_group_id": free_group["id"],
                    "target_group_name": free_group["name"],
                    "prev_group_ids": before_state["prev_group_ids"],
                    "change_id": change_id,
                })
            else:
                free_outcomes.append({
                    "account_id": faid,
                    "name": ft["name"],
                    "status": "free_move_failed",
                    "prev_status": ft.get("status") or "",
                    "plan_type": ft.get("plan_type") or "free",
                    "after_relogin": after_relogin,
                    "error": move_msg,
                })

    sticky_cd_h = int(cfg.get("sticky_failure_cooldown_hours", 24))
    mailbox_cd_h = int(cfg.get("mailbox_failure_cooldown_hours", 12))
    transient_cd_h = int(cfg.get("transient_repeat_cooldown_hours", 4))
    queue_state = load_queue_state(
        QUEUE_STATE_PATH,
        fallback_summary_path=LOG_DIR / "latest-summary.json",
        sticky_cooldown_hours=sticky_cd_h,
        mailbox_cooldown_hours=mailbox_cd_h,
        transient_repeat_cooldown_hours=transient_cd_h,
    )
    now_ts = time.time()

    if args.dry_run:
        for ft in free_targets:
            free_outcomes.append({
                "account_id": int(ft["id"]),
                "name": ft["name"],
                "status": "dry_run_would_move_free",
                "prev_status": ft.get("status") or "",
                "schedulable": bool(ft.get("schedulable")),
                "plan_type": ft.get("plan_type") or "free",
            })
        mailboxes = load_relogin_mailboxes()
        if cfg.get("preflight_skip_missing_credentials", True):
            cred_targets, missing_outcomes = partition_missing_credentials(targets, mailboxes=mailboxes)
            outcomes.extend(missing_outcomes)
        else:
            cred_targets = list(targets)
        ordered_targets, cooldown_skipped = plan_relogin_queue(
            cred_targets,
            queue_state,
            now_ts=now_ts,
            ignore_cooldown=args.ignore_cooldown,
        )
        outcomes.extend(cooldown_skipped)
        for t in ordered_targets:
            has_cred = target_has_relogin_credentials(t, mailboxes=mailboxes)
            code = "dry_run_would_relogin" if has_cred else "credentials_missing"
            outcomes.append({
                "account_id": t["id"],
                "name": t["name"],
                "status": "skipped" if code == "dry_run_would_relogin" else "failed",
                "stage": "dry_run",
                "code": code,
                "raw_code": "",
                "upstream_status": None,
                "proxy_id": t.get("proxy_id"),
                "proxy_name": t.get("proxy_name") or "",
                "proxy_status": t.get("proxy_status") or "",
                "reason_zh": "演练模式：将按 v2_inplace（2并发/出口互斥/原位更新/403重试1次/分档软上限容量）执行补登" if code == "dry_run_would_relogin" else reason_label_zh(code),
            })
        if cfg.get("model_sync_enabled", True) and not args.free_only and not args.cleanup_proxies_only:
            ms_accts = fetch_active_openai_oauth_model_mapping_accounts(
                pg_env,
                excluded_group_ids=(free_group["id"], banned_group["id"]),
            )
            if args.limit > 0:
                ms_accts = ms_accts[: args.limit]
            if ms_accts:
                admin_client = load_admin_client()
                model_sync_outcomes = check_and_sync_upstream_models(
                    ms_accts,
                    admin_client,
                    dry_run=True,
                    apply_sync=bool(cfg.get("model_sync_apply", True)),
                    deadline=time.monotonic() + 300,
                )
        if (cfg.get("quarantine_proxy_cleanup_enabled", True) or args.cleanup_proxies_only) and not args.model_sync_only:
            pc_accts = fetch_quarantine_accounts_with_proxy(
                pg_env,
                free_group_id=free_group["id"],
                banned_group_id=banned_group["id"],
            )
            if args.limit > 0:
                pc_accts = pc_accts[: args.limit]
            proxy_cleanup_ran = True
            if pc_accts:
                proxy_cleanup_outcomes = cleanup_quarantine_group_proxies(
                    pc_accts,
                    None,
                    quarantine_group_ids=(free_group["id"], banned_group["id"]),
                    dry_run=True,
                    deadline=time.monotonic() + 300,
                )
    else:
        run_work_dir = WORK_ROOT / f"daily-{run_id}"
        run_work_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(run_work_dir, 0o700)
        admin_client = load_admin_client()
        failover_mgr = ProxyFailoverManager(lambda q: pg_query_json(pg_env, q), admin_client)

        _handle_free_batch(free_targets, admin_client, after_relogin=False)

        # Clean lingering proxies on quarantine groups BEFORE relogin (own deadline) so
        # a long relogin run can never starve proxy cleanup and slots are freed upfront.
        if (cfg.get("quarantine_proxy_cleanup_enabled", True) or args.cleanup_proxies_only) and not args.model_sync_only:
            pc_accts = fetch_quarantine_accounts_with_proxy(
                pg_env,
                free_group_id=free_group["id"],
                banned_group_id=banned_group["id"],
            )
            if args.limit > 0:
                pc_accts = pc_accts[: args.limit]
            proxy_cleanup_ran = True
            if pc_accts:
                proxy_cleanup_outcomes = cleanup_quarantine_group_proxies(
                    pc_accts,
                    admin_client,
                    quarantine_group_ids=(free_group["id"], banned_group["id"]),
                    dry_run=False,
                    deadline=time.monotonic() + 300,
                )

        engine_mode = str(cfg.get("relogin_engine_mode") or "v2_inplace").strip().lower()
        if engine_mode == "v2_inplace" and targets:
            mailboxes = load_relogin_mailboxes()
            if cfg.get("preflight_skip_missing_credentials", True):
                cred_targets, missing_outcomes = partition_missing_credentials(targets, mailboxes=mailboxes)
                outcomes.extend(missing_outcomes)
            else:
                cred_targets = list(targets)
            run_targets, cooldown_skipped = plan_relogin_queue(
                cred_targets,
                queue_state,
                now_ts=now_ts,
                ignore_cooldown=args.ignore_cooldown,
            )
            outcomes.extend(cooldown_skipped)
            cap_tiers = load_watchdog_capacity_tiers()
            target_ids_known = {int(t["id"]) for t in targets}

            def _vip_pop_cb(seen_ids: set[int]) -> list[dict[str, Any]]:
                popped = pop_vip_relogin_items(
                    queue_path=DEFAULT_VIP_QUEUE_PATH,
                    max_items=2,
                    exclude_ids=seen_ids,
                )
                if not popped:
                    return []
                pop_ids = [int(it["account_id"]) for it in popped if it.get("account_id") is not None]
                fresh = fetch_error_openai_oauth_accounts_by_ids(
                    pg_env,
                    pop_ids,
                    excluded_group_ids=(free_group["id"], banned_group["id"]),
                )
                eligible = [t for t in fresh if target_has_relogin_credentials(t, mailboxes=mailboxes)]
                for t in eligible:
                    tid = int(t["id"])
                    if tid not in target_ids_known:
                        target_ids_known.add(tid)
                        targets.append(t)
                return eligible

            def _vip_result_cb(res_row: dict[str, Any]) -> None:
                try:
                    qcur = load_queue_state(
                        QUEUE_STATE_PATH,
                        fallback_summary_path=LOG_DIR / "latest-summary.json",
                        sticky_cooldown_hours=sticky_cd_h,
                        mailbox_cooldown_hours=mailbox_cd_h,
                        transient_repeat_cooldown_hours=transient_cd_h,
                    )
                    qnext = update_queue_state_after_run(
                        qcur,
                        [res_row],
                        now_ts=time.time(),
                        sticky_cooldown_hours=sticky_cd_h,
                        mailbox_cooldown_hours=mailbox_cd_h,
                        transient_repeat_cooldown_hours=transient_cd_h,
                        active_error_ids=None,
                    )
                    private_write_json(QUEUE_STATE_PATH, qnext)
                except Exception:
                    pass
                if args.no_send or args.dry_run:
                    return
                if res_row.get("status") == "skipped" and res_row.get("code") == "account_not_error":
                    return
                msg = format_vip_relogin_result_message(
                    [res_row],
                    preempted=True,
                    ts_cst=datetime.now(TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S CST"),
                )
                try:
                    send_qq_group(env_vars, msg, retries=2)
                except Exception:
                    pass

            batch_res = (
                run_relogin_batch(
                    run_targets,
                    batch_dir=run_work_dir,
                    free_group_id=int(free_group["id"]),
                    banned_group_id=int(banned_group["id"]),
                    paid_group_id=15,
                    max_concurrency=int(cfg.get("max_concurrency", 2)),
                    extra_403_attempts=int(cfg.get("extra_403_attempts", 1)),
                    allow_upstream_id_change=bool(cfg.get("allow_upstream_id_change", True)),
                    capacity_tiers=cap_tiers,
                    deadline=deadline,
                    vip_pop_fn=_vip_pop_cb,
                    on_vip_result_fn=_vip_result_cb,
                )
                if run_targets
                else {"outcomes": [], "special_error_records": [], "halted_reason": ""}
            )
            halted_reason = str(batch_res.get("halted_reason") or "")
            special_error_records = list(batch_res.get("special_error_records") or [])
            id_changed_ledger: list[dict[str, Any]] = []
            # Refresh admin session after potentially long full-queue relogin batches before quarantine/model-sync API writes.
            admin_client = load_admin_client()

            for res in batch_res.get("outcomes") or []:
                aid = int(res["account_id"])
                st = str(res.get("status") or "failed")
                code = str(res.get("code") or "")
                raw_code = str(res.get("raw_code") or "")
                tname = str(res.get("name") or "")

                if st == "succeeded" and res.get("classification") == "free":
                    free_outcomes.append({
                        "account_id": aid,
                        "name": tname,
                        "status": "moved_free",
                        "prev_status": "error",
                        "plan_type": res.get("plan_type") or "free",
                        "after_relogin": True,
                        "target_group_id": free_group["id"],
                        "target_group_name": free_group["name"],
                        "prev_group_ids": [],
                        "change_id": "",
                    })

                if st == "succeeded" and res.get("identity_changed"):
                    id_changed_ledger.append({
                        "account_id": aid,
                        "name": tname,
                        "email": res.get("email") or "",
                        "old_chatgpt_account_id": res.get("old_chatgpt_account_id") or "",
                        "new_chatgpt_account_id": res.get("new_chatgpt_account_id") or "",
                        "old_chatgpt_user_id": res.get("old_chatgpt_user_id") or "",
                        "new_chatgpt_user_id": res.get("new_chatgpt_user_id") or "",
                        "plan_type": res.get("plan_type") or "",
                    })

                if st == "succeeded" and res.get("old_proxy_id") != res.get("proxy_id") and res.get("proxy_id") is not None:
                    proxy_migrations.append({
                        "account_id": aid,
                        "name": tname,
                        "reason_code": "security_check_403_retry" if int(res.get("extra_403_attempts") or 0) > 0 else "relogin_route_select",
                        "from_proxy_id": res.get("old_proxy_id"),
                        "to_proxy_id": res.get("proxy_id"),
                        "to_proxy_name": res.get("proxy_name") or "",
                        "to_exit_ip": res.get("exit_ip") or "",
                        "old_tz": res.get("old_tz") or "",
                        "new_tz": res.get("new_tz") or "",
                        "relogin_status": st,
                        "relogin_code": "",
                        "change_id": "",
                    })

                if st == "failed" and is_confirmed_ban(code, raw_code):
                    moved_ok, before_state, move_msg = move_banned_account(
                        admin_client,
                        aid,
                        banned_group["id"],
                        banned_group["name"],
                    )
                    try:
                        admin_client.request(
                            "PATCH",
                            f"/api/v1/admin/account-ops/token-guard-v2/accounts/{aid}/switches",
                            {"enabled": False, "auto_relogin_enabled": False},
                        )
                    except Exception:
                        pass
                    if moved_ok and before_state is not None:
                        change_id = ""
                        try:
                            ledger_res = record_change(
                                actor="daily_relogin",
                                action="banned_quarantine",
                                summary_zh=f"账号 #{aid} ({tname}) 明确封禁({raw_code or code})移入分组「{banned_group['name']}」、解绑代理并暂停调度",
                                items=[{
                                    "account_id": aid,
                                    "name": tname,
                                    "ban_code": raw_code or code,
                                    "stage": res.get("stage", ""),
                                    "prev_group_ids": before_state["prev_group_ids"],
                                    "prev_proxy_id": before_state.get("prev_proxy_id"),
                                    "prev_schedulable": before_state["prev_schedulable"],
                                    "target_group_id": banned_group["id"],
                                    "target_group_name": banned_group["name"],
                                }],
                                backup_data={"before_accounts": [before_state]},
                            )
                            change_id = str(ledger_res.get("change_id") or "")
                        except Exception:
                            pass
                        outcomes.append({
                            "account_id": aid,
                            "name": tname,
                            "status": "moved_banned",
                            "stage": res.get("stage", ""),
                            "code": code,
                            "raw_code": raw_code,
                            "target_group_id": banned_group["id"],
                            "target_group_name": banned_group["name"],
                            "prev_group_ids": before_state["prev_group_ids"],
                            "change_id": change_id,
                            "extra_403_attempts": res.get("extra_403_attempts", 0),
                            "first_403_proxy_id": res.get("first_403_proxy_id"),
                            "first_403_exit_ip": res.get("first_403_exit_ip"),
                            "proxy_id": res.get("proxy_id"),
                            "exit_ip": res.get("exit_ip"),
                        })
                        continue
                    res["move_error"] = move_msg

                out_row = dict(res)
                out_row["reason_zh"] = res.get("reason_zh") or reason_label_zh(code, raw_code, str(res.get("stage", "")))
                outcomes.append(out_row)

            if id_changed_ledger:
                try:
                    record_change(
                        actor="daily_relogin",
                        action="relogin_identity_changed",
                        summary_zh=f"原位补登期间 {len(id_changed_ledger)} 个账号上游身份 ID 变化（邮箱一致，未降级，已留痕）",
                        items=id_changed_ledger,
                        backup_data={"items": id_changed_ledger},
                    )
                except Exception:
                    pass
            try:
                latest_qstate = load_queue_state(
                    QUEUE_STATE_PATH,
                    fallback_summary_path=LOG_DIR / "latest-summary.json",
                    sticky_cooldown_hours=sticky_cd_h,
                    mailbox_cooldown_hours=mailbox_cd_h,
                    transient_repeat_cooldown_hours=transient_cd_h,
                )
                updated_qstate = update_queue_state_after_run(
                    latest_qstate,
                    outcomes,
                    now_ts=time.time(),
                    sticky_cooldown_hours=sticky_cd_h,
                    mailbox_cooldown_hours=mailbox_cd_h,
                    transient_repeat_cooldown_hours=transient_cd_h,
                    active_error_ids={int(t["id"]) for t in targets},
                )
                private_write_json(QUEUE_STATE_PATH, updated_qstate)
            except Exception:
                pass
        elif engine_mode != "v2_inplace":
            for idx, t in enumerate(targets):
                aid = int(t["id"])
                if (deadline is not None and time.monotonic() >= deadline) or halted_reason:
                    outcomes.append({
                        "account_id": aid,
                        "name": t["name"],
                        "status": "deferred_timeout",
                        "stage": "queue",
                        "code": "deferred_timeout",
                        "raw_code": "",
                    })
                    continue

                acct_dir = run_work_dir / f"acct-{aid}"
                acct_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(acct_dir, 0o700)

                rc, res = run_one_relogin(aid, acct_dir)
                st = res.get("status", "failed")
                code = str(res.get("code") or "")
                raw_code = str(res.get("raw_code") or "")

                if st == "halted":
                    halted_reason = f"acct #{aid} {code}: {res.get('reason_zh', '')}"

                for retry_idx in range(1, 3):
                    if halted_reason or time.monotonic() >= deadline:
                        break
                    if st != "failed" or not is_proxy_failover_code(code, raw_code):
                        break
                    try:
                        migrated, mig_info = failover_mgr.migrate_account_to_healthy_proxy(t, raw_code or code)
                    except Exception as exc:
                        res["proxy_failover_error"] = f"{type(exc).__name__}:{str(exc)[:100]}"
                        break
                    if not migrated:
                        res["proxy_failover_error"] = mig_info.get("error", "no_healthy_candidate_proxy")
                        break

                    t["proxy_id"] = mig_info["to_proxy_id"]
                    t["proxy_name"] = mig_info["to_proxy_name"]
                    t["proxy_status"] = "active"
                    retry_dir = acct_dir / f"proxy-retry-{retry_idx}"
                    retry_dir.mkdir(parents=True, exist_ok=True)
                    os.chmod(retry_dir, 0o700)
                    rc, res = run_one_relogin(aid, retry_dir)
                    st = res.get("status", "failed")
                    code = str(res.get("code") or "")
                    raw_code = str(res.get("raw_code") or "")
                    if st == "halted":
                        halted_reason = f"acct #{aid} {code}: {res.get('reason_zh', '')}"
                    mig_record = dict(mig_info)
                    mig_record["relogin_status"] = st
                    mig_record["relogin_code"] = raw_code or code
                    proxy_migrations.append(mig_record)

                if st == "failed" and is_confirmed_ban(code, raw_code):
                    moved_ok, before_state, move_msg = move_banned_account(
                        admin_client,
                        aid,
                        banned_group["id"],
                        banned_group["name"],
                    )
                    if moved_ok and before_state is not None:
                        change_id = ""
                        try:
                            ledger_res = record_change(
                                actor="daily_relogin",
                                action="banned_quarantine",
                                summary_zh=f"账号 #{aid} ({t['name']}) 明确封禁({raw_code or code})移入分组「{banned_group['name']}」、解绑代理并暂停调度",
                                items=[{
                                    "account_id": aid,
                                    "name": t["name"],
                                    "ban_code": raw_code or code,
                                    "stage": res.get("stage", ""),
                                    "prev_group_ids": before_state["prev_group_ids"],
                                    "prev_proxy_id": before_state.get("prev_proxy_id"),
                                    "prev_schedulable": before_state["prev_schedulable"],
                                    "target_group_id": banned_group["id"],
                                    "target_group_name": banned_group["name"],
                                }],
                                backup_data={"before_accounts": [before_state]},
                            )
                            change_id = str(ledger_res.get("change_id") or "")
                        except Exception:
                            pass
                        outcomes.append({
                            "account_id": aid,
                            "name": t["name"],
                            "status": "moved_banned",
                            "stage": res.get("stage", ""),
                            "code": code,
                            "raw_code": raw_code,
                            "target_group_id": banned_group["id"],
                            "target_group_name": banned_group["name"],
                            "prev_group_ids": before_state["prev_group_ids"],
                            "change_id": change_id,
                        })
                        continue
                    res["move_error"] = move_msg

                outcomes.append({
                    "account_id": aid,
                    "name": t["name"],
                    "status": st,
                    "stage": res.get("stage", ""),
                    "code": code,
                    "raw_code": raw_code,
                    "upstream_status": res.get("upstream_status"),
                    "proxy_id": t.get("proxy_id"),
                    "proxy_name": t.get("proxy_name") or "",
                    "proxy_status": t.get("proxy_status") or "",
                    "reason_zh": (
                        (res.get("reason_zh") or reason_label_zh(code, raw_code, str(res.get("stage", ""))))
                        + (f"（换代理未成功:{res['proxy_failover_error']}）" if res.get("proxy_failover_error") else "")
                    ),
                    "move_error": res.get("move_error", ""),
                })

        if not args.free_only and not args.model_sync_only and not args.cleanup_proxies_only:
            post_free = [
                ft for ft in fetch_free_openai_oauth_accounts(
                    pg_env,
                    free_group_id=free_group["id"],
                    banned_group_id=banned_group["id"],
                )
                if int(ft["id"]) not in free_target_ids
            ]
            if post_free:
                _handle_free_batch(post_free, admin_client, after_relogin=True)

        if cfg.get("model_sync_enabled", True) and not args.free_only and not args.cleanup_proxies_only:
            ms_accts = fetch_active_openai_oauth_model_mapping_accounts(
                pg_env,
                excluded_group_ids=(free_group["id"], banned_group["id"]),
            )
            if args.limit > 0:
                ms_accts = ms_accts[: args.limit]
            if ms_accts:
                model_sync_outcomes = check_and_sync_upstream_models(
                    ms_accts,
                    admin_client,
                    dry_run=False,
                    apply_sync=bool(cfg.get("model_sync_apply", True)),
                    deadline=time.monotonic() + 600,
                )

    summary = build_summary(
        run_id,
        run_at_cst,
        args.dry_run,
        targets,
        outcomes,
        halted_reason,
        free_outcomes=free_outcomes,
        proxy_migrations=proxy_migrations,
        quarantine_groups=quarantine_groups,
        model_sync_outcomes=model_sync_outcomes,
        proxy_cleanup_outcomes=proxy_cleanup_outcomes,
        proxy_cleanup_ran=proxy_cleanup_ran,
        special_error_records=special_error_records,
    )
    summary_path = LOG_DIR / f"summary-{run_id}.json"
    private_write_json(summary_path, summary)
    private_write_json(LOG_DIR / "latest-summary.json", summary)

    if special_error_records:
        priv_path = LOG_DIR / f"special-errors-private-{run_id}.json"
        private_write_json(priv_path, {
            "run_id": run_id,
            "run_at_cst": run_at_cst,
            "note": "含敏感账号登录资料，严禁上传群文件或打印到普通日志；时间字段为后台录入时间 accounts.created_at（CST）",
            "records": special_error_records,
        })
        private_write_json(LOG_DIR / "latest-special-errors-private.json", {
            "run_id": run_id,
            "run_at_cst": run_at_cst,
            "records": special_error_records,
        })

    counts = summary["counts"]
    is_idle = (
        counts["total_targets"] == 0
        and counts["free_targets"] == 0
        and counts["model_sync_applied"] == 0
        and counts["model_sync_failed"] == 0
        and counts["proxy_cleanup_targets"] == 0
        and not halted_reason
    )
    if is_idle and cfg.get("quiet_when_idle", True) and not args.force_send and not args.dry_run and not args.no_send:
        print(f"[{run_at_cst}] qq_skipped=idle counts={counts}", flush=True)
        return 0

    model_used, report_text = run_opencode_analysis(summary, env_vars)
    docs = build_attachment_docs(summary)
    for fname, kind, content in docs:
        doc_path = LOG_DIR / f"{kind}-{run_id}.md"
        doc_path.write_text(content, encoding="utf-8")
        doc_path.chmod(0o600)
        latest_doc = LOG_DIR / f"latest-{kind}.md"
        latest_doc.write_text(content, encoding="utf-8")
        latest_doc.chmod(0o600)

    chat_report = report_text.strip()
    if docs and not args.dry_run:
        names = "、".join(fname for fname, _, _ in docs)
        if names not in chat_report:
            chat_report += f"\n\n详细明细已整理为群文件发送：{names}"

    report_path = LOG_DIR / f"report-{run_id}.txt"
    report_path.write_text(chat_report + "\n", encoding="utf-8")
    report_path.chmod(0o600)
    latest_report = LOG_DIR / "latest-report.txt"
    latest_report.write_text(chat_report + "\n", encoding="utf-8")
    latest_report.chmod(0o600)

    if args.no_send or args.dry_run:
        print(f"[DRY_RUN/NO_SEND] model={model_used} summary={summary_path} attachments={[x[0] for x in docs]}")
        print(chat_report)
    else:
        send_qq_group(env_vars, chat_report, retries=3)
        uploaded_names: list[str] = []
        for fname, _, content in docs:
            time.sleep(1.0)
            ok, detail = _upload_qq_file_with_retry(fname, content, env_vars=env_vars, retries=2)
            if not ok:
                raise RuntimeError(f"upload_qq_group_file({fname}) failed: {detail}")
            uploaded_names.append(f"{fname}({detail})")
        print(
            f"[{run_at_cst}] sent=ok group={ALLOWED_GROUP_ID} model={model_used} "
            f"files={uploaded_names} summary={summary_path} counts={summary['counts']}",
            flush=True,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
