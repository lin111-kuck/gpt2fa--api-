#!/usr/bin/env python3
"""Inspect Sub2API Ops Git change ledger and rollback backed-up state changes."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(OPS_ROOT))

from common.ledger import list_changes, record_change, show_change
from common.pg_db import pg_exec_sql, pg_query_json


def _literal_jsonb(value: Any) -> str:
    return "'" + json.dumps(value, ensure_ascii=True).replace("'", "''") + "'::jsonb"


def restore_failover_migrate(manifest: dict[str, Any], backup: dict[str, Any], apply: bool) -> dict[str, Any]:
    before_accounts = backup.get("before_accounts") or []
    plan = []
    for acct in before_accounts:
        aid = int(acct.get("account_id") or acct.get("id"))
        plan.append({
            "account_id": aid,
            "restore_proxy_id": acct.get("from_proxy_id") or acct.get("proxy_id") or acct.get("prev_proxy_id"),
            "restore_tz": acct.get("old_tz") or acct.get("openai_request_timezone"),
        })
    if not apply:
        return {"mode": "dry_run", "action": "failover_migrate", "planned_restores": plan}

    sys.path.insert(0, str(OPS_ROOT / "services" / "proxy_watchdog"))
    from common_ops import Sub2ApiAdmin

    admin = Sub2ApiAdmin()
    restored = []
    for item in plan:
        aid = item["account_id"]
        fresh = admin.get_account(aid)
        payload: dict[str, Any] = {"proxy_id": item["restore_proxy_id"]}
        if fresh.get("platform") == "openai" and item.get("restore_tz"):
            extra = dict(fresh.get("extra") or {})
            extra["openai_request_timezone"] = item["restore_tz"]
            payload["extra"] = extra
        admin.update_account(aid, payload)
        verify = admin.get_account(aid)
        if verify.get("proxy_id") != item["restore_proxy_id"]:
            raise RuntimeError(f"restore_verify_failed:{aid}")
        restored.append({"account_id": aid, "proxy_id": verify.get("proxy_id")})

    ledger_res = record_change(
        actor="ops_restore",
        action="restore_failover",
        summary_zh=f"回退迁移记录 {manifest['change_id']} 共 {len(restored)} 个账号",
        items=restored,
    )
    return {"mode": "applied", "restored": restored, "ledger": ledger_res}


def restore_group_quarantine(manifest: dict[str, Any], backup: dict[str, Any], apply: bool) -> dict[str, Any]:
    before_accounts = backup.get("before_accounts") or []
    if not before_accounts:
        raise RuntimeError("backup missing before_accounts")
    plan = []
    for acct in before_accounts:
        aid = int(acct.get("account_id") or acct.get("id"))
        plan.append({
            "account_id": aid,
            "name": acct.get("name") or "",
            "restore_group_ids": [int(g) for g in (acct.get("prev_group_ids") or [])],
            "restore_proxy_id": acct.get("prev_proxy_id"),
            "restore_schedulable": bool(acct.get("prev_schedulable")),
        })
    if not apply:
        return {"mode": "dry_run", "action": manifest.get("action"), "planned_restores": plan}

    sys.path.insert(0, str(OPS_ROOT / "services" / "proxy_watchdog"))
    from common_ops import Sub2ApiAdmin

    admin = Sub2ApiAdmin()
    restored = []
    for item in plan:
        aid = item["account_id"]
        payload: dict[str, Any] = {"group_ids": item["restore_group_ids"]}
        if item.get("restore_proxy_id") is not None:
            payload["proxy_id"] = int(item["restore_proxy_id"])
        admin.update_account(aid, payload)
        admin._raw_call("POST", f"/admin/accounts/{aid}/schedulable", {"schedulable": item["restore_schedulable"]})
        verify = admin.get_account(aid)
        got_groups = sorted(int(g) for g in (verify.get("group_ids") or []))
        if (
            got_groups != sorted(item["restore_group_ids"])
            or bool(verify.get("schedulable")) != item["restore_schedulable"]
            or (item.get("restore_proxy_id") is not None and verify.get("proxy_id") != int(item["restore_proxy_id"]))
        ):
            raise RuntimeError(f"restore_quarantine_verify_failed:{aid}")
        restored.append({
            "account_id": aid,
            "group_ids": verify.get("group_ids") or [],
            "proxy_id": verify.get("proxy_id"),
            "schedulable": bool(verify.get("schedulable")),
        })

    ledger_res = record_change(
        actor="ops_restore",
        action="restore_quarantine",
        summary_zh=f"回退分组归档 {manifest['change_id']} 共 {len(restored)} 个账号",
        items=restored,
    )
    return {"mode": "applied", "restored": restored, "ledger": ledger_res}


def restore_banned_delete(manifest: dict[str, Any], backup: dict[str, Any], apply: bool) -> dict[str, Any]:
    acct_rows = backup.get("accounts") or []
    if not acct_rows:
        raise RuntimeError("backup missing accounts row")
    aid = int(acct_rows[0]["id"])
    if not apply:
        return {"mode": "dry_run", "action": manifest.get("action", "banned_delete"), "restore_account_id": aid, "name": acct_rows[0].get("name")}

    plan_refs = backup.get("_plan_refs") or []
    stmts = ["BEGIN;", f"UPDATE accounts SET deleted_at=NULL, updated_at=NOW() WHERE id={aid} AND deleted_at IS NOT NULL;"]
    for table in ["account_groups", "scheduled_test_plans", "openai_oauth_reauth_configs", "account_token_guard_v2_accounts"] + [x["tbl"] for x in plan_refs]:
        rows = backup.get(table) or []
        if not rows:
            continue
        cols = list(rows[0].keys())
        cols_sql = ",".join(f'"{k}"' for k in cols)
        ref = next((x for x in plan_refs if x["tbl"] == table), None)
        if ref and ref.get("action") == "n":
            pkcols = pg_query_json(
                f"SELECT COALESCE(json_agg(a.attname),'[]'::json) AS pk "
                f"FROM pg_constraint p JOIN pg_attribute a ON a.attrelid=p.conrelid AND a.attnum=ANY(p.conkey) "
                f"WHERE p.contype='p' AND p.conrelid='{table}'::regclass",
                readonly=True,
            )[0]["pk"]
            on_expr = " AND ".join(f't."{k}"=s."{k}"' for k in pkcols)
            stmts.append(f'UPDATE {table} t SET "{ref["col"]}"=s."{ref["col"]}" FROM jsonb_populate_recordset(NULL::{table},{_literal_jsonb(rows)}) s WHERE {on_expr};')
        else:
            stmts.append(f'INSERT INTO {table} ({cols_sql}) SELECT {cols_sql} FROM jsonb_populate_recordset(NULL::{table},{_literal_jsonb(rows)}) ON CONFLICT DO NOTHING;')
    stmts.append("COMMIT;")
    pg_exec_sql("\n".join(stmts))

    check = pg_query_json(f"SELECT id, status, deleted_at FROM accounts WHERE id={aid}", readonly=True)
    if not check or check[0].get("deleted_at") is not None:
        raise RuntimeError(f"restore_readback_failed:{aid}")
    ledger_res = record_change(
        actor="ops_restore",
        action="restore_account",
        summary_zh=f"从删除记录 {manifest['change_id']} 恢复账号 #{aid}",
        items=[{"account_id": aid, "status": check[0].get("status")}],
    )
    return {"mode": "applied", "restored_account_id": aid, "ledger": ledger_res}


def main() -> int:
    parser = argparse.ArgumentParser(description="Browse Sub2API Ops Git change ledger and restore snapshots.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List recent change ledger entries")
    p_list.add_argument("--limit", type=int, default=20)

    p_show = sub.add_parser("show", help="Show sanitized details for a change_id")
    p_show.add_argument("change_id")

    p_rest = sub.add_parser("restore", help="Preview or apply rollback for a change_id")
    p_rest.add_argument("change_id")
    p_rest.add_argument("--apply", action="store_true", help="Actually execute DB/API rollback (default: dry-run)")

    args = parser.parse_args()
    if args.cmd == "list":
        print(json.dumps(list_changes(limit=args.limit), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "show":
        print(json.dumps(show_change(args.change_id), ensure_ascii=False, indent=2))
        return 0

    manifest = show_change(args.change_id)
    bpath = Path(manifest.get("backup_file") or "")
    if not bpath.is_file():
        raise SystemExit(f"No backup snapshot file found for {args.change_id}: {bpath}")
    backup = json.loads(bpath.read_text(encoding="utf-8"))

    action = manifest.get("action")
    if action in ("failover_migrate", "slow_ttft_migrate", "quarantine_proxy_cleanup"):
        out = restore_failover_migrate(manifest, backup, apply=args.apply)
    elif action in ("banned_quarantine", "free_quarantine"):
        out = restore_group_quarantine(manifest, backup, apply=args.apply)
    elif action in ("banned_delete", "free_delete"):
        out = restore_banned_delete(manifest, backup, apply=args.apply)
    else:
        raise SystemExit(f"Unsupported restore action type: {action}")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
