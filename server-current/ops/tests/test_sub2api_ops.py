"""Offline unit, ledger, restore-dryrun, ban-rule, and secret hygiene tests for sub2api-ops."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from common.io_utils import redact_secrets, sanitize_dict
from common.ledger import list_changes, record_change, show_change
from common.qq_notify import ALLOWED_GROUP_ID, derive_onebot_action_url, send_qq_group, split_chunks, upload_qq_group_file
from scripts import ops_restore


class Sub2ApiOpsTests(unittest.TestCase):
    def test_qq_group_strictly_locked_and_chunked(self) -> None:
        self.assertEqual(ALLOWED_GROUP_ID, 1108970818)
        ok, detail = send_qq_group("test", target_group_id=999999, env_vars={"QQ_ONEBOT_URL": "http://127.0.0.1:1", "QQ_ONEBOT_TOKEN": "tok"})
        self.assertFalse(ok)
        self.assertIn("refused_target_group", detail)

        long_msg = "\n".join(f"line-{i}-" + ("x" * 100) for i in range(40))
        chunks = split_chunks(long_msg, max_chars=2400)
        self.assertGreaterEqual(len(chunks), 2)
        self.assertTrue(all(len(c) <= 2400 for c in chunks))

        self.assertEqual(
            derive_onebot_action_url("http://199.102.218.200:3000/send_group_msg", "upload_group_file"),
            "http://199.102.218.200:3000/upload_group_file",
        )
        ok_up, detail_up = upload_qq_group_file(
            "test.md",
            "# title\n",
            target_group_id=999999,
            env_vars={"QQ_ONEBOT_URL": "http://127.0.0.1:1/send_group_msg", "QQ_ONEBOT_TOKEN": "tok"},
        )
        self.assertFalse(ok_up)
        self.assertIn("refused_target_group", detail_up)

    def test_sanitize_and_redact_prevent_secret_leaks(self) -> None:
        raw = {
            "account_id": 607,
            "password": "my-secret-password",
            "totp_secret_ciphertext": "credential-v1:abc",
            "credentials": {"refresh_token": "rt_123456"},
            "msg": "Authorization: Bearer abc.def.ghi sk-1234567890abcdef",
        }
        cleaned = sanitize_dict(raw)
        self.assertEqual(cleaned["account_id"], 607)
        self.assertEqual(cleaned["password"], "[REDACTED]")
        self.assertEqual(cleaned["totp_secret_ciphertext"], "[REDACTED]")
        self.assertEqual(cleaned["credentials"], "[REDACTED]")
        self.assertNotIn("sk-1234567890", cleaned["msg"])
        self.assertIn("[REDACTED]", redact_secrets("Bearer xyz.123.abc"))

    def test_git_ledger_record_and_restore_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ldir = Path(td) / "ledger"
            bdir = Path(td) / "backups"
            res = record_change(
                actor="proxy_watchdog",
                action="failover_migrate",
                summary_zh="掉线代理 #263 迁移 1 个账号",
                items=[{"account_id": 546, "from_proxy_id": 263, "to_proxy_id": 265, "api_key": "secret_val"}],
                backup_data={
                    "before_accounts": [{"account_id": 546, "from_proxy_id": 263, "old_tz": "America/Los_Angeles"}],
                },
                ledger_dir=ldir,
                backup_dir=bdir,
            )
            self.assertTrue(res["change_id"])
            self.assertTrue(res["commit_sha"])
            manifest = show_change(res["change_id"], ledger_dir=ldir)
            self.assertEqual(manifest["items"][0]["api_key"], "[REDACTED]")
            rows = list_changes(limit=5, ledger_dir=ldir)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["change_id"], res["change_id"])

            backup = json.loads(Path(manifest["backup_file"]).read_text(encoding="utf-8"))
            dry = ops_restore.restore_failover_migrate(manifest, backup, apply=False)
            self.assertEqual(dry["mode"], "dry_run")
            self.assertEqual(dry["planned_restores"][0]["restore_proxy_id"], 263)

    def test_daily_relogin_ban_whitelist_strict(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr

        self.assertTrue(dr.is_confirmed_ban("account_deactivated", "account_deactivated"))
        self.assertTrue(dr.is_confirmed_ban("account_disabled", "account_disabled"))
        self.assertTrue(dr.is_confirmed_ban("user_disabled", "user_disabled"))
        self.assertTrue(dr.is_confirmed_ban("organization_disabled", "organization_disabled"))
        self.assertTrue(dr.is_confirmed_ban("security_check", "account_deactivated"))
        self.assertFalse(dr.is_confirmed_ban("security_check", ""))
        self.assertFalse(dr.is_confirmed_ban("invalid_username_or_password", ""))
        self.assertFalse(dr.is_confirmed_ban("exit_ip_mismatch", ""))
        self.assertFalse(dr.is_confirmed_ban("portal_credentials_invalid", ""))
        self.assertFalse(dr.is_confirmed_ban("existing_identity_conflict", ""))

    def test_daily_relogin_free_detection_and_reporting(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr

        self.assertTrue(dr.is_free_openai_oauth({"platform": "openai", "type": "oauth", "credentials": {"plan_type": "free"}}))
        self.assertTrue(dr.is_free_openai_oauth({"platform": "openai", "type": "oauth", "credentials": {"chatgpt_plan_type": " Free "}}))
        self.assertTrue(dr.is_free_openai_oauth({"platform": "openai", "type": "oauth", "plan_type": "free"}))
        self.assertFalse(dr.is_free_openai_oauth({"platform": "antigravity", "type": "oauth", "credentials": {"plan_type": "Free"}}))
        self.assertFalse(dr.is_free_openai_oauth({"platform": "openai", "type": "apikey", "credentials": {"plan_type": "free"}}))
        self.assertFalse(dr.is_free_openai_oauth({"platform": "openai", "type": "oauth", "credentials": {"plan_type": "plus"}}))

        qgroups = {
            "free": {"id": 39, "name": "free分组", "platform": "openai", "status": "active", "is_exclusive": True},
            "banned": {"id": 40, "name": "已封号", "platform": "openai", "status": "active", "is_exclusive": True},
        }
        summary = dr.build_summary(
            run_id="20261206-233000",
            run_at_cst="2026-12-06 23:30:00 CST",
            dry_run=False,
            targets=[{"id": 608, "name": "err1"}, {"id": 610, "name": "banned1"}],
            outcomes=[
                {"account_id": 608, "name": "err1", "status": "succeeded"},
                {
                    "account_id": 610,
                    "name": "banned1",
                    "status": "moved_banned",
                    "stage": "auth",
                    "code": "account_deactivated",
                    "raw_code": "account_deactivated",
                    "target_group_id": 40,
                    "target_group_name": "已封号",
                    "prev_group_ids": [6, 15],
                    "change_id": "chg-ban-610",
                },
            ],
            free_outcomes=[
                {
                    "account_id": 441,
                    "name": "upi1117",
                    "status": "moved_free",
                    "prev_status": "error",
                    "plan_type": "free",
                    "after_relogin": False,
                    "target_group_id": 39,
                    "target_group_name": "free分组",
                    "prev_group_ids": [6, 15],
                    "change_id": "chg-441",
                },
                {
                    "account_id": 999,
                    "name": "locked_free",
                    "status": "free_move_failed",
                    "prev_status": "active",
                    "plan_type": "free",
                    "after_relogin": False,
                    "error": "move_verify_failed",
                },
            ],
            quarantine_groups=qgroups,
        )
        self.assertEqual(summary["counts"]["moved_banned"], 1)
        self.assertEqual(summary["counts"]["free_targets"], 2)
        self.assertEqual(summary["counts"]["moved_free"], 1)
        self.assertEqual(summary["counts"]["free_move_failed"], 1)
        report = dr.format_fallback_report(summary)
        self.assertIn("确认封号移入「已封号」 1", report)
        self.assertIn("Free归档(「free分组」): 已移入并暂停 1", report)
        self.assertIn("12月6号23点30分分组归档记录.md", report)
        self.assertNotIn("| #441 |", report)

        q_table = dr.format_quarantined_accounts_table(summary)
        self.assertIn("# 12月6号23点30分分组归档记录", q_table)
        self.assertIn("| #441 |", q_table)
        self.assertIn("| #610 |", q_table)
        self.assertIn("封禁归档", q_table)
        self.assertIn("Free归档", q_table)
        self.assertIn("| ID | 名称/邮箱 | 归档类型 | 目标分组 |", q_table)

        summary_with_fail = dr.build_summary(
            run_id="20261206-235000",
            run_at_cst="2026-12-06 23:50:00 CST",
            dry_run=False,
            targets=[{"id": 608, "name": "err1"}],
            outcomes=[
                {
                    "account_id": 608,
                    "name": "err1@icloud.com",
                    "status": "failed",
                    "stage": "auth",
                    "code": "security_check",
                    "raw_code": "security_check",
                    "upstream_status": 403,
                    "proxy_id": 268,
                    "proxy_name": "Niu-05",
                    "proxy_status": "active",
                }
            ],
        )
        self.assertEqual(dr.format_quarantined_accounts_table(summary_with_fail), "")
        failed_table = dr.format_failed_accounts_table(summary_with_fail)
        self.assertIn("# 12月6号23点50分补登失败记录", failed_table)
        self.assertIn("| #608 | err1@icloud.com | auth | security_check (403) | #268 Niu-05(active) |", failed_table)
        docs = dr.build_attachment_docs(summary_with_fail)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0][0], "12月6号23点50分补登失败记录.md")

    def test_daily_relogin_quarantine_group_move_and_restore(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr

        sample_groups = [
            {"id": 6, "name": "GPT X20", "platform": "openai", "status": "active", "is_exclusive": False},
            {"id": 39, "name": "free分组", "platform": "openai", "status": "active", "is_exclusive": True},
            {"id": 40, "name": "已封号", "platform": "openai", "status": "active", "is_exclusive": True},
        ]
        with mock.patch.object(dr, "pg_query_json", return_value=sample_groups):
            resolved = dr.resolve_quarantine_groups({}, {"free_group_name": "free分组", "banned_group_name": "已封号"})
        self.assertEqual(resolved["free"]["id"], 39)
        self.assertEqual(resolved["banned"]["id"], 40)

        bad_groups = [
            {"id": 39, "name": "free分组", "platform": "openai", "status": "active", "is_exclusive": True},
            {"id": 40, "name": "已封号", "platform": "anthropic", "status": "active", "is_exclusive": True},
        ]
        with mock.patch.object(dr, "pg_query_json", return_value=bad_groups):
            with self.assertRaises(RuntimeError) as ctx:
                dr.resolve_quarantine_groups({}, {"free_group_name": "free分组", "banned_group_name": "已封号"})
        self.assertIn("quarantine_group_platform_mismatch:banned", str(ctx.exception))

        captured_sql: list[str] = []

        def fake_pg(pg_env, sql):
            captured_sql.append(sql)
            return []

        with mock.patch.object(dr, "pg_query_json", side_effect=fake_pg):
            dr.fetch_free_openai_oauth_accounts({}, free_group_id=39, banned_group_id=40)
            dr.fetch_error_openai_oauth_accounts({}, excluded_group_ids=(39, 40))

        self.assertIn("ag.group_id = 39", captured_sql[0])
        self.assertIn("ag.group_id = 40", captured_sql[0])
        self.assertIn("ag.group_id IN (39,40)", captured_sql[1])

        class FakeAdminClient:
            def __init__(self, initial_acct):
                self.acct = dict(initial_acct)
                self.calls = []

            def request(self, method, path, payload=None):
                self.calls.append((method, path, payload))
                if method == "DELETE":
                    raise AssertionError("DELETE must never be called when quarantining accounts")
                if method == "GET":
                    return dict(self.acct)
                if method == "PUT":
                    if "group_ids" in payload:
                        self.acct["group_ids"] = list(payload["group_ids"])
                    if payload.get("proxy_id") == 0:
                        self.acct["proxy_id"] = None
                    elif "proxy_id" in payload:
                        self.acct["proxy_id"] = payload["proxy_id"]
                    return {"id": self.acct["id"]}
                if method == "POST" and path.endswith("/schedulable"):
                    self.acct["schedulable"] = bool(payload["schedulable"])
                    return {"schedulable": self.acct["schedulable"]}
                raise AssertionError(f"Unexpected call: {method} {path}")

        free_admin = FakeAdminClient({
            "id": 441,
            "name": "free@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "active",
            "schedulable": True,
            "proxy_id": 268,
            "group_ids": [6, 15],
            "groups": [{"id": 6, "name": "GPT X20"}, {"id": 15, "name": "全模型不降智分组"}],
            "credentials": {"plan_type": "free"},
        })
        ok_free, before_free, msg_free = dr.move_free_account(free_admin, 441, 39, "free分组")
        self.assertTrue(ok_free, msg_free)
        self.assertEqual(free_admin.acct["group_ids"], [39])
        self.assertIsNone(free_admin.acct["proxy_id"])
        self.assertFalse(free_admin.acct["schedulable"])
        self.assertEqual(before_free["prev_group_ids"], [6, 15])
        self.assertEqual(before_free["prev_proxy_id"], 268)
        self.assertTrue(before_free["prev_schedulable"])

        banned_admin = FakeAdminClient({
            "id": 610,
            "name": "ban@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "error",
            "schedulable": True,
            "proxy_id": 269,
            "group_ids": [6, 23],
            "groups": [{"id": 6, "name": "GPT X20"}, {"id": 23, "name": "6Astra福利分组"}],
            "credentials": {"plan_type": "plus"},
        })
        ok_ban, before_ban, msg_ban = dr.move_banned_account(banned_admin, 610, 40, "已封号")
        self.assertTrue(ok_ban, msg_ban)
        self.assertEqual(banned_admin.acct["group_ids"], [40])
        self.assertIsNone(banned_admin.acct["proxy_id"])
        self.assertFalse(banned_admin.acct["schedulable"])
        self.assertEqual(before_ban["prev_group_ids"], [6, 23])
        self.assertEqual(before_ban["prev_proxy_id"], 269)

        non_free_admin = FakeAdminClient({
            "id": 611,
            "name": "plus@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "active",
            "schedulable": True,
            "group_ids": [6],
            "credentials": {"plan_type": "plus"},
        })
        ok_non_free, _, reason_non_free = dr.move_free_account(non_free_admin, 611, 39, "free分组")
        self.assertFalse(ok_non_free)
        self.assertEqual(reason_non_free, "refused_plan_plus")

        with tempfile.TemporaryDirectory() as td:
            ldir = Path(td) / "ledger"
            bdir = Path(td) / "backups"
            res = record_change(
                actor="daily_relogin",
                action="free_quarantine",
                summary_zh="账号 #441 移入分组「free分组」并暂停调度",
                items=[{"account_id": 441, "target_group_id": 39}],
                backup_data={"before_accounts": [before_free]},
                ledger_dir=ldir,
                backup_dir=bdir,
            )
            manifest = show_change(res["change_id"], ledger_dir=ldir)
            backup = json.loads(Path(manifest["backup_file"]).read_text(encoding="utf-8"))
            dry = ops_restore.restore_group_quarantine(manifest, backup, apply=False)
            self.assertEqual(dry["mode"], "dry_run")
            self.assertEqual(dry["planned_restores"][0]["restore_group_ids"], [6, 15])
            self.assertEqual(dry["planned_restores"][0]["restore_proxy_id"], 268)
            self.assertTrue(dry["planned_restores"][0]["restore_schedulable"])

    def test_quarantine_groups_excluded_across_monitors_and_proxy_assignment(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "error_watch"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "health_check"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "balance_watch"))
        import error_watch as ew
        import watchdog as wd
        import proxy_failover as pf
        import collect_status as cs
        import balance_watch as bw

        ew_sqls: list[str] = []

        def fake_ew_pg(sql: str):
            ew_sqls.append(sql)
            if "FROM ops_alert_events" in sql:
                return [
                    {
                        "id": 91,
                        "rule_id": 1,
                        "severity": "P0",
                        "status": "firing",
                        "title": "Group empty",
                        "metric_value": 1.0,
                        "threshold_value": 1.0,
                        "dimensions": {"group_id": 34, "group_name": "gpt破甲"},
                        "fired_cst": "18:58:00",
                    },
                    {
                        "id": 90,
                        "rule_id": 2,
                        "severity": "P1",
                        "status": "firing",
                        "title": "Upstream error spike",
                        "metric_value": 10.0,
                        "threshold_value": 5.0,
                        "dimensions": {"group_id": 6, "group_name": "GPT X20"},
                        "fired_cst": "18:57:00",
                    },
                ]
            return []

        with mock.patch.object(ew, "pg_query_json", side_effect=fake_ew_pg):
            ctx = ew.collect_metrics({}, dt.datetime(2026, 12, 8, 7, 47, 1, tzinfo=dt.timezone.utc))

        win_sql = next(s for s in ew_sqls if "FROM err_aux, svc_cnt, ok" in s)
        self.assertIn("xg.name IN ('free分组','已封号','gpt破甲')", win_sql)
        self.assertIn("FROM usage_logs u", win_sql)
        group_sql = next(s for s in ew_sqls if "FROM groups g" in s)
        self.assertIn("g.name IN ('free分组','已封号','gpt破甲')", group_sql)
        acct_sql = next(s for s in ew_sqls if "FROM accounts" in s and "updated_at >" in s)
        self.assertIn("qg.name IN ('free分组','已封号')", acct_sql)
        self.assertIn("nrg2.name IN ('gpt破甲')", acct_sql)
        self.assertEqual([a["id"] for a in ctx["recent_ops_alerts"]], [90])

        wd_sqls: list[str] = []

        def fake_wd_pg(sql: str):
            wd_sqls.append(sql)
            return []

        with mock.patch.object(wd, "pg_query_json", side_effect=fake_wd_pg):
            wd.fetch_accounts_on_proxies([268])

        self.assertEqual(len(wd_sqls), 1)
        self.assertIn("qg.name IN ('free分组','已封号')", wd_sqls[0])
        self.assertNotIn("gpt破甲", wd_sqls[0])

        class FakeFailoverAdmin:
            def request(self, method, path, payload=None):
                return {
                    "id": 441,
                    "name": "free-acct",
                    "platform": "openai",
                    "group_ids": [39],
                    "groups": [{"id": 39, "name": "free分组"}],
                    "extra": {},
                }

        def fake_pf_pg(sql: str):
            if "FROM groups" in sql:
                return [39, 40]
            return []

        mgr = pf.ProxyFailoverManager(fake_pf_pg, FakeFailoverAdmin())
        migrated, info = mgr.migrate_account_to_healthy_proxy({"id": 441, "proxy_id": None}, "proxy_required")
        self.assertFalse(migrated)
        self.assertEqual(info["error"], "refused_quarantine_group")

        cs_sqls: list[str] = []
        with mock.patch.object(cs, "pg_query_json", side_effect=lambda sql: (cs_sqls.append(sql), [])[1]):
            cs.collect_db()
        self.assertTrue(all("qg.name IN ('free分组','已封号')" in s for s in cs_sqls))
        self.assertTrue(all("nrg2.name IN ('gpt破甲')" in s for s in cs_sqls))

        bw_sqls: list[str] = []
        with mock.patch.object(bw, "pg_query_json", side_effect=lambda sql: (bw_sqls.append(sql), [])[1]):
            bw.fetch_active_probed_accounts(7)
        self.assertIn("qg.name IN ('free分组','已封号')", bw_sqls[0])
        self.assertIn("nrg2.name IN ('gpt破甲')", bw_sqls[0])

    def test_proxy_failover_selection_and_capacity(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import proxy_failover as pf
        import daily_relogin as dr

        self.assertTrue(pf.is_proxy_failover_code("exit_detection_failed"))
        self.assertTrue(pf.is_proxy_failover_code("exit_ip_mismatch"))
        self.assertTrue(pf.is_proxy_failover_code("network"))
        self.assertTrue(pf.is_proxy_failover_code("security_check"))
        self.assertFalse(pf.is_proxy_failover_code("account_deactivated"))

        cands = {
            10: {"id": 10, "name": "US-LA-Full", "candidate_eligible": True, "exit_ip": "1.1.1.1", "country": "US", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 50.0},
            11: {"id": 11, "name": "US-NY-Free", "candidate_eligible": True, "exit_ip": "2.2.2.2", "country": "US", "city": "New York", "timezone": "America/New_York", "latency_ms": 90.0},
            12: {"id": 12, "name": "US-LA-Free", "candidate_eligible": True, "exit_ip": "3.3.3.3", "country": "US", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 80.0},
            13: {"id": 13, "name": "AE-Free", "candidate_eligible": True, "exit_ip": "4.4.4.4", "country": "AE", "city": "Dubai", "timezone": "Asia/Dubai", "latency_ms": 40.0},
        }
        chosen = pf.select_best_candidate(
            {"id": 533, "openai_request_timezone": "America/Los_Angeles"},
            cands,
            exit_ip_counts={"1.1.1.1": 5, "2.2.2.2": 1, "3.3.3.3": 2, "4.4.4.4": 0},
            proxy_acct_counts={10: 5, 11: 1, 12: 2, 13: 0},
            old_proxy_id=268,
            bad_proxy_ids={268},
            bad_exit_ips={"9.9.9.9"},
            max_per_exit_ip=5,
            supported_countries=frozenset({"US", "JP", "GB"}),
            old_proxy_geo={"last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["id"], 12)  # skips full #10 & unsupported AE #13, prefers same LA city #12 over NY #11

        s = dr.build_summary(
            run_id="20261207-120000",
            run_at_cst="2026-12-07 12:00:00 CST",
            dry_run=False,
            targets=[],
            outcomes=[],
            proxy_migrations=[{
                "account_id": 533,
                "name": "PUI02",
                "reason_code": "exit_detection_failed",
                "from_proxy_id": 268,
                "to_proxy_id": 12,
                "to_proxy_name": "US-LA-Free",
                "old_tz": "America/New_York",
                "new_tz": "America/Los_Angeles",
                "relogin_status": "succeeded",
                "relogin_code": "",
                "change_id": "chg-mig-533",
            }],
        )
        self.assertEqual(s["counts"]["proxy_migrated"], 1)
        docs = dr.build_attachment_docs(s)
        self.assertEqual([d[0] for d in docs], ["12月7号12点00分代理切换记录.md"])
        self.assertIn("America/New_York -> America/Los_Angeles", docs[0][2])

        helper_src = (REPO_ROOT / "services" / "daily_relogin" / "helper" / "helper_run.py").read_text(encoding="utf-8")
        self.assertIn("SUB2API_RELOGIN_BATCH_DIR", helper_src)

        with tempfile.TemporaryDirectory() as td:
            ldir = Path(td) / "ledger"
            bdir = Path(td) / "backups"
            res = record_change(
                actor="daily_relogin",
                action="free_delete",
                summary_zh="账号 #441 已是 free 备份后删除",
                items=[{"account_id": 441, "name": "upi1117", "plan_type": "free"}],
                backup_data={"accounts": [{"id": 441, "name": "upi1117"}]},
                ledger_dir=ldir,
                backup_dir=bdir,
            )
            manifest = show_change(res["change_id"], ledger_dir=ldir)
            backup = json.loads(Path(manifest["backup_file"]).read_text(encoding="utf-8"))
            dry = ops_restore.restore_banned_delete(manifest, backup, apply=False)
            self.assertEqual(dry["mode"], "dry_run")
            self.assertEqual(dry["action"], "free_delete")
            self.assertEqual(dry["restore_account_id"], 441)

    def test_no_real_secrets_in_repository(self) -> None:
        pat = re.compile(r"(Bearer\s+[A-Za-z0-9._-]{16,}|sk-[A-Za-z0-9_-]{16,}|lkw4kZntk9ZC|RFQguaspZw8)")
        for p in REPO_ROOT.rglob("*"):
            if not p.is_file() or ".git" in p.parts or "__pycache__" in p.parts:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            if p.name == "test_sub2api_ops.py":
                continue
            self.assertIsNone(pat.search(txt), f"Potential secret found in {p.relative_to(REPO_ROOT)}")

    def test_all_python_scripts_compile(self) -> None:
        for p in REPO_ROOT.rglob("*.py"):
            if ".git" in p.parts:
                continue
            proc = subprocess.run([sys.executable, "-m", "py_compile", str(p)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"py_compile failed for {p}: {proc.stderr}")

    def test_mihomo_compat_guard_suppresses_soft_deleted_unmapped_and_clears_alert(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import mihomo_compat_guard as mcg

        findings_sample = [
            {"unit": "u1", "cfg_path": "/c", "controller": "127.0.0.1:1", "group": "g_soft0", "port": 18315, "reason": "controller_compatible"},
            {"unit": "u1", "cfg_path": "/c", "controller": "127.0.0.1:1", "group": "g_soft1", "port": 18316, "reason": "controller_compatible"},
            {"unit": "u1", "cfg_path": "/c", "controller": "127.0.0.1:1", "group": "g_never", "port": 18317, "reason": "controller_compatible"},
        ]

        def fake_pg(sql: str):
            if "deleted_at IS NULL AND p.port" in sql:
                return []
            if "deleted_at IS NOT NULL AND p.port" in sql:
                return [
                    {"port": 18315, "soft_deleted_cnt": 2, "acct_cnt": 0},
                    {"port": 18316, "soft_deleted_cnt": 1, "acct_cnt": 1},
                ]
            return []

        with mock.patch.object(mcg, "scan_mihomo_compatible", return_value=findings_sample), \
             mock.patch.object(mcg, "pg_query_json", side_effect=fake_pg), \
             mock.patch.object(mcg, "get_host_public_ip", return_value="1.2.3.4"), \
             mock.patch.object(mcg, "_load_guard_state", return_value={"alerts": {}, "host_public_ip": "1.2.3.4", "host_ip_ts": 9999999999}), \
             mock.patch.object(mcg, "send_qq_message", return_value=(True, "ok")) as m_qq, \
             mock.patch.object(mcg, "atomic_write_json"):
            res = mcg.run_compat_guard(dry_run=False)

        actions = {f["port"]: f["action"] for f in res["findings"]}
        self.assertEqual(actions[18315], "ignored_soft_deleted_unmapped")
        self.assertEqual(actions[18316], "unmapped_in_db")
        self.assertEqual(actions[18317], "unmapped_in_db")
        self.assertTrue(res["qq_sent"])
        sent_text = m_qq.call_args[0][0]
        self.assertNotIn("18315", sent_text)
        self.assertIn("18316", sent_text)
        self.assertIn("18317", sent_text)

        # When only ignored_soft_deleted_unmapped remains, no QQ alert is sent and stale compat_alert is cleared
        state_obj = {"alerts": {"compat_alert": {"sig": "old", "ts": 1}}, "host_public_ip": "1.2.3.4", "host_ip_ts": 9999999999}
        with mock.patch.object(mcg, "scan_mihomo_compatible", return_value=[findings_sample[0]]), \
             mock.patch.object(mcg, "pg_query_json", side_effect=fake_pg), \
             mock.patch.object(mcg, "get_host_public_ip", return_value="1.2.3.4"), \
             mock.patch.object(mcg, "_load_guard_state", return_value=state_obj), \
             mock.patch.object(mcg, "send_qq_message") as m_qq_none, \
             mock.patch.object(mcg, "atomic_write_json"):
            res_clear = mcg.run_compat_guard(dry_run=False)
        self.assertFalse(res_clear["qq_sent"])
        m_qq_none.assert_not_called()
        self.assertEqual(state_obj["alerts"], {})

    def test_latency_threshold_600ms_and_failover_config_sync(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import proxy_failover as pf
        import probe as wd_probe

        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "proxy_watchdog.json"
            cfg_file.write_text(json.dumps({"latency_threshold_ms": 600}), encoding="utf-8")
            mgr = pf.ProxyFailoverManager(lambda q: [], None, watchdog_config_paths=(cfg_file,))
            self.assertEqual(mgr.latency_threshold_ms, 600)

            missing = Path(td) / "missing.json"
            mgr_default = pf.ProxyFailoverManager(lambda q: [], None, watchdog_config_paths=(missing,))
            self.assertEqual(mgr_default.latency_threshold_ms, 1000)

        p_fast = {"id": 1, "name": "fast", "status": "active", "protocol": "socks5", "host": "127.0.0.1", "port": 1001, "username": "", "password": ""}
        p_slow = {"id": 2, "name": "slow", "status": "active", "protocol": "socks5", "host": "127.0.0.1", "port": 1002, "username": "", "password": ""}

        def fake_probe_task(task):
            p, mode = task
            # trace is fast (80ms) for both; OpenAI latency decides eligibility (599ms vs 600ms)
            openai_lat = 599.0 if p["id"] == 1 else 600.0
            return {
                "proxy_id": p["id"],
                "mode": mode,
                "trace": {"ok": True, "ip": f"1.1.1.{p['id']}", "country": "US", "latency_ms": 80.0},
                "codex": {"ok": True, "http": 401, "latency_ms": openai_lat},
                "api": {"ok": True, "http": 401, "latency_ms": 150.0},
            }

        with mock.patch.object(wd_probe, "_probe_task", side_effect=fake_probe_task), \
             mock.patch.object(wd_probe, "load_cache", return_value={}), \
             mock.patch.object(wd_probe, "resolve_ip_geo", return_value={"country": "US", "region": "CA", "city": "LA", "timezone": "America/Los_Angeles"}):
            out = wd_probe.run_targeted_probes([(p_fast, "full_candidate"), (p_slow, "full_candidate")], latency_threshold_ms=600)

        self.assertTrue(out[1]["candidate_eligible"])
        self.assertEqual(out[1]["latency_ms"], 599.0)
        self.assertEqual(out[1]["openai_latency_ms"], 599.0)
        self.assertEqual(out[1]["trace_latency_ms"], 80.0)
        self.assertFalse(out[2]["candidate_eligible"])
        self.assertEqual(out[2]["openai_latency_ms"], 600.0)

    def test_qq_migration_report_prioritizes_active_source_proxies_and_shows_total(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as wd

        offline_proxies = [
            {"id": pid, "name": f"OldOffline-{pid}"}
            for pid in (80, 249, 250, 261, 272, 285, 293, 294, 306, 365)
        ] + [
            {"id": 363, "name": "Webshare · 加拿大·多伦多 #17"},
            {"id": 370, "name": "Webshare · 德国·法兰克福 #24"},
        ]
        verdict = {"decision": "APPROVE_ALL", "reason_zh": "同城健康"}
        executed = [
            {"account_id": 518, "from_proxy_id": 363, "to_proxy_id": 362, "to_exit_ip": "46.203.154.243", "new_tz": "America/Toronto", "tz_will_update": False, "platform": "openai", "to_location": "CA/Ontario/Toronto"},
            {"account_id": 609, "from_proxy_id": 363, "to_proxy_id": 362, "to_exit_ip": "46.203.154.243", "new_tz": "America/Toronto", "tz_will_update": False, "platform": "openai", "to_location": "CA/Ontario/Toronto"},
            {"account_id": 900, "from_proxy_id": 370, "to_proxy_id": 371, "to_exit_ip": "1.2.3.4", "new_tz": "Europe/Berlin", "tz_will_update": True, "platform": "openai", "to_location": "DE/Hesse/Frankfurt"},
        ]
        msg = wd.format_qq_migration_report(
            offline_proxies, verdict, executed, [], [], [], "/var/log/sub2api-proxy-watchdog/backups/b.json", "2026-12-10 14:24:01 CST"
        )
        self.assertIn("#363「Webshare · 加拿大·多伦多 #」", msg)
        self.assertIn("#370「Webshare · 德国·法兰克福 #」", msg)
        self.assertLess(msg.index("#363"), msg.index("#370"))
        self.assertNotIn("#80", msg)
        self.assertNotIn("#249", msg)
        self.assertIn("当前累计掉线代理共 12 个", msg)

        # Fallback when only failed items have from_proxy_id
        msg_fail = wd.format_qq_migration_report(
            offline_proxies, verdict, [], [{"account_id": 901, "from_proxy_id": 370, "error": "err"}], [], [], None, "2026-12-10 14:24:01 CST"
        )
        self.assertIn("#370「Webshare · 德国·法兰克福 #」", msg_fail)
        self.assertNotIn("#80", msg_fail)
        self.assertIn("当前累计掉线代理共 12 个", msg_fail)

    def test_balance_watch_skips_paused_and_errored_rates_and_alerts_upstream_errors(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "balance_watch"))
        import balance_watch as bw

        # 1. Rate watch must ignore paused (schedulable=False) and errored (status!='active') accounts,
        #    and neither alert nor record them in state["rates"].
        prev_state = {
            "tracked": {},
            "rates": {
                "178": {"resolved_rate": 0.1, "effective_rate": 0.1, "group_rate": 0.1, "peak_rate_enabled": False},
                "144": {"resolved_rate": 0.18, "effective_rate": 0.18, "group_rate": 0.18, "peak_rate_enabled": False},
                "7": {"resolved_rate": 0.12, "effective_rate": 0.12, "group_rate": 0.12, "peak_rate_enabled": False},
            },
        }
        accounts = [
            {
                "id": 178, "name": "0.15", "platform": "openai", "type": "apikey",
                "status": "active", "schedulable": False,
                "probe_status": "ok", "is_rate_fresh": True,
                "resolved_rate": 0.11, "effective_rate": 0.11, "group_rate": 0.11, "peak_rate_enabled": False,
                "bal_status": "ok", "is_unlimited": False, "remaining": 1.2, "is_bal_fresh": True,
            },
            {
                "id": 7, "name": "mo稳定", "platform": "openai", "type": "apikey",
                "status": "error", "schedulable": True,
                "error_message": "Access forbidden (403): Insufficient account balance",
                "probe_status": "ok", "is_rate_fresh": True,
                "resolved_rate": 0.2, "effective_rate": 0.2, "group_rate": 0.2, "peak_rate_enabled": False,
                "bal_status": "ok", "is_unlimited": False, "remaining": 0.5, "is_bal_fresh": True,
            },
            {
                "id": 144, "name": "015", "platform": "openai", "type": "apikey",
                "status": "active", "schedulable": True,
                "probe_status": "ok", "is_rate_fresh": True,
                "resolved_rate": 0.2, "effective_rate": 0.2, "group_rate": 0.2, "peak_rate_enabled": False,
                "rate_observed_cst": "12-14 00:03",
                "bal_status": "ok", "is_unlimited": False, "remaining": 20.0, "is_bal_fresh": True,
            },
        ]
        bal_alerts, _, _ = bw.evaluate_balance_events(accounts, prev_state, {"threshold": 5.0}, 1000)
        self.assertEqual(bal_alerts, [])

        rate_changes, new_rates = bw.evaluate_rate_events(accounts, prev_state, {"rate_watch_enabled": True})
        self.assertEqual([c["id"] for c in rate_changes], [144])
        self.assertEqual(set(new_rates.keys()), {"144"})

        # 2. First run without "upstream_errors" silently sets baseline without alerting old errors
        err_alerts_0, tracked_err_0 = bw.evaluate_upstream_errors(accounts, prev_state, {}, 1000)
        self.assertEqual(err_alerts_0, [])
        self.assertIn("7", tracked_err_0)

        # 3. Same ongoing error does not re-alert; new error (144 -> error) and non-apikey oauth are handled properly
        state_1 = {"upstream_errors": tracked_err_0}
        accounts_2 = [
            accounts[1],  # #7 unchanged error
            {
                "id": 144, "name": "015", "platform": "openai", "type": "apikey",
                "status": "error", "schedulable": False,
                "error_message": "Authentication failed (401): Invalid API key sk-secret1234567890",
                "updated_cst": "12-14 00:10",
            },
            {
                "id": 999, "name": "oauth-acct", "platform": "openai", "type": "oauth",
                "status": "error", "schedulable": False,
                "error_message": "token_revoked",
            },
        ]
        err_alerts_1, tracked_err_1 = bw.evaluate_upstream_errors(accounts_2, state_1, {}, 1300)
        self.assertEqual([e["id"] for e in err_alerts_1], [144])
        self.assertNotIn("sk-secret1234567890", err_alerts_1[0]["error_reason"])
        self.assertIn("[REDACTED]", err_alerts_1[0]["error_reason"])
        self.assertNotIn("999", tracked_err_1)

        msg = bw.format_qq_message([], [], [], 5.0, "2026-12-14 00:10:00", upstream_errors=err_alerts_1)
        self.assertIn("[Sub2API 上游报错提醒]", msg)
        self.assertIn("#144「015」", msg)
        self.assertIn("Authentication failed (401)", msg)
        self.assertNotIn("sk-secret1234567890", msg)

        # 4. Recovery removes error state so future errors alert again
        accounts_3 = [{**accounts_2[1], "status": "active", "schedulable": True, "error_message": ""}]
        err_alerts_2, tracked_err_2 = bw.evaluate_upstream_errors(accounts_3, {"upstream_errors": tracked_err_1}, {}, 1600)
        self.assertEqual(err_alerts_2, [])
        self.assertNotIn("144", tracked_err_2)

    def test_slow_ttft_filter_plan_and_qq_report(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as pw

        # 1. Filtering: skip overlapping log_ids, cooldown, already migrated, and offline-proxy accounts
        raw = [
            {"id": 101, "proxy_id": 210, "min_log_id": 1001, "max_log_id": 1005},
            {"id": 102, "proxy_id": 210, "min_log_id": 1004, "max_log_id": 1008},  # overlaps last_switched_max_log_id=1005
            {"id": 103, "proxy_id": 210, "min_log_id": 2001, "max_log_id": 2005},  # in cooldown
            {"id": 104, "proxy_id": 210, "min_log_id": 2001, "max_log_id": 2005},  # already migrated this tick
            {"id": 105, "proxy_id": 999, "min_log_id": 2001, "max_log_id": 2005},  # on confirmed offline proxy
            {"id": 106, "proxy_id": 210, "min_log_id": 2001, "max_log_id": 2005},  # brand new 5 slow after cooldown
        ]
        slow_state = {
            "102": {"last_switched_max_log_id": 1005, "last_switched_at_ts": 100},
            "103": {"last_switched_max_log_id": 1005, "last_switched_at_ts": 1950},
            "106": {"last_switched_max_log_id": 1005, "last_switched_at_ts": 100},
        }
        eligible = pw.filter_eligible_slow_ttft_accounts(
            raw,
            slow_state,
            now_ts=2000,
            cooldown_sec=900,
            excluded_account_ids={104},
            excluded_proxy_ids={999},
        )
        self.assertEqual([a["id"] for a in eligible], [101, 106])

        # 2. Planning: strictly prioritize < 200ms latency & different exit IP over >= 200ms same-city proxy
        accounts_to_move = [
            {
                "id": 808,
                "name": "acct-slow-1",
                "platform": "openai",
                "status": "active",
                "schedulable": True,
                "proxy_id": 210,
                "openai_request_timezone": "America/Los_Angeles",
                "ttft_series_ms": [21000, 22500, 25000, 23100, 24000],
                "min_ttft_ms": 21000,
                "max_ttft_ms": 25000,
                "avg_ttft_ms": 23120,
                "max_log_id": 5005,
            }
        ]
        all_proxy_state = {
            "210": {"db_status": "active", "last_known_exit_ip": "1.1.1.1", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
            "211": {"db_status": "active", "last_known_exit_ip": "1.1.1.1", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
            "212": {"db_status": "active", "last_known_exit_ip": "2.2.2.2", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
            "213": {"db_status": "active", "last_known_exit_ip": "3.3.3.3", "last_country": "US", "last_city": "San Jose", "last_timezone": "America/Los_Angeles"},
        }
        cand_probes = {
            210: {"id": 210, "name": "src", "exit_ip": "1.1.1.1", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 95.0, "openai_latency_ms": 95.0, "candidate_eligible": True},
            211: {"id": 211, "name": "same-exit-fast", "exit_ip": "1.1.1.1", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 90.0, "openai_latency_ms": 90.0, "candidate_eligible": True},
            212: {"id": 212, "name": "same-city-slow-openai", "exit_ip": "2.2.2.2", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 90.0, "trace_latency_ms": 90.0, "openai_latency_ms": 260.0, "candidate_eligible": True},
            213: {"id": 213, "name": "diff-city-fast-openai", "exit_ip": "3.3.3.3", "country": "US", "region": "CA", "city": "San Jose", "timezone": "America/Los_Angeles", "latency_ms": 140.0, "trace_latency_ms": 120.0, "openai_latency_ms": 140.0, "candidate_eligible": True},
        }
        proxy_counts = {210: 5, 211: 1, 212: 1, 213: 2}
        plan, unplaced = pw.plan_slow_ttft_migrations(
            accounts_to_move,
            [210, 211, 212, 213],
            cand_probes,
            all_proxy_state,
            proxy_counts,
            max_per_proxy=15,
            preferred_latency_ms=200,
        )
        self.assertEqual(len(unplaced), 0)
        self.assertEqual(len(plan), 1)
        # Must pick 213 (different exit IP + <200ms), NOT 210 (self), NOT 211 (same exit IP), NOT 212 (>=200ms)
        self.assertEqual(plan[0]["to_proxy_id"], 213)
        self.assertTrue(plan[0]["to_under_preferred_latency"])

        # 3. Fallback: if no <200ms different-exit candidate has capacity, falls back cleanly to 212 (>=200ms)
        plan_fb, unplaced_fb = pw.plan_slow_ttft_migrations(
            accounts_to_move,
            [210, 211, 212],
            cand_probes,
            all_proxy_state,
            proxy_counts,
            max_per_proxy=15,
            preferred_latency_ms=200,
        )
        self.assertEqual(len(unplaced_fb), 0)
        self.assertEqual(plan_fb[0]["to_proxy_id"], 212)
        self.assertFalse(plan_fb[0]["to_under_preferred_latency"])

        # 4. QQ report formatting
        msg = pw.format_qq_slow_ttft_report(
            plan,
            [],
            [],
            [],
            "/var/log/sub2api-proxy-watchdog/backups/slow-ttft-backup.json",
            "2026-12-15 16:45:00 CST",
            consecutive_count=5,
            threshold_ms=20000,
            preferred_latency_ms=200,
        )
        self.assertIn("[Sub2API 首字超时异常自动换代理]", msg)
        self.assertIn("连续 5 次请求首字延迟 > 20s", msg)
        self.assertIn("#808「acct-slow-1」", msg)
        self.assertIn("#210 -> #213", msg)
        self.assertIn("OpenAI 实测 140ms (<200ms优先)", msg)

        # 5. ops_restore supports slow_ttft_migrate rollback dry-run
        dry = ops_restore.restore_failover_migrate(
            {"action": "slow_ttft_migrate", "change_id": "chg-slow-1"},
            {"before_accounts": accounts_to_move},
            apply=False,
        )
        self.assertEqual(dry["mode"], "dry_run")
        self.assertEqual(dry["planned_restores"][0]["account_id"], 808)
        self.assertEqual(dry["planned_restores"][0]["restore_proxy_id"], 210)

    def test_preferred_5_and_hard_cap_10_proxy_balancing(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import watchdog as pw
        import proxy_failover as pf

        accts = [
            {"id": 1, "name": "a1", "platform": "openai", "status": "active", "schedulable": True, "proxy_id": 100, "openai_request_timezone": "America/Los_Angeles"},
            {"id": 2, "name": "a2", "platform": "openai", "status": "active", "schedulable": True, "proxy_id": 100, "openai_request_timezone": "America/Los_Angeles"},
        ]
        all_proxy_state = {
            "100": {"db_status": "active", "last_known_exit_ip": "9.9.9.9", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
            "201": {"db_status": "active", "last_known_exit_ip": "1.1.1.1", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles"},
            "202": {"db_status": "active", "last_known_exit_ip": "2.2.2.2", "last_country": "US", "last_city": "New York", "last_timezone": "America/New_York"},
        }
        cand_probes = {
            201: {"id": 201, "name": "LA-over5", "exit_ip": "1.1.1.1", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 150.0, "openai_latency_ms": 150.0, "candidate_eligible": True},
            202: {"id": 202, "name": "NY-under5", "exit_ip": "2.2.2.2", "country": "US", "region": "NY", "city": "New York", "timezone": "America/New_York", "latency_ms": 220.0, "openai_latency_ms": 220.0, "candidate_eligible": True},
        }
        # Tiered soft-cap balancing:
        # <200ms: 10 (soft), <400ms: 4 (soft), <600ms: 2 (hard), <1000ms: 1 (hard).
        # 201 (<200ms) has 6 (<10); 202 (<400ms) has 4 (at base cap).
        # Both accounts MUST go to 201 (fills <200ms under base cap 10 before soft overflow!).
        plan, unplaced = pw.plan_migrations(
            accts, [201, 202], cand_probes, all_proxy_state, {201: 6, 202: 4}, max_per_proxy=10, preferred_per_proxy=5
        )
        self.assertEqual(unplaced, [])
        self.assertEqual([m["to_proxy_id"] for m in plan], [201, 201])

        # Soft-cap overflow: when 201 is at 10 (ratio 1.0) and 202 is at 4 (ratio 1.0),
        # <200ms and <400ms soft caps progressively lift rather than rejecting!
        plan_ov, unplaced_ov = pw.plan_migrations(
            accts[:1], [201, 202], cand_probes, all_proxy_state, {201: 10, 202: 4}, max_per_proxy=10, preferred_per_proxy=5
        )
        self.assertEqual(unplaced_ov, [])
        self.assertEqual(plan_ov[0]["to_proxy_id"], 201)
        self.assertTrue(plan_ov[0]["to_soft_overflow"])

        # Hard tiers (<600ms cap 2, <1000ms cap 1) NEVER overflow even when full
        hard_probes = {
            301: {"id": 301, "name": "H600", "exit_ip": "3.3.3.3", "country": "US", "region": "CA", "city": "LA", "timezone": "America/Los_Angeles", "latency_ms": 500.0, "openai_latency_ms": 500.0, "candidate_eligible": True},
            302: {"id": 302, "name": "H1000", "exit_ip": "4.4.4.4", "country": "US", "region": "CA", "city": "LA", "timezone": "America/Los_Angeles", "latency_ms": 800.0, "openai_latency_ms": 800.0, "candidate_eligible": True},
        }
        hard_state = {
            "301": {"db_status": "active", "last_known_exit_ip": "3.3.3.3", "last_country": "US", "last_city": "LA", "last_timezone": "America/Los_Angeles"},
            "302": {"db_status": "active", "last_known_exit_ip": "4.4.4.4", "last_country": "US", "last_city": "LA", "last_timezone": "America/Los_Angeles"},
        }
        plan_h, unplaced_h = pw.plan_migrations(
            accts[:1], [301, 302], hard_probes, hard_state, {301: 2, 302: 1}, max_per_proxy=10, preferred_per_proxy=5
        )
        self.assertEqual(plan_h, [])
        self.assertEqual(len(unplaced_h), 1)

        # daily_relogin select_best_candidate uses the exact same tiered rules
        pick_tier0 = pf.select_best_candidate(
            accts[0], cand_probes, {"1.1.1.1": 6, "2.2.2.2": 4}, {201: 6, 202: 4},
            old_proxy_id=100, bad_proxy_ids=set(), bad_exit_ips=set(),
        )
        self.assertIsNotNone(pick_tier0)
        self.assertEqual(pick_tier0["id"], 201)

        pick_tier1 = pf.select_best_candidate(
            accts[0], cand_probes, {"1.1.1.1": 10, "2.2.2.2": 3}, {201: 10, 202: 3},
            old_proxy_id=100, bad_proxy_ids=set(), bad_exit_ips=set(),
        )
        self.assertIsNotNone(pick_tier1)
        self.assertEqual(pick_tier1["id"], 202)

        pick_ov = pf.select_best_candidate(
            accts[0], cand_probes, {"1.1.1.1": 11, "2.2.2.2": 4}, {201: 11, 202: 4},
            old_proxy_id=100, bad_proxy_ids=set(), bad_exit_ips=set(),
        )
        self.assertIsNotNone(pick_ov)
        # 201 ratio=1.10 vs 202 ratio=1.00 -> proportional overflow picks 202!
        self.assertEqual(pick_ov["id"], 202)

        pick_hard_full = pf.select_best_candidate(
            accts[0], hard_probes, {"3.3.3.3": 2, "4.4.4.4": 1}, {301: 2, 302: 1},
            old_proxy_id=100, bad_proxy_ids=set(), bad_exit_ips=set(),
        )
        self.assertIsNone(pick_hard_full)

    def test_daily_relogin_upstream_model_sync_and_report(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr

        self.assertEqual(
            dr.compute_missing_upstream_models(["gpt-6.2-astra", "gpt-6.2-sol"], ["gpt-6.2-astra", "gpt-6.3-astra"]),
            ["gpt-6.3-astra"],
        )
        self.assertEqual(
            dr.compute_missing_upstream_models(["gpt-6.2-astra", "gpt-6.3-astra"], ["gpt-6.2-astra"]),
            [],
        )

        calls: list[tuple[str, str, dict]] = []

        class FakeAdmin:
            def request(self, method: str, path: str, payload: dict | None = None):
                calls.append((method, path, dict(payload or {})))
                if "/201/" in path:
                    return {"models": ["gpt-6.2-astra", "gpt-6.3-astra"]}
                if "/202/" in path:
                    return {"models": ["gpt-6.2-astra"]}
                if "/203/" in path:
                    return {"models": []}
                raise RuntimeError("upstream_timeout")

        accts = [
            {"id": 201, "name": "stale-acct", "model_mapping_keys": ["gpt-6.2-astra"]},
            {"id": 202, "name": "fresh-acct", "model_mapping_keys": ["gpt-6.2-astra"]},
            {"id": 203, "name": "empty-upstream", "model_mapping_keys": ["gpt-6.2-astra"]},
            {"id": 204, "name": "err-acct", "model_mapping_keys": ["gpt-6.2-astra"]},
        ]

        # Dry-run: never calls apply=True
        dry_res = dr.check_and_sync_upstream_models(accts, FakeAdmin(), dry_run=True)
        self.assertEqual([r["status"] for r in dry_res], ["dry_run_would_sync", "already_synced", "upstream_empty", "sync_failed"])
        self.assertFalse(any(p.get("apply") is True for _, _, p in calls))

        # Live mode: calls apply=True ONLY for #201
        calls.clear()
        with mock.patch.object(dr, "record_change", return_value={"change_id": "chg-ms-1"}):
            live_res = dr.check_and_sync_upstream_models(accts, FakeAdmin(), dry_run=False)
        self.assertEqual([r["status"] for r in live_res], ["synced", "already_synced", "upstream_empty", "sync_failed"])
        self.assertEqual(live_res[0]["missing_models"], ["gpt-6.3-astra"])
        self.assertEqual(live_res[0].get("change_id"), "chg-ms-1")
        apply_calls = [path for _, path, p in calls if p.get("apply") is True]
        self.assertEqual(apply_calls, ["/api/v1/admin/accounts/201/models/sync-upstream"])

        summary = dr.build_summary(
            "20261216-120000",
            "2026-12-16 12:00:00 CST",
            False,
            [],
            [],
            model_sync_outcomes=live_res,
        )
        self.assertEqual(summary["counts"]["model_sync_checked"], 4)
        self.assertEqual(summary["counts"]["model_sync_applied"], 1)
        self.assertEqual(summary["counts"]["model_sync_failed"], 1)
        self.assertEqual(summary["model_sync_added_models"], ["gpt-6.3-astra"])

        report = dr.format_fallback_report(summary)
        self.assertIn("上游模型同步巡检: 共查 4 个带白名单活跃号｜自动补齐同步 1 个（补齐: gpt-6.3-astra）｜失败 1 个", report)

        docs = dr.build_attachment_docs(summary)
        ms_docs = [d for d in docs if d[1] == "model_sync"]
        self.assertEqual(len(ms_docs), 1)
        self.assertIn("模型同步记录.md", ms_docs[0][0])
        self.assertIn("#201", ms_docs[0][2])
        self.assertIn("gpt-6.3-astra", ms_docs[0][2])

    def test_slow_ttft_pause_5m_and_auto_resume_does_not_switch_proxy(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as pw

        sample_slow = [
            {
                "id": 808,
                "name": "acct-slow-1",
                "platform": "openai",
                "type": "oauth",
                "status": "active",
                "schedulable": True,
                "proxy_id": 210,
                "proxy_name": "US-LA-01",
                "ttft_series_ms": [21000, 22500, 25000, 23100, 24000],
                "min_ttft_ms": 21000,
                "max_ttft_ms": 25000,
                "avg_ttft_ms": 23120,
                "min_log_id": 5001,
                "max_log_id": 5005,
                "affected_users_raw": [
                    {"user_id": 42, "label": "alice", "email": "alice@example.com"},
                    {"user_id": 88, "label": "bob@example.com", "email": "bob@example.com"},
                    {"user_id": 42, "label": "alice", "email": "alice@example.com"},
                    {"user_id": 42, "label": "alice", "email": "alice@example.com"},
                    {"user_id": 88, "label": "bob@example.com", "email": "bob@example.com"},
                ],
            },
            {
                "id": 811,
                "name": "upstream-apikey-1",
                "platform": "openai",
                "type": "apikey",
                "status": "active",
                "schedulable": True,
                "proxy_id": None,
                "proxy_name": None,
                "ttft_series_ms": [22000, 23000, 24000, 25000, 26000],
                "min_ttft_ms": 22000,
                "max_ttft_ms": 26000,
                "avg_ttft_ms": 24000,
                "min_log_id": 6001,
                "max_log_id": 6005,
            },
        ]
        state = {
            "proxies": {
                "210": {
                    "name": "US-LA-01",
                    "last_city": "Los Angeles",
                    "last_known_exit_ip": "1.2.3.4",
                    "last_openai_latency_ms": 185.0,
                }
            },
            "slow_ttft_accounts": {},
            "slow_ttft_paused": {},
        }

        class FakePauseAdmin:
            def __init__(self) -> None:
                self.accounts = {
                    808: {"id": 808, "type": "oauth", "status": "active", "schedulable": True, "group_ids": [6], "groups": [{"id": 6, "name": "GPT X20"}]},
                    809: {"id": 809, "type": "oauth", "status": "error", "schedulable": False, "group_ids": [6], "groups": [{"id": 6, "name": "GPT X20"}]},
                    810: {"id": 810, "type": "oauth", "status": "active", "schedulable": False, "group_ids": [40], "groups": [{"id": 40, "name": "已封号"}]},
                    811: {"id": 811, "type": "apikey", "status": "active", "schedulable": True, "group_ids": [6], "groups": [{"id": 6, "name": "GPT X20"}]},
                }
                self.calls: list[tuple[str, int, bool]] = []

            def get_account(self, aid: int):
                return dict(self.accounts[aid])

            def set_schedulable(self, aid: int, sched: bool):
                self.calls.append(("set_schedulable", aid, sched))
                self.accounts[aid]["schedulable"] = sched
                return {"code": 0}

        fake_admin = FakePauseAdmin()
        ts_utc = dt.datetime(2026, 12, 16, 3, 10, 0, tzinfo=dt.timezone.utc)
        now_ts = int(ts_utc.timestamp())
        with mock.patch.object(pw, "fetch_slow_ttft_accounts", return_value=sample_slow), \
             mock.patch.object(pw, "send_qq_message", return_value=(True, "ok")) as m_qq, \
             mock.patch.object(pw, "Sub2ApiAdmin", return_value=fake_admin), \
             mock.patch.object(pw, "run_targeted_probes") as m_probe, \
             mock.patch.object(pw, "append_event"):
            res = pw.run_slow_ttft_check(
                cfg={"slow_ttft_enabled": True, "qq_target_group_id": 1108970818},
                state=state,
                proxies=[],
                ts_utc=ts_utc,
                ts_cn="2026-12-16 11:10:00 CST",
                now_ts=now_ts,
                lat_limit=600,
                blocked=set(),
                max_per_proxy=10,
                preferred_per_proxy=5,
                all_compat_ids=set(),
                host_public_ip=None,
                confirmed_offline_ids=[],
                offline_exit_ips=set(),
                already_migrated_account_ids=set(),
                shared_cand_probes={},
                dry_run=False,
            )

        self.assertEqual(res["action"], "paused")
        self.assertFalse(res["auto_switch"])
        self.assertEqual(res["pause_minutes"], 5)
        self.assertEqual(res["paused_count"], 1)
        self.assertEqual(res["alert_only_non_oauth_count"], 1)
        self.assertEqual(fake_admin.calls, [("set_schedulable", 808, False)])
        self.assertFalse(fake_admin.accounts[808]["schedulable"])
        self.assertTrue(fake_admin.accounts[811]["schedulable"])  # apikey must NOT be paused
        m_probe.assert_not_called()
        m_qq.assert_called_once()
        sent = m_qq.call_args[0][0]
        self.assertIn("[Sub2API 首字超时异常临时停用]", sent)
        self.assertIn("OAuth 账号已自动停用 5 分钟", sent)
        self.assertIn("预计 11:15 自动恢复调度", sent)
        self.assertIn("#808「acct-slow-1」", sent)
        self.assertIn("受影响用户: #42「alice」×3、#88「bob@example.com」×2", sent)
        self.assertIn("仅提醒未停用（非 OAuth 上游 API）", sent)
        self.assertIn("#811「upstream-apikey-1」", sent)

        # Also verify alert-only mode (pause_minutes=0) wording and affected users line
        alert_only_msg = pw.format_qq_slow_ttft_alert(
            [sample_slow[0]],
            state["proxies"],
            "2026-12-16 16:48:00 CST",
            pause_minutes=0,
        )
        self.assertIn("当前仅群内播报，不停用账号、不更换代理", alert_only_msg)
        self.assertIn("受影响用户: #42「alice」×3、#88「bob@example.com」×2", alert_only_msg)
        self.assertIn("已按规则仅播报不停用账号、不自动换代理", alert_only_msg)
        self.assertIn("808", state["slow_ttft_paused"])
        self.assertNotIn("811", state["slow_ttft_paused"])
        self.assertEqual(state["slow_ttft_paused"]["808"]["resume_at_ts"], now_ts + 300)

        # Before 5 minutes expire -> not resumed yet
        with mock.patch.object(pw, "append_event"):
            r_early = pw.resume_due_slow_ttft_accounts(state["slow_ttft_paused"], now_ts + 200, ts_utc, admin=fake_admin)
        self.assertEqual(r_early["due_count"], 0)
        self.assertFalse(fake_admin.accounts[808]["schedulable"])

        # Add error (#809) and quarantined (#810) due entries to ensure safety guards skip them
        state["slow_ttft_paused"]["809"] = {"account_id": 809, "resume_at_ts": now_ts + 300}
        state["slow_ttft_paused"]["810"] = {"account_id": 810, "resume_at_ts": now_ts + 300}

        # At 5 minutes -> #808 resumed, #809/#810 skipped safely
        with mock.patch.object(pw, "append_event"):
            r_due = pw.resume_due_slow_ttft_accounts(state["slow_ttft_paused"], now_ts + 300, ts_utc, admin=fake_admin)
        self.assertEqual([x["account_id"] for x in r_due["resumed"]], [808])
        self.assertTrue(fake_admin.accounts[808]["schedulable"])
        self.assertFalse(fake_admin.accounts[809]["schedulable"])
        self.assertFalse(fake_admin.accounts[810]["schedulable"])
        self.assertEqual(state["slow_ttft_paused"], {})

        # Next tick with same logs must be deduplicated
        eligible_next = pw.filter_eligible_slow_ttft_accounts(
            sample_slow, state["slow_ttft_accounts"], now_ts + 1000, cooldown_sec=900
        )
        self.assertEqual(eligible_next, [])

    def test_error_watch_deep_diagnostics_and_fallback_alert(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "error_watch"))
        import error_watch as ew

        with tempfile.TemporaryDirectory() as td:
            pstate = Path(td) / "pw_state.json"
            pstate.write_text(
                json.dumps({
                    "proxies": {
                        "210": {"name": "US-LA", "state": "offline", "phase": "offline", "last_known_exit_ip": "1.2.3.4", "last_openai_latency_ms": 999.0},
                        "211": {"name": "US-SJ", "state": "online", "phase": "normal", "last_known_exit_ip": "5.6.7.8", "last_openai_latency_ms": 180.0},
                    }
                }),
                encoding="utf-8",
            )

            def fake_pg(sql: str):
                if "FROM err_aux, svc_cnt, ok" in sql:
                    return [{
                        "service_failures": 42, "recovered_retries": 0, "client_rejects": 0,
                        "single_user_rule_rejects": 0, "http_5xx": 42, "http_429": 0,
                        "ok_requests": 100, "total_reqs": 142, "error_rate_pct": 29.58,
                    }]
                if "FROM svc_filtered e" in sql:
                    return [{
                        "platform": "openai", "status_code": 503, "upstream_status_code": None,
                        "error_phase": "internal", "error_type": "api_error", "error_owner": "platform",
                        "group_id": 15, "group_name": "全模型不降智分组", "model": "gpt-6.3-astra",
                        "count": 42, "user_count": 12, "first_seen_cst": "18:00:00", "last_seen_cst": "18:04:50",
                        "error_message": "Routing configuration unavailable", "upstream_error_message": None,
                        "account_ids": [601],
                    }]
                if "with_model_mapping_cnt" in sql:
                    return [{
                        "group_id": 15, "group_name": "全模型不降智分组", "platform": "openai",
                        "total_accts": 169, "active_sched": 169, "usable_now": 32,
                        "rate_limited_now": 98, "earliest_rl_reset_cst": "12-15 19:00",
                        "temp_unsched_now": 9, "overloaded_now": 0, "status_error_cnt": 42,
                        "status_error_still_sched_cnt": 42, "with_model_mapping_cnt": 169,
                    }]
                if "missing_model_mapping_cnt" in sql:
                    return [{
                        "group_id": 15, "model": "gpt-6.3-astra", "active_sched_cnt": 169,
                        "missing_model_mapping_cnt": 62, "usable_supporting_model_cnt": 0,
                    }]
                if "FROM accounts" in sql and "updated_at >" in sql:
                    return [{"id": 601, "proxy_id": 210, "status": "error", "error_message": "Token revoked (401)"}]
                return []

            with mock.patch.object(ew, "pg_query_json", side_effect=fake_pg), \
                 mock.patch.object(ew, "PROXY_WATCHDOG_STATE_PATH", pstate):
                ctx = ew.collect_metrics({}, dt.datetime(2026, 12, 15, 10, 5, 0, tzinfo=dt.timezone.utc))

            self.assertEqual(ctx["model_whitelist_gaps"][0]["missing_model_mapping_cnt"], 62)
            self.assertEqual(ctx["affected_group_diagnostics"][0]["rate_limited_now"], 98)
            self.assertEqual(ctx["proxy_health_summary"]["offline_proxy_count"], 1)
            self.assertEqual(ctx["proxy_health_summary"]["involved_proxies"][0]["proxy_id"], 210)

            ctx["container_status"] = {"status": "running", "restart_count": 1, "uptime_seconds": 30, "restarted_recently": True}
            fb = ew.format_fallback_alert(ctx)
            self.assertIn("[Sub2API 突发报错深度分析]", fb)
            self.assertIn("62 个活跃号漏配模型白名单", fb)
            self.assertIn("限流 98", fb)
            self.assertIn("容器刚刚重启", fb)
            self.assertIn("离线代理 1 个", fb)

        rules_txt = (REPO_ROOT / "services" / "error_watch" / "AI_ANALYSIS_RULES.md").read_text(encoding="utf-8")
        for marker in ("现象与影响", "根因深度拆解", "关键证据", "处置建议"):
            self.assertIn(marker, rules_txt)

    def test_health_check_excludes_rate_limited_from_usable_count(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "health_check"))
        import collect_status as cs
        import notify as hc_notify

        sqls: list[str] = []
        with mock.patch.object(cs, "pg_query_json", side_effect=lambda sql: (sqls.append(sql), [])[1]):
            cs.collect_db()

        totals_sql = next(s for s in sqls if "AS healthy_schedulable" in s)
        self.assertIn("type = 'oauth'", totals_sql)
        self.assertIn("AS degraded_unassigned", totals_sql)
        self.assertIn("rate_limit_reset_at IS NULL OR rate_limit_reset_at <= NOW()", totals_sql)
        self.assertIn("temp_unschedulable_until IS NULL OR temp_unschedulable_until <= NOW()", totals_sql)
        self.assertIn("overload_until IS NULL OR overload_until <= NOW()", totals_sql)
        self.assertIn("AS active_schedulable_total", totals_sql)

        snap = {
            "checked_at": "2026-12-16T13:00:00+08:00",
            "http_health": {"ok": True, "latency_ms": 65.2},
            "containers": {"core_all_running": True},
            "database": {
                "totals": {
                    "total_accounts": 356,
                    "active_schedulable_total": 284,
                    "healthy_schedulable": 171,
                    "currently_rate_limited": 111,
                    "temp_unschedulable": 2,
                    "degraded_unassigned": 49,
                    "active_paused": 5,
                    "non_active_error": 18,
                    "error_but_schedulable": 17,
                },
                "abnormal_grouped_top12": [
                    {"type": "oauth", "status": "error", "reason": "Token revoked (401)", "count": 17},
                    {"type": "apikey", "status": "error", "reason": "Insufficient balance (403)", "count": 5},
                ],
            },
        }
        msg = hc_notify.format_qq_message("WARN", False, "summary_12h_elapsed", snap, prev_sched=165)
        self.assertIn("账号盘点(OAuth): 共 356 个 ｜ 当前可用 171 个（比上次+6）", msg)
        self.assertIn("暂时限流 111 个", msg)
        self.assertIn("临时不可调度 2 个", msg)
        self.assertIn("降智 49 个", msg)
        self.assertIn("17 个号登录授权过期", msg)
        self.assertNotIn("API Key 欠费", msg)

        # Running container with Docker healthcheck 'unhealthy' while HTTP 200 -> soft container_unhealthy (NOT hard outage), names offending container
        snap_unhealthy = {
            "checked_at": "2026-12-17T22:00:10+08:00",
            "http_health": {"ok": True, "status_code": 200, "latency_ms": 53.2},
            "containers": {
                "core": [
                    {"name": "sub2api", "state": "running", "status": "Up 19 hours (healthy)"},
                    {"name": "postgres15", "state": "running", "status": "Up 19 hours (healthy)"},
                    {"name": "redis7", "state": "running", "status": "Up 19 hours (unhealthy)"},
                ],
                "core_all_running": False,
                "down_containers": [],
                "unhealthy_containers": ["redis7(unhealthy)"],
            },
            "database": snap["database"],
        }
        st_u, hard_u = hc_notify.assess_severity(snap_unhealthy, "")
        self.assertEqual(st_u, "WARN")
        self.assertFalse(hard_u)
        msg_u = hc_notify.format_qq_message(st_u, hard_u, "container_unhealthy", snap_unhealthy, prev_sched=170)
        self.assertIn("[Sub2API 容器健康检查异常]", msg_u)
        self.assertIn("redis7(unhealthy)", msg_u)

        # Actual stopped container -> hard outage, names offending container
        snap_down = dict(snap_unhealthy)
        snap_down["containers"] = {
            "core": [
                {"name": "sub2api", "state": "exited", "status": "Exited (1) 1 minute ago"},
                {"name": "postgres15", "state": "running", "status": "Up 19 hours (healthy)"},
                {"name": "redis7", "state": "running", "status": "Up 19 hours (healthy)"},
            ],
            "core_all_running": False,
            "down_containers": ["sub2api(exited)"],
            "unhealthy_containers": [],
        }
        st_d, hard_d = hc_notify.assess_severity(snap_down, "")
        self.assertEqual(st_d, "CRITICAL")
        self.assertTrue(hard_d)
        msg_d = hc_notify.format_qq_message(st_d, hard_d, "hard_service_outage", snap_down, prev_sched=170)
        self.assertIn("[Sub2API 紧急故障！服务不可用]", msg_d)
        self.assertIn("sub2api(exited)", msg_d)

        # Ensure sched_delta_exceeded and err_delta_exceeded are completely removed from health_check notify
        self.assertFalse(hasattr(hc_notify, "SCHED_DELTA_THRESHOLD"))
        self.assertFalse(hasattr(hc_notify, "ERR_DELTA_THRESHOLD"))
        notify_src = (REPO_ROOT / "services" / "health_check" / "notify.py").read_text(encoding="utf-8")
        self.assertNotIn("sched_delta_exceeded", notify_src)
        self.assertNotIn("可用账号大幅变动", notify_src)
        self.assertNotIn("err_delta_exceeded", notify_src)
        self.assertNotIn("失效账号大幅增加", notify_src)
        with tempfile.TemporaryDirectory() as td:
            snap_file = Path(td) / "latest_snapshot.json"
            state_file = Path(td) / "notify_state.json"
            snap_big_delta = {
                "checked_at": "2026-12-22T14:00:00+08:00",
                "http_health": {"ok": True, "status_code": 200, "latency_ms": 50.0},
                "containers": {"core_all_running": True, "down_containers": [], "unhealthy_containers": []},
                "database": {
                    "totals": {
                        "total_accounts": 526,
                        "active_schedulable_total": 450,  # jumped -76 from 526
                        "healthy_schedulable": 120,
                        "currently_rate_limited": 300,
                        "temp_unschedulable": 0,
                        "non_active_error": 46,  # jumped +16 from 30
                        "error_but_schedulable": 0,
                    },
                    "abnormal_grouped_top12": [],
                },
            }
            snap_file.write_text(json.dumps(snap_big_delta), encoding="utf-8")
            state_file.write_text(json.dumps({
                "last_notified_status": "WARN",
                "last_notified_hard_outage": False,
                "last_notified_schedulable": 200,
                "last_notified_pool_total": 526,
                "last_notified_error_total": 30,
                "last_notified_ts": 9999999999,
            }), encoding="utf-8")
            with mock.patch.object(hc_notify, "SNAPSHOT_PATH", snap_file), \
                 mock.patch.object(hc_notify, "STATE_PATH", state_file), \
                 mock.patch.object(hc_notify, "REPORT_PATH", Path(td) / "missing.md"), \
                 mock.patch.object(hc_notify, "send_qq_group") as m_send, \
                 mock.patch.object(sys, "argv", ["notify.py"]):
                rc = hc_notify.main()
            self.assertEqual(rc, 0)
            m_send.assert_not_called()

    def test_error_watch_low_group_usable_alert_cooldown_and_recovery(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "error_watch"))
        import error_watch as ew

        cfg = {
            "low_group_usable_enabled": True,
            "low_group_usable_groups": [6, 15],
            "low_group_usable_threshold": 50,
            "low_group_usable_recovery_threshold": 55,
            "low_group_usable_recovery_consecutive": 2,
            "low_group_usable_cooldown_minutes": 30,
            "low_group_usable_notify_recovery": True,
            "qq_target_group_id": 1108970818,
        }
        state: dict = {}
        t0 = dt.datetime(2026, 12, 22, 6, 10, 0, tzinfo=dt.timezone.utc)
        now0 = int(t0.timestamp())
        sent: list[str] = []

        def _grp(gid: int, name: str, usable: int, total: int = 446, rl: int = 300) -> dict:
            return {
                "group_id": gid, "group_name": name, "platform": "openai",
                "total_accts": total, "usable_now": usable, "rate_limited_now": rl,
                "temp_unsched_now": 5, "paused_now": 10, "error_now": 29,
                "earliest_rl_reset_cst": "12-22 14:40",
            }

        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            log_path = Path(td) / "watch.log"
            with mock.patch.object(ew, "STATE_PATH", st_path), \
                 mock.patch.object(ew, "WATCH_LOG", log_path), \
                 mock.patch.object(ew, "LOGDIR", Path(td)), \
                 mock.patch.object(ew, "send_qq", side_effect=lambda m, e, g: (sent.append(m), (True, "ok"))[1]):

                # 1. Both >= 50 -> no alert
                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 50), _grp(15, "全模型不降智分组", 135, 532)]):
                    r0 = ew.run_low_group_usable_check(cfg, state, t0, now0, {}, dry_run=False)
                self.assertEqual(r0["action"], "ok")
                self.assertEqual(len(sent), 0)

                # 2. #6 drops below 50 (49) -> alerts immediately
                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 49), _grp(15, "全模型不降智分组", 135, 532)]):
                    r1 = ew.run_low_group_usable_check(cfg, state, t0, now0 + 60, {}, dry_run=False)
                self.assertEqual(r1["action"], "alerted")
                self.assertEqual(r1["alert_group_ids"], [6])
                self.assertEqual(len(sent), 1)
                self.assertIn("[Sub2API 分组可用账号不足提醒]", sent[0])
                self.assertIn("「GPT X20」(#6): 可用 49 / 总量 446", sent[0])
                self.assertIn("最早解封 12-22 14:40", sent[0])
                self.assertNotIn("全模型不降智分组", sent[0])

                # 3. Still < 50 inside 30m cooldown -> silent; #15 newly drops -> only #15 alerts
                sent.clear()
                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 40), _grp(15, "全模型不降智分组", 48, 532)]):
                    r2 = ew.run_low_group_usable_check(cfg, state, t0, now0 + 120, {}, dry_run=False)
                self.assertEqual(r2["alert_group_ids"], [15])
                self.assertEqual(len(sent), 1)
                self.assertIn("「全模型不降智分组」(#15): 可用 48 / 总量 532", sent[0])
                self.assertNotIn("GPT X20", sent[0])

                # 4. #6 in hysteresis band (52 < 55) stays alerted; #15 hits 55 once (streak=1), then twice (streak=2 -> recovers)
                sent.clear()
                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 52), _grp(15, "全模型不降智分组", 55, 532)]):
                    r3 = ew.run_low_group_usable_check(cfg, state, t0, now0 + 180, {}, dry_run=False)
                self.assertEqual(r3["action"], "ok")
                self.assertTrue(state["low_group_usable"]["6"]["in_alert"])
                self.assertEqual(state["low_group_usable"]["15"]["recover_streak"], 1)

                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 52), _grp(15, "全模型不降智分组", 60, 532)]):
                    r4 = ew.run_low_group_usable_check(cfg, state, t0, now0 + 240, {}, dry_run=False)
                self.assertEqual(r4["action"], "recovered")
                self.assertEqual(r4["recover_group_ids"], [15])
                self.assertFalse(state["low_group_usable"]["15"]["in_alert"])
                self.assertIn("[Sub2API 分组可用账号已恢复]", sent[0])
                self.assertIn("全模型不降智分组", sent[0])

                # 5. Cooldown expired for #6 still < 50 -> re-alerts
                sent.clear()
                with mock.patch.object(ew, "collect_watched_groups", return_value=[_grp(6, "GPT X20", 35), _grp(15, "全模型不降智分组", 80, 532)]):
                    r5 = ew.run_low_group_usable_check(cfg, state, t0, now0 + 60 + 1800, {}, dry_run=False)
                self.assertEqual(r5["action"], "alerted")
                self.assertEqual(r5["alert_group_ids"], [6])
                self.assertEqual(len(sent), 1)

                # 6. Verify SQL predicate for default watched groups [6, 15]
                captured_sql: list[str] = []
                with mock.patch.object(ew, "pg_query_json", side_effect=lambda q: (captured_sql.append(q), [])[1]):
                    ew.collect_watched_groups(cfg, t0)
                self.assertIn("g.id IN (6,15)", captured_sql[0])

    def test_proxy_watchdog_hold_sig_stable_and_ai_rules_aligned(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as pw

        s1 = pw.compute_hold_sig([{"id": 10, "proxy_id": 314}, {"id": 20, "proxy_id": 314}])
        s2 = pw.compute_hold_sig([{"id": 20, "proxy_id": 314}, {"id": 10, "proxy_id": 314}])
        s3 = pw.compute_hold_sig([{"id": 10, "proxy_id": 314}, {"id": 30, "proxy_id": 314}])
        self.assertEqual(s1, s2)
        self.assertNotEqual(s1, s3)

        rules = (REPO_ROOT / "services" / "proxy_watchdog" / "AI_ARBITRATION_RULES.md").read_text(encoding="utf-8")
        self.assertIn("第一优先（分档基础容量内）", rules)
        self.assertIn("软上限渐进上提", rules)

    def test_bandwidth_watch_sustained_alert_cooldown_and_recovery(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "bandwidth_watch"))
        import bandwidth_watch as bw

        # 1. /proc/net/dev & Mbps parsing
        sample_dev = (
            "Inter-|   Receive |  Transmit\n"
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
            " ens17: 100000000 1000 0 0 0 0 0 0 200000000 2000 0 0 0 0 0 0\n"
        )
        rx_b, tx_b = bw.parse_proc_net_dev(sample_dev, "ens17")
        self.assertEqual((rx_b, tx_b), (100000000, 200000000))
        rx_m, tx_m = bw.compute_mbps(0, 0, 750_000_000, 1_125_000_000, 60.0)
        self.assertEqual(rx_m, 100.0)
        self.assertEqual(tx_m, 150.0)

        # 2. 5s sliding-window ratio state machine (150 Mbps cap, 85% = 127.5 Mbps, 180s window, >=50% triggers, <=20% recovers)
        cfg = {
            "enabled": True,
            "bandwidth_cap_mbps": 150,
            "threshold_pct": 85,
            "window_seconds": 180,
            "min_window_samples": 12,
            "saturation_ratio_pct": 50,
            "recovery_ratio_pct": 20,
            "cooldown_minutes": 20,
            "notify_recovery": True,
            "qq_target_group_id": 1108970818,
        }
        state = bw.default_state()
        sent_msgs: list[tuple[str, object]] = []

        def fake_qq(msg: str, gid: object):
            sent_msgs.append((msg, gid))
            return True, "ok"

        fake_conc = lambda: {
            "ok": True,
            "account_slots": 34,
            "active_accounts": 16,
            "user_slots": 25,
            "active_users": 8,
            "api_key_slots": 19,
            "active_api_keys": 8,
            "wait_slots": 2,
            "top_users": [
                {"user_id": 42, "label": "alice", "slots": 11},
                {"user_id": 88, "label": "bob", "slots": 7},
            ],
            "error": None,
        }
        fake_sys = lambda: {"load_1m": 3.14, "mem_used_gb": 7.2, "mem_total_gb": 15.6}

        base_ts = 1797480000
        # Brief 10s spike (2/12 = 16.7% < 50%) must NOT alert
        for idx in range(12):
            tx = 165.0 if idx in (2, 3) else 45.0
            res = bw.evaluate_bandwidth_sample(
                cfg=cfg, state=state, rx_mbps=30.0, tx_mbps=tx, dt_sec=5.0,
                now_ts=base_ts + idx * 5, ts_cn="2026-12-17 15:00:00 CST",
                host_label="154.40.41.190", interface="ens17",
                concurrency_fn=fake_conc, sys_brief_fn=fake_sys, send_qq_fn=fake_qq,
            )
        self.assertEqual(res["action"], "none")
        self.assertEqual(len(sent_msgs), 0)

        # Frequent spiky congestion (intermittent dips still cross >= 50% ratio) -> alerts!
        last_res = None
        for idx in range(12, 38):
            # 2 saturated, 1 brief dip repeating -> crosses 50% of 3-min window
            tx = 152.0 if (idx % 3 != 0) else 85.0
            last_res = bw.evaluate_bandwidth_sample(
                cfg=cfg, state=state, rx_mbps=95.0, tx_mbps=tx, dt_sec=5.0,
                now_ts=base_ts + idx * 5, ts_cn="2026-12-17 15:02:00 CST",
                host_label="154.40.41.190", interface="ens17",
                concurrency_fn=fake_conc, sys_brief_fn=fake_sys, send_qq_fn=fake_qq,
            )
        self.assertIsNotNone(last_res)
        self.assertEqual(len(sent_msgs), 1)  # triggered once, subsequent ticks throttled by 20m cooldown
        self.assertEqual(last_res["action"], "throttled_cooldown")
        alert_text, target_gid = sent_msgs[0]
        self.assertEqual(target_gid, 1108970818)
        self.assertIn("[Sub2API 服务器带宽持续跑满告警]", alert_text)
        self.assertIn("154.40.41.190 (ens17)", alert_text)
        self.assertIn("近 3 分钟打满占比", alert_text)
        self.assertIn("账号并发 34（16 个账号）｜ 用户并发 25（8 个用户）", alert_text)
        self.assertIn("#42「alice」×11、#88「bob」×7", alert_text)

        # Congestion subsides: push normal samples until 3-min window ratio <= 20% -> recovery notice
        rec_res = None
        for step in range(1, 45):
            t_now = base_ts + 38 * 5 + step * 5
            rec_res = bw.evaluate_bandwidth_sample(
                cfg=cfg, state=state, rx_mbps=25.0, tx_mbps=35.0, dt_sec=5.0,
                now_ts=t_now, ts_cn="2026-12-17 15:05:00 CST",
                host_label="154.40.41.190", interface="ens17",
                concurrency_fn=fake_conc, sys_brief_fn=fake_sys, send_qq_fn=fake_qq,
            )
            if rec_res["action"] == "recovered_notified":
                break
        self.assertIsNotNone(rec_res)
        self.assertEqual(rec_res["action"], "recovered_notified")
        self.assertFalse(state["in_saturation"])
        self.assertEqual(len(sent_msgs), 2)
        self.assertIn("[Sub2API 服务器带宽恢复正常]", sent_msgs[1][0])
        self.assertIn("账号并发 34", sent_msgs[1][0])

    def test_slow_ttft_proxy_evacuation_3_distinct_accounts_users(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as pw

        # 1. Matching edge cases
        # 1a. Same account repeated 3 times with different users -> NO trigger
        self.assertEqual(
            pw.find_distinct_account_user_match([
                {"account_id": 1, "ts": 100, "user_ids": [10]},
                {"account_id": 1, "ts": 200, "user_ids": [20]},
                {"account_id": 1, "ts": 300, "user_ids": [30]},
            ], target=3),
            [],
        )
        # 1b. 3 accounts, only 2 users -> NO trigger
        self.assertEqual(
            pw.find_distinct_account_user_match([
                {"account_id": 1, "ts": 100, "user_ids": [10]},
                {"account_id": 2, "ts": 200, "user_ids": [10]},
                {"account_id": 3, "ts": 300, "user_ids": [20]},
            ], target=3),
            [],
        )
        # 1c. Naive union has 3 users {10,20,30}, but max bipartite matching is only 2 -> NO trigger
        self.assertEqual(
            pw.find_distinct_account_user_match([
                {"account_id": 1, "ts": 100, "user_ids": [10, 20, 30]},
                {"account_id": 2, "ts": 200, "user_ids": [10]},
                {"account_id": 3, "ts": 300, "user_ids": [10]},
            ], target=3),
            [],
        )
        # 1d. Empty user_ids ignored -> NO trigger
        self.assertEqual(
            pw.find_distinct_account_user_match([
                {"account_id": 1, "ts": 100, "user_ids": [10]},
                {"account_id": 2, "ts": 200, "user_ids": [20]},
                {"account_id": 3, "ts": 300, "user_ids": []},
            ], target=3),
            [],
        )
        # 1e. Augmenting path bipartite matching succeeds -> 3 distinct accounts & 3 distinct users
        matched = pw.find_distinct_account_user_match([
            {"account_id": 1, "ts": 100, "user_ids": [10], "user_labels": {"10": "u10"}},
            {"account_id": 2, "ts": 200, "user_ids": [10, 20], "user_labels": {"10": "u10", "20": "u20"}},
            {"account_id": 3, "ts": 300, "user_ids": [20, 30], "user_labels": {"20": "u20", "30": "u30"}},
        ], target=3)
        self.assertEqual(len(matched), 3)
        self.assertEqual({m["account_id"] for m in matched}, {1, 2, 3})
        self.assertEqual({m["matched_user_id"] for m in matched}, {10, 20, 30})

        # 1f. Old event outside 60-min window does not trigger
        pe_old = {
            "407": {
                "1": {"account_id": 1, "ts": 1000, "user_ids": [10]},
                "2": {"account_id": 2, "ts": 5000, "user_ids": [20]},
                "3": {"account_id": 3, "ts": 5200, "user_ids": [30]},
            }
        }
        self.assertEqual(
            pw.evaluate_slow_ttft_proxy_triggers(pe_old, now_ts=5300, window_sec=3600, trigger_count=3),
            {},
        )

        # 2. Full end-to-end evacuation flow via run_slow_ttft_check (pause_minutes=0)
        cfg = {
            "slow_ttft_enabled": True,
            "slow_ttft_auto_switch": False,
            "slow_ttft_pause_minutes": 0,
            "slow_ttft_consecutive_count": 5,
            "slow_ttft_threshold_ms": 20000,
            "slow_ttft_preferred_latency_ms": 200,
            "slow_ttft_cooldown_minutes": 15,
            "slow_ttft_proxy_evacuate_enabled": True,
            "slow_ttft_proxy_window_minutes": 60,
            "slow_ttft_proxy_trigger_count": 3,
            "slow_ttft_proxy_cooldown_minutes": 60,
            "slow_ttft_proxy_pending_timeout_minutes": 30,
            "qq_target_group_id": 1108970818,
        }
        state = pw._empty_state()
        state["proxies"] = {
            "407": {"id": 407, "name": "Buffalo-54", "db_status": "active", "phase": "normal", "normal_fail_streak": 0, "last_known_exit_ip": "172.245.158.33", "last_country": "US", "last_city": "Buffalo", "last_timezone": "America/New_York", "last_openai_latency_ms": 635.0},
            "408": {"id": 408, "name": "Buffalo-SameExit", "db_status": "active", "phase": "normal", "normal_fail_streak": 0, "last_known_exit_ip": "172.245.158.33", "last_country": "US", "last_city": "Buffalo", "last_timezone": "America/New_York", "last_openai_latency_ms": 150.0},
            "501": {"id": 501, "name": "LA-Fast", "db_status": "active", "phase": "normal", "normal_fail_streak": 0, "last_known_exit_ip": "198.51.100.10", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles", "last_openai_latency_ms": 140.0},
        }
        proxies = [
            {"id": 407, "name": "Buffalo-54", "status": "active"},
            {"id": 408, "name": "Buffalo-SameExit", "status": "active"},
            {"id": 501, "name": "LA-Fast", "status": "active"},
        ]

        class FakeEvacAdmin:
            def __init__(self) -> None:
                self.accts = {
                    881: {"id": 881, "name": "a881", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "extra": {"openai_request_timezone": "America/New_York"}},
                    1178: {"id": 1178, "name": "a1178", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "extra": {"openai_request_timezone": "America/New_York"}},
                    862: {"id": 862, "name": "a862", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "extra": {"openai_request_timezone": "America/New_York"}},
                    900: {"id": 900, "name": "bystander-idle", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "extra": {"openai_request_timezone": "America/New_York"}},
                    901: {"id": 901, "name": "bystander-busy", "platform": "anthropic", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "extra": {}},
                }
                self.bulk_calls: list[tuple[list[int], int]] = []

            def get_account(self, aid: int):
                return json.loads(json.dumps(self.accts[aid]))

            def update_account(self, aid: int, fields: dict):
                self.accts[aid].update(fields)
                return {"code": 0}

            def bulk_update_proxy(self, aids: list[int], pid: int):
                self.bulk_calls.append((list(aids), pid))
                for aid in aids:
                    self.accts[aid]["proxy_id"] = pid
                return {"code": 0}

        fake_admin = FakeEvacAdmin()
        fake_probes = {
            408: {"id": 408, "name": "Buffalo-SameExit", "status": "active", "exit_ip": "172.245.158.33", "country": "US", "region": "NY", "city": "Buffalo", "timezone": "America/New_York", "latency_ms": 150.0, "openai_latency_ms": 150.0, "candidate_eligible": True},
            501: {"id": 501, "name": "LA-Fast", "status": "active", "exit_ip": "198.51.100.10", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 140.0, "openai_latency_ms": 140.0, "candidate_eligible": True},
        }
        all_on_407 = [
            {"id": 881, "name": "a881", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "openai_request_timezone": "America/New_York"},
            {"id": 1178, "name": "a1178", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "openai_request_timezone": "America/New_York"},
            {"id": 862, "name": "a862", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "openai_request_timezone": "America/New_York"},
            {"id": 900, "name": "bystander-idle", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "openai_request_timezone": "America/New_York"},
            {"id": 901, "name": "bystander-busy", "platform": "anthropic", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 407, "openai_request_timezone": None},
        ]

        def _slow_row(aid: int, pid: int, uid: int, ulbl: str, log_base: int) -> dict:
            return {
                "id": aid, "name": f"a{aid}", "platform": "openai", "type": "oauth",
                "status": "active", "schedulable": True, "proxy_id": pid, "proxy_name": "Buffalo-54",
                "ttft_series_ms": [30000] * 5, "min_ttft_ms": 30000, "max_ttft_ms": 30000, "avg_ttft_ms": 30000,
                "min_log_id": log_base, "max_log_id": log_base + 4,
                "affected_users_raw": [{"user_id": uid, "label": ulbl, "email": ulbl}] * 5,
            }

        ts0 = dt.datetime(2026, 12, 21, 8, 37, 0, tzinfo=dt.timezone.utc)
        now0 = int(ts0.timestamp())

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "backups"
            sent_qq: list[str] = []
            ledger_calls: list[dict] = []

            def _fake_qq(msg: str, gid=None):
                sent_qq.append(msg)
                return True, "ok"

            def _fake_probe(tasks, **kw):
                return {p["id"]: fake_probes[p["id"]] for p, _ in tasks if p["id"] in fake_probes}

            def _fake_record_change(**kw):
                ledger_calls.append(kw)
                return {"ok": True}

            def _run_tick(slow_rows, ts_utc, busy_ids):
                now_ts = int(ts_utc.timestamp())
                with mock.patch.object(pw, "BACKUP_DIR", bdir), \
                     mock.patch.object(pw, "fetch_slow_ttft_accounts", return_value=slow_rows), \
                     mock.patch.object(pw, "fetch_accounts_on_proxies", side_effect=lambda pids, cfg=None: [a for a in all_on_407 if fake_admin.accts[a["id"]]["proxy_id"] in pids]), \
                     mock.patch.object(pw, "fetch_account_counts_by_proxy", return_value={407: sum(1 for a in fake_admin.accts.values() if a["proxy_id"] == 407), 408: 1, 501: 1}), \
                     mock.patch.object(pw, "active_busy_accounts", side_effect=lambda aids: {i: 1 for i in aids if i in busy_ids}), \
                     mock.patch.object(pw, "run_targeted_probes", side_effect=_fake_probe), \
                     mock.patch.object(pw, "Sub2ApiAdmin", return_value=fake_admin), \
                     mock.patch.object(pw, "send_qq_message", side_effect=_fake_qq), \
                     mock.patch.object(pw, "record_change", side_effect=_fake_record_change), \
                     mock.patch.object(pw, "append_event"):
                    return pw.run_slow_ttft_check(
                        cfg=cfg, state=state, proxies=proxies, ts_utc=ts_utc,
                        ts_cn=ts_utc.astimezone(pw.CN).strftime("%Y-%m-%d %H:%M:%S CST"),
                        now_ts=now_ts, lat_limit=600, blocked=set(), max_per_proxy=10,
                        preferred_per_proxy=5, all_compat_ids=set(), host_public_ip=None,
                        confirmed_offline_ids=[], offline_exit_ips=set(),
                        already_migrated_account_ids=set(), shared_cand_probes={}, dry_run=False,
                    )

            # Tick 1: #881 (user 78) -> 1/3
            r1 = _run_tick([_slow_row(881, 407, 78, "u78", 100)], ts0, busy_ids={901})
            self.assertEqual(r1["proxy_evacuation"]["action"], "none")
            self.assertEqual(fake_admin.accts[881]["proxy_id"], 407)

            # Tick 2: #1178 (user 337) -> 2/3
            r2 = _run_tick([_slow_row(1178, 407, 337, "u337", 200)], ts0 + dt.timedelta(minutes=3), busy_ids={901})
            self.assertEqual(r2["proxy_evacuation"]["action"], "none")
            self.assertEqual(fake_admin.accts[1178]["proxy_id"], 407)

            # Tick 3: #862 (user 204) -> 3/3! Direct switch (Method A) evacuates ALL accounts including busy #901 onto #501 (NOT #408 same exit!)
            sent_qq.clear()
            r3 = _run_tick([_slow_row(862, 407, 204, "u204", 300)], ts0 + dt.timedelta(minutes=6), busy_ids={901})
            ev3 = r3["proxy_evacuation"]
            self.assertEqual(ev3["action"], "evacuated")
            self.assertEqual(ev3["triggered_proxy_ids"], [407])
            self.assertEqual(ev3["executed_count"], 5)
            self.assertEqual(ev3["busy_skipped_count"], 0)
            for aid in (881, 1178, 862, 900):
                self.assertEqual(fake_admin.accts[aid]["proxy_id"], 501)
                self.assertEqual(fake_admin.accts[aid]["extra"]["openai_request_timezone"], "America/Los_Angeles")
            self.assertEqual(fake_admin.accts[901]["proxy_id"], 501)  # switched directly without waiting for idle
            self.assertEqual(state["slow_ttft_proxy_pending"], {})
            self.assertIn("407", state["slow_ttft_proxy_cooldown"])
            self.assertNotIn("407", state["slow_ttft_proxy_events"])
            self.assertEqual(len(ledger_calls), 1)
            self.assertEqual(ledger_calls[0]["action"], "slow_ttft_migrate")
            self.assertEqual(len(sent_qq), 2)
            self.assertIn("已触发高延迟自动整节点换代理", sent_qq[0])
            self.assertIn("[Sub2API 高延迟代理自动换代理]", sent_qq[1])
            self.assertIn("#407", sent_qq[1])
            self.assertIn("#501", sent_qq[1])
            self.assertNotIn("正在跑流量待空闲补迁", sent_qq[1])
            self.assertIn("换代理仅对新请求生效", sent_qq[1])
            self.assertEqual(len(fake_admin.bulk_calls), 1)
            self.assertEqual(fake_admin.bulk_calls[0], ([901], 501))

            # Verify pre-existing pending entry drains immediately even while busy under Method A
            state["slow_ttft_proxy_pending"]["407"] = {
                "proxy_id": 407,
                "started_ts": int(ts0.timestamp()),
                "deadline_ts": int(ts0.timestamp()) + 1800,
                "account_ids": [901],
            }
            fake_admin.accts[901]["proxy_id"] = 407
            fake_admin.bulk_calls.clear()
            sent_qq.clear()
            r4 = _run_tick([], ts0 + dt.timedelta(minutes=7), busy_ids={901})
            ev4 = r4["proxy_evacuation"]
            self.assertEqual(ev4["action"], "evacuated")
            self.assertEqual(ev4["executed_count"], 1)
            self.assertEqual(fake_admin.accts[901]["proxy_id"], 501)
            self.assertEqual(state["slow_ttft_proxy_pending"], {})
            self.assertEqual(len(sent_qq), 1)
            self.assertIn("[Sub2API 高延迟代理补迁通知]", sent_qq[0])
            self.assertEqual(fake_admin.bulk_calls, [([901], 501)])

            # Opt-in slow_ttft_switch_wait_idle=True still defers busy accounts until idle
            cfg_wait = dict(cfg, slow_ttft_switch_wait_idle=True)
            state["slow_ttft_proxy_pending"]["407"] = {
                "proxy_id": 407,
                "started_ts": int(ts0.timestamp()),
                "deadline_ts": int(ts0.timestamp()) + 1800,
                "account_ids": [901],
            }
            fake_admin.accts[901]["proxy_id"] = 407
            with mock.patch.object(pw, "BACKUP_DIR", bdir), \
                 mock.patch.object(pw, "fetch_slow_ttft_accounts", return_value=[]), \
                 mock.patch.object(pw, "fetch_accounts_on_proxies", side_effect=lambda pids, cfg=None: [a for a in all_on_407 if fake_admin.accts[a["id"]]["proxy_id"] in pids]), \
                 mock.patch.object(pw, "fetch_account_counts_by_proxy", return_value={407: 1, 408: 1, 501: 4}), \
                 mock.patch.object(pw, "active_busy_accounts", return_value={901: 1}), \
                 mock.patch.object(pw, "run_targeted_probes", side_effect=_fake_probe), \
                 mock.patch.object(pw, "Sub2ApiAdmin", return_value=fake_admin), \
                 mock.patch.object(pw, "send_qq_message", side_effect=_fake_qq), \
                 mock.patch.object(pw, "record_change", side_effect=_fake_record_change), \
                 mock.patch.object(pw, "append_event"):
                r5 = pw.run_slow_ttft_check(
                    cfg=cfg_wait, state=state, proxies=proxies, ts_utc=ts0 + dt.timedelta(minutes=8),
                    ts_cn=(ts0 + dt.timedelta(minutes=8)).astimezone(pw.CN).strftime("%Y-%m-%d %H:%M:%S CST"),
                    now_ts=int((ts0 + dt.timedelta(minutes=8)).timestamp()), lat_limit=600, blocked=set(),
                    max_per_proxy=10, preferred_per_proxy=5, all_compat_ids=set(), host_public_ip=None,
                    confirmed_offline_ids=[], offline_exit_ips=set(),
                    already_migrated_account_ids=set(), shared_cand_probes={}, dry_run=False,
                )
            self.assertEqual(r5["proxy_evacuation"]["action"], "all_busy_pending")
            self.assertEqual(fake_admin.accts[901]["proxy_id"], 407)

    def test_daily_relogin_run_one_timeout_handling(self) -> None:
        import subprocess
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr
        import proxy_failover as pf

        timeout_err = subprocess.TimeoutExpired(cmd=["relogin_one.py"], timeout=720)
        self.assertFalse(pf.is_proxy_failover_code("runner_timeout"))
        self.assertFalse(pf.is_proxy_failover_code("timeout_after_delete"))

        with tempfile.TemporaryDirectory() as td:
            # 1. No run-state.json (e.g., stuck waiting on route.lock before deletion) -> failed, continue queue
            d1 = Path(td) / "acct-1407"
            d1.mkdir()
            with mock.patch.object(dr.subprocess, "run", side_effect=timeout_err):
                rc1, r1 = dr.run_one_relogin(1407, d1, timeout_sec=720)
            self.assertEqual(rc1, -1)
            self.assertEqual(r1["status"], "failed")
            self.assertEqual(r1["code"], "runner_timeout")

            # 2. run-state.json has current without deleted -> failed, continue queue
            d2 = Path(td) / "acct-1408"
            d2.mkdir()
            (d2 / "run-state.json").write_text(
                json.dumps({"current": {"account_id": 1408, "stage": "preflight", "deleted": False}, "results": []}),
                encoding="utf-8",
            )
            with mock.patch.object(dr.subprocess, "run", side_effect=timeout_err):
                rc2, r2 = dr.run_one_relogin(1408, d2, timeout_sec=720)
            self.assertEqual(rc2, -1)
            self.assertEqual(r2["status"], "failed")
            self.assertEqual(r2["code"], "runner_timeout")

            # 3. run-state.json has current.deleted=True -> halted, stop batch to protect record
            d3 = Path(td) / "acct-1409"
            d3.mkdir()
            (d3 / "run-state.json").write_text(
                json.dumps({"current": {"account_id": 1409, "stage": "oauth", "deleted": True}, "results": []}),
                encoding="utf-8",
            )
            with mock.patch.object(dr.subprocess, "run", side_effect=timeout_err):
                rc3, r3 = dr.run_one_relogin(1409, d3, timeout_sec=720)
            self.assertEqual(rc3, -1)
            self.assertEqual(r3["status"], "halted")
            self.assertEqual(r3["code"], "timeout_after_delete")

            # 4. run-state.json already recorded final result -> return that result
            d4 = Path(td) / "acct-1410"
            d4.mkdir()
            (d4 / "run-state.json").write_text(
                json.dumps({"current": None, "results": [{"account_id": 1410, "status": "success", "code": "ok"}]}),
                encoding="utf-8",
            )
            with mock.patch.object(dr.subprocess, "run", side_effect=timeout_err):
                rc4, r4 = dr.run_one_relogin(1410, d4, timeout_sec=720)
            self.assertEqual(rc4, -1)
            self.assertEqual(r4["status"], "success")

            # 5. Corrupt run-state.json -> fail closed (halted)
            d5 = Path(td) / "acct-1411"
            d5.mkdir()
            (d5 / "run-state.json").write_text("{corrupt", encoding="utf-8")
            with mock.patch.object(dr.subprocess, "run", side_effect=timeout_err):
                rc5, r5 = dr.run_one_relogin(1411, d5, timeout_sec=720)
            self.assertEqual(rc5, -1)
            self.assertEqual(r5["status"], "halted")
            self.assertEqual(r5["code"], "state_parse_error")

    def test_slow_ttft_single_account_switch_3_times_in_1h(self) -> None:
        import datetime as dt
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "proxy_watchdog"))
        import watchdog as pw

        # 1. Proxy change resets history; old events outside 60m window pruned
        ae: dict = {}
        t0 = dt.datetime(2026, 12, 22, 4, 0, 0, tzinfo=dt.timezone.utc)
        pw.record_slow_ttft_account_events(ae, [{"id": 1144, "proxy_id": 388, "max_log_id": 1}], int(t0.timestamp()), t0, window_sec=3600)
        pw.record_slow_ttft_account_events(ae, [{"id": 1144, "proxy_id": 388, "max_log_id": 2}], int(t0.timestamp()) + 900, t0 + dt.timedelta(minutes=15), window_sec=3600)
        # Moved to #501 -> old 2 on #388 must NOT carry over
        pw.record_slow_ttft_account_events(ae, [{"id": 1144, "proxy_id": 501, "max_log_id": 3}], int(t0.timestamp()) + 1800, t0 + dt.timedelta(minutes=30), window_sec=3600)
        self.assertEqual(pw.evaluate_slow_ttft_account_triggers(ae, now_ts=int(t0.timestamp()) + 1800, window_sec=3600, trigger_count=3), {})
        # Duplicate max_log_id ignored
        pw.record_slow_ttft_account_events(ae, [{"id": 1144, "proxy_id": 501, "max_log_id": 3}], int(t0.timestamp()) + 1900, t0 + dt.timedelta(minutes=31), window_sec=3600)
        self.assertEqual(len(ae["1144"]), 1)

        # 2. Full end-to-end single-account switch (bystander on same proxy stays untouched!)
        cfg = {
            "slow_ttft_enabled": True,
            "slow_ttft_auto_switch": False,
            "slow_ttft_pause_minutes": 0,
            "slow_ttft_consecutive_count": 5,
            "slow_ttft_threshold_ms": 20000,
            "slow_ttft_preferred_latency_ms": 200,
            "slow_ttft_cooldown_minutes": 15,
            "slow_ttft_proxy_evacuate_enabled": True,
            "slow_ttft_proxy_window_minutes": 60,
            "slow_ttft_proxy_trigger_count": 3,
            "slow_ttft_proxy_cooldown_minutes": 60,
            "slow_ttft_account_switch_enabled": True,
            "slow_ttft_account_window_minutes": 60,
            "slow_ttft_account_trigger_count": 3,
            "slow_ttft_account_pending_timeout_minutes": 30,
            "qq_target_group_id": 1108970818,
        }
        state = pw._empty_state()
        state["proxies"] = {
            "388": {"id": 388, "name": "Src-388", "db_status": "active", "phase": "normal", "normal_fail_streak": 0, "last_known_exit_ip": "198.51.100.88", "last_country": "US", "last_city": "Buffalo", "last_timezone": "America/New_York", "last_openai_latency_ms": 400.0},
            "502": {"id": 502, "name": "Fast-502", "db_status": "active", "phase": "normal", "normal_fail_streak": 0, "last_known_exit_ip": "203.0.113.52", "last_country": "US", "last_city": "Los Angeles", "last_timezone": "America/Los_Angeles", "last_openai_latency_ms": 135.0},
        }
        proxies = [
            {"id": 388, "name": "Src-388", "status": "active"},
            {"id": 502, "name": "Fast-502", "status": "active"},
        ]

        class FakeAcctSwitchAdmin:
            def __init__(self) -> None:
                self.accts = {
                    1144: {"id": 1144, "name": "a1144", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "extra": {"openai_request_timezone": "America/New_York"}},
                    1145: {"id": 1145, "name": "bystander", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "extra": {"openai_request_timezone": "America/New_York"}},
                    1146: {"id": 1146, "name": "busy-1146", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "extra": {"openai_request_timezone": "America/Los_Angeles", "live_field": "keep"}},
                }
                self.update_calls: list[tuple[int, dict]] = []
                self.bulk_calls: list[tuple[list[int], int]] = []

            def get_account(self, aid: int):
                return json.loads(json.dumps(self.accts[aid]))

            def update_account(self, aid: int, fields: dict):
                self.update_calls.append((aid, json.loads(json.dumps(fields))))
                self.accts[aid].update(fields)
                return {"code": 0}

            def bulk_update_proxy(self, aids: list[int], pid: int):
                self.bulk_calls.append((list(aids), pid))
                for aid in aids:
                    self.accts[aid]["proxy_id"] = pid
                return {"code": 0}

        fake_admin = FakeAcctSwitchAdmin()
        fake_probes = {
            502: {"id": 502, "name": "Fast-502", "status": "active", "exit_ip": "203.0.113.52", "country": "US", "region": "CA", "city": "Los Angeles", "timezone": "America/Los_Angeles", "latency_ms": 135.0, "openai_latency_ms": 135.0, "candidate_eligible": True},
        }
        all_rows = [
            {"id": 1144, "name": "a1144", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "openai_request_timezone": "America/New_York"},
            {"id": 1145, "name": "bystander", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "openai_request_timezone": "America/New_York"},
            {"id": 1146, "name": "busy-1146", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 388, "openai_request_timezone": "America/New_York"},
        ]

        def _slow(aid: int, log_base: int) -> dict:
            return {
                "id": aid, "name": f"a{aid}", "platform": "openai", "type": "oauth",
                "status": "active", "schedulable": True, "proxy_id": 388, "proxy_name": "Src-388",
                "ttft_series_ms": [28000] * 5, "min_ttft_ms": 28000, "max_ttft_ms": 28000, "avg_ttft_ms": 28000,
                "min_log_id": log_base, "max_log_id": log_base + 4,
                "affected_users_raw": [{"user_id": 99, "label": "u99", "email": "u99"}] * 5,
            }

        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "backups"
            sent_qq: list[str] = []
            ledger_calls: list[dict] = []

            def _run(rows, ts_utc, busy_ids):
                with mock.patch.object(pw, "BACKUP_DIR", bdir), \
                     mock.patch.object(pw, "fetch_slow_ttft_accounts", return_value=rows), \
                     mock.patch.object(pw, "fetch_accounts_on_proxies", side_effect=lambda pids, cfg=None: [a for a in all_rows if fake_admin.accts[a["id"]]["proxy_id"] in pids]), \
                     mock.patch.object(pw, "fetch_account_counts_by_proxy", return_value={388: 3, 502: 1}), \
                     mock.patch.object(pw, "active_busy_accounts", side_effect=lambda aids: {i: 1 for i in aids if i in busy_ids}), \
                     mock.patch.object(pw, "run_targeted_probes", side_effect=lambda tasks, **kw: {p["id"]: fake_probes[p["id"]] for p, _ in tasks if p["id"] in fake_probes}), \
                     mock.patch.object(pw, "Sub2ApiAdmin", return_value=fake_admin), \
                     mock.patch.object(pw, "send_qq_message", side_effect=lambda m, g=None: (sent_qq.append(m), (True, "ok"))[1]), \
                     mock.patch.object(pw, "record_change", side_effect=lambda **kw: (ledger_calls.append(kw), {"ok": True})[1]), \
                     mock.patch.object(pw, "append_event"):
                    return pw.run_slow_ttft_check(
                        cfg=cfg, state=state, proxies=proxies, ts_utc=ts_utc,
                        ts_cn=ts_utc.astimezone(pw.CN).strftime("%Y-%m-%d %H:%M:%S CST"),
                        now_ts=int(ts_utc.timestamp()), lat_limit=600, blocked=set(), max_per_proxy=10,
                        preferred_per_proxy=5, all_compat_ids=set(), host_public_ip=None,
                        confirmed_offline_ids=[], offline_exit_ips=set(),
                        already_migrated_account_ids=set(), shared_cand_probes={}, dry_run=False,
                    )

            # 1st & 2nd alerts for #1144 -> no switch yet
            r1 = _run([_slow(1144, 100)], t0, busy_ids=set())
            r2 = _run([_slow(1144, 200)], t0 + dt.timedelta(minutes=16), busy_ids=set())
            self.assertEqual(r1["account_switch"]["action"], "none")
            self.assertEqual(r2["account_switch"]["action"], "none")
            self.assertEqual(fake_admin.accts[1144]["proxy_id"], 388)

            # 3rd alert for #1144 inside 60m -> switches ONLY #1144 to #502; #1145 stays on #388; proxy #388 NOT cooled down
            sent_qq.clear()
            r3 = _run([_slow(1144, 300)], t0 + dt.timedelta(minutes=32), busy_ids=set())
            self.assertEqual(r3["proxy_evacuation"]["action"], "none")
            self.assertEqual(r3["account_switch"]["action"], "switched")
            self.assertEqual(r3["account_switch"]["executed_count"], 1)
            self.assertEqual(fake_admin.accts[1144]["proxy_id"], 502)
            self.assertEqual(fake_admin.accts[1144]["extra"]["openai_request_timezone"], "America/Los_Angeles")
            self.assertEqual(fake_admin.accts[1145]["proxy_id"], 388)
            self.assertNotIn("388", state["slow_ttft_proxy_cooldown"])
            self.assertNotIn("1144", state["slow_ttft_account_events"])
            self.assertEqual(len(ledger_calls), 1)
            self.assertEqual(ledger_calls[0]["action"], "slow_ttft_migrate")
            self.assertIn("已触发自动换代理", sent_qq[0])
            self.assertIn("[Sub2API 单账号首字异常自动换代理]", sent_qq[1])
            self.assertIn("#388 -> #502", sent_qq[1])

            # Busy #1146 (already in America/Los_Angeles) hits 3 alerts -> switches IMMEDIATELY via bulk_update_proxy without touching `extra`
            fake_admin.update_calls.clear()
            fake_admin.bulk_calls.clear()
            sent_qq.clear()
            _run([_slow(1146, 400)], t0 + dt.timedelta(minutes=40), busy_ids={1146})
            _run([_slow(1146, 500)], t0 + dt.timedelta(minutes=56), busy_ids={1146})
            rb = _run([_slow(1146, 600)], t0 + dt.timedelta(minutes=72), busy_ids={1146})
            self.assertEqual(rb["account_switch"]["action"], "switched")
            self.assertEqual(rb["account_switch"]["busy_skipped_count"], 0)
            self.assertEqual(state["slow_ttft_account_pending"], {})
            self.assertEqual(fake_admin.accts[1146]["proxy_id"], 502)
            self.assertEqual(fake_admin.update_calls, [])
            self.assertEqual(fake_admin.bulk_calls, [([1146], 502)])
            self.assertEqual(fake_admin.accts[1146]["extra"]["live_field"], "keep")
            self.assertIn("换代理仅对新请求生效", sent_qq[-1])
            self.assertNotIn("正在跑流量待空闲补迁", sent_qq[-1])

            # Pre-existing pending entry drains immediately on next tick even while busy
            state["slow_ttft_account_pending"]["1146"] = {
                "account_id": 1146,
                "from_proxy_id": 388,
                "started_ts": int((t0 + dt.timedelta(minutes=72)).timestamp()),
                "deadline_ts": int((t0 + dt.timedelta(minutes=102)).timestamp()),
                "triggers": [],
            }
            fake_admin.accts[1146]["proxy_id"] = 388
            sent_qq.clear()
            rf = _run([], t0 + dt.timedelta(minutes=73), busy_ids={1146})
            self.assertEqual(rf["account_switch"]["action"], "switched")
            self.assertEqual(fake_admin.accts[1146]["proxy_id"], 502)
            self.assertEqual(state["slow_ttft_account_pending"], {})
            self.assertIn("[Sub2API 单账号首字异常补迁通知]", sent_qq[0])

    def test_daily_relogin_quarantine_proxy_cleanup_and_restore(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr

        captured_sql: list[str] = []
        with mock.patch.object(dr, "pg_query_json", side_effect=lambda env, sql: (captured_sql.append(sql), [])[1]):
            dr.fetch_quarantine_accounts_with_proxy({}, free_group_id=39, banned_group_id=40)
        self.assertIn("ag.group_id IN (39,40)", captured_sql[0])
        self.assertIn("a.proxy_id IS NOT NULL", captured_sql[0])

        class FakeCleanupAdmin:
            def __init__(self) -> None:
                self.accts = {
                    701: {"id": 701, "name": "ban-proxy", "platform": "openai", "type": "oauth", "status": "error", "schedulable": False, "proxy_id": 310, "group_ids": [40]},
                    702: {"id": 702, "name": "free-proxy", "platform": "openai", "type": "oauth", "status": "active", "schedulable": False, "proxy_id": 311, "group_ids": [39]},
                    703: {"id": 703, "name": "mixed-acct", "platform": "openai", "type": "oauth", "status": "active", "schedulable": True, "proxy_id": 312, "group_ids": [6, 39]},
                    704: {"id": 704, "name": "already-none", "platform": "openai", "type": "oauth", "status": "error", "schedulable": False, "proxy_id": None, "group_ids": [40]},
                }
                self.puts: list[tuple[int, dict]] = []

            def request(self, method, path, payload=None):
                aid = int(path.rstrip("/").split("/")[-1])
                if method == "GET":
                    return dict(self.accts[aid])
                if method == "PUT":
                    self.puts.append((aid, dict(payload)))
                    if payload.get("proxy_id") == 0:
                        self.accts[aid]["proxy_id"] = None
                    return {"id": aid}
                raise AssertionError(f"Unexpected {method} {path}")

        rows = [
            {"id": 701, "name": "ban-proxy", "proxy_id": 310, "proxy_name": "LA-01", "group_ids": [40], "group_names": ["已封号"]},
            {"id": 702, "name": "free-proxy", "proxy_id": 311, "proxy_name": "LA-02", "group_ids": [39], "group_names": ["free分组"]},
            {"id": 703, "name": "mixed-acct", "proxy_id": 312, "proxy_name": "LA-03", "group_ids": [6, 39], "group_names": ["GPT X20", "free分组"]},
            {"id": 704, "name": "already-none", "proxy_id": 313, "proxy_name": "LA-04", "group_ids": [40], "group_names": ["已封号"]},
        ]

        # 1. Dry-run makes no API writes
        dry_res = dr.cleanup_quarantine_group_proxies(rows, None, quarantine_group_ids=(39, 40), dry_run=True)
        self.assertEqual({r["account_id"]: r["status"] for r in dry_res}, {
            701: "dry_run_would_clear",
            702: "dry_run_would_clear",
            703: "skipped_multi_group",
            704: "dry_run_would_clear",
        })

        # 2. Apply unbinds #701/#702 only, skips mixed #703, marks #704 already_cleared, preserves schedulable/group_ids
        fake_admin = FakeCleanupAdmin()
        with tempfile.TemporaryDirectory() as td:
            ldir = Path(td) / "ledger"
            bdir = Path(td) / "backups"
            real_record = record_change

            def _rec(**kw):
                return real_record(ledger_dir=ldir, backup_dir=bdir, **kw)

            with mock.patch.object(dr, "record_change", side_effect=_rec):
                out = dr.cleanup_quarantine_group_proxies(rows, fake_admin, quarantine_group_ids=(39, 40), dry_run=False)

            by_id = {r["account_id"]: r for r in out}
            self.assertEqual(by_id[701]["status"], "cleared")
            self.assertEqual(by_id[702]["status"], "cleared")
            self.assertEqual(by_id[703]["status"], "skipped_multi_group")
            self.assertEqual(by_id[704]["status"], "already_cleared")
            self.assertIsNone(fake_admin.accts[701]["proxy_id"])
            self.assertIsNone(fake_admin.accts[702]["proxy_id"])
            self.assertEqual(fake_admin.accts[703]["proxy_id"], 312)
            self.assertEqual(fake_admin.puts, [(701, {"proxy_id": 0}), (702, {"proxy_id": 0})])

            chg_id = by_id[701]["change_id"]
            self.assertTrue(chg_id)
            manifest = show_change(chg_id, ledger_dir=ldir)
            backup = json.loads(Path(manifest["backup_file"]).read_text(encoding="utf-8"))
            rdry = ops_restore.restore_failover_migrate(manifest, backup, apply=False)
            self.assertEqual({x["account_id"]: x["restore_proxy_id"] for x in rdry["planned_restores"]}, {701: 310, 702: 311})

            summary = dr.build_summary(
                run_id="20261222-213500",
                run_at_cst="2026-12-22 21:35:00 CST",
                dry_run=False,
                targets=[],
                outcomes=[],
                quarantine_groups={"free": {"id": 39, "name": "free分组"}, "banned": {"id": 40, "name": "已封号"}},
                proxy_cleanup_outcomes=out,
                proxy_cleanup_ran=True,
            )
            self.assertEqual(summary["counts"]["proxy_cleanup_cleared"], 2)
            self.assertEqual(summary["counts"]["proxy_cleanup_skipped_multi_group"], 1)
            report = dr.format_fallback_report(summary)
            self.assertIn("隔离分组代理清理", report)
            self.assertIn("已解绑 2 个｜混组跳过 1 个｜失败 0 个", report)
            docs = dr.build_attachment_docs(summary)
            self.assertEqual([d[0] for d in docs], ["12月22号21点35分隔离分组代理清理记录.md"])
            self.assertIn("#701", docs[0][2])
            self.assertIn("#703", docs[0][2])

    def test_proxy_capacity_tiers_and_soft_overflow(self) -> None:
        from common import proxy_capacity as pc

        self.assertEqual(pc.max_eligible_latency_ms(), 1000)
        self.assertEqual(pc.get_latency_tier(199.9), (0, 10, True))
        self.assertEqual(pc.get_latency_tier(200.0), (1, 4, True))
        self.assertEqual(pc.get_latency_tier(399.9), (1, 4, True))
        self.assertEqual(pc.get_latency_tier(400.0), (2, 2, False))
        self.assertEqual(pc.get_latency_tier(599.9), (2, 2, False))
        self.assertEqual(pc.get_latency_tier(600.0), (3, 1, False))
        self.assertEqual(pc.get_latency_tier(999.9), (3, 1, False))
        self.assertIsNone(pc.get_latency_tier(1000.0))
        self.assertIsNone(pc.get_latency_tier(-1.0))
        self.assertIsNone(pc.get_latency_tier(None))

        # Base caps enforced when allow_soft_overflow=False
        self.assertTrue(pc.evaluate_exit_capacity(150, 9, allow_soft_overflow=False)["eligible"])
        self.assertFalse(pc.evaluate_exit_capacity(150, 10, allow_soft_overflow=False)["eligible"])
        # Soft overflow allowed only for <200ms and <400ms
        self.assertTrue(pc.evaluate_exit_capacity(150, 25, allow_soft_overflow=True)["is_overflow"])
        self.assertTrue(pc.evaluate_exit_capacity(300, 9, allow_soft_overflow=True)["is_overflow"])
        self.assertFalse(pc.evaluate_exit_capacity(500, 2, allow_soft_overflow=True)["eligible"])
        self.assertFalse(pc.evaluate_exit_capacity(800, 1, allow_soft_overflow=True)["eligible"])

        # Order: <200 (10) -> <400 (4) -> <600 (2) -> <1000 (1) -> proportional overflow (<200/<400)
        lats = {1: 150.0, 2: 300.0, 3: 500.0, 4: 800.0}
        pid, ev = pc.pick_best_exit_id(
            [1, 2, 3, 4], lats.get, {1: 10, 2: 4, 3: 2, 4: 0}.get, {1: 10, 2: 4, 3: 2, 4: 0}.get, lambda _: 0
        )
        self.assertEqual(pid, 4)
        self.assertFalse(ev["is_overflow"])
        pid_ov, ev_ov = pc.pick_best_exit_id(
            [1, 2, 3, 4], lats.get, {1: 12, 2: 4, 3: 2, 4: 1}.get, {1: 12, 2: 4, 3: 2, 4: 1}.get, lambda _: 0
        )
        self.assertEqual(pid_ov, 2)
        self.assertTrue(ev_ov["is_overflow"])

    def test_relogin_engine_v2_inplace_rules_and_exports(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import relogin_engine as re_eng
        import daily_relogin as dr

        # Conditional upstream ID change + paid->free downgrade guard
        ok_chg = re_eng.evaluate_identity_update(
            {"chatgpt_account_id": "old-a", "chatgpt_user_id": "old-u", "plan_type": "plus"},
            {"chatgpt_account_id": "new-a", "chatgpt_user_id": "new-u", "plan_type": "team"},
            allow_id_change=True,
        )
        self.assertTrue(ok_chg["ok"])
        self.assertTrue(ok_chg["identity_changed"])

        blocked_dg = re_eng.evaluate_identity_update(
            {"chatgpt_account_id": "old-a", "chatgpt_user_id": "old-u", "plan_type": "team"},
            {"chatgpt_account_id": "new-a", "chatgpt_user_id": "new-u", "plan_type": "free"},
            allow_id_change=True,
        )
        self.assertFalse(blocked_dg["ok"])
        self.assertEqual(blocked_dg["code"], "plan_downgrade_blocked")

        # Strict 403 exclusion: different proxy_id, proxy_url, host:port, AND exit_ip
        excls = [{"proxy_id": 10, "proxy_url": "socks5://1.1.1.1:1080", "host": "1.1.1.1", "port": 1080, "exit_ip": "9.9.9.9"}]
        self.assertTrue(re_eng.is_403_excluded(excls, proxy_id=10, proxy_url="socks5://2.2.2.2:1080", host="2.2.2.2", port=1080, exit_ip="8.8.8.8"))
        self.assertTrue(re_eng.is_403_excluded(excls, proxy_id=11, proxy_url="socks5://2.2.2.2:1080", host="1.1.1.1", port=1080, exit_ip="8.8.8.8"))
        self.assertTrue(re_eng.is_403_excluded(excls, proxy_id=11, proxy_url="socks5://2.2.2.2:1080", host="2.2.2.2", port=1080, exit_ip="9.9.9.9"))
        self.assertFalse(re_eng.is_403_excluded(excls, proxy_id=11, proxy_url="socks5://2.2.2.2:1080", host="2.2.2.2", port=1080, exit_ip="8.8.8.8"))

        # Conflict check catches canonical email AND exact upstream (account_id, user_id) pair
        all_accts = [
            {"id": 1, "name": "target", "credentials": {"email": "a+1@example.com"}},
            {"id": 2, "name": "dup-email", "credentials": {"email": "A+1@example.com"}},
            {"id": 3, "name": "same-team-other-user", "credentials": {"email": "b@example.com", "chatgpt_account_id": "acct-t", "chatgpt_user_id": "u-other"}},
            {"id": 4, "name": "dup-pair", "credentials": {"email": "c@example.com", "chatgpt_account_id": "acct-t", "chatgpt_user_id": "u-same"}},
        ]
        c_email = re_eng.find_identity_conflicts(
            all_accts, 1, "a+1@example.com", lambda e: e.lower(), lambda a: [a["credentials"]["email"]],
            new_chatgpt_account_id="acct-t", new_chatgpt_user_id="u-same",
        )
        self.assertEqual(sorted(x["account_id"] for x in c_email), [2, 4])

        # Public summary & MD table strip sensitive fields from special_error_records
        self.assertIn("2026-12-24 08:00:00 CST", re_eng.format_created_at_cst("2026-12-24T00:00:00Z"))
        summary = dr.build_summary(
            run_id="20261224-120000",
            run_at_cst="2026-12-24 12:00:00 CST",
            dry_run=False,
            targets=[{"id": 10, "name": "u10"}],
            outcomes=[
                {"account_id": 10, "name": "u10", "status": "succeeded", "email": "u10@example.com", "identity_changed": True,
                 "old_chatgpt_account_id": "oa", "new_chatgpt_account_id": "na", "old_chatgpt_user_id": "ou", "new_chatgpt_user_id": "nu",
                 "plan_type": "plus", "extra_403_attempts": 1, "first_403_proxy_id": 100, "first_403_exit_ip": "1.1.1.1", "proxy_id": 200, "exit_ip": "2.2.2.2"},
            ],
            special_error_records=[{
                "account_id": 20, "name": "u20", "listed_email": "u20@example.com", "login_email": "u20@example.com",
                "created_at_cst": "2026-12-20 10:00:00 CST", "code": "portal_credentials_invalid", "stage": "portal_lookup",
                "material_source": "openai_oauth_reauth_configs", "conflict_accounts": [],
                "_password": "SUPER_SECRET_PASSWORD", "_mfa_secret": "SECRET_TOTP", "_mail_url": "https://secret.example/code",
            }],
        )
        self.assertEqual(summary["counts"]["identity_changed"], 1)
        self.assertEqual(summary["counts"]["retry_403"], 1)
        self.assertEqual(summary["counts"]["special_errors"], 1)
        dump = json.dumps(summary, ensure_ascii=False)
        self.assertNotIn("SUPER_SECRET_PASSWORD", dump)
        self.assertNotIn("SECRET_TOTP", dump)
        docs = dict((d[1], d[2]) for d in dr.build_attachment_docs(summary))
        self.assertIn("special_errors", docs)
        self.assertIn("identity_and_403", docs)
        self.assertNotIn("SUPER_SECRET_PASSWORD", docs["special_errors"])
        self.assertIn("后台录入时间", docs["special_errors"])

        # Timer uses rolling 2-hour cooldown after each full run completes (no fixed OnCalendar clock)
        timer_txt = (REPO_ROOT / "systemd" / "sub2api-daily-relogin.timer").read_text(encoding="utf-8")
        self.assertIn("OnUnitInactiveSec=2h", timer_txt)
        self.assertIn("OnBootSec=10min", timer_txt)
        self.assertNotIn("OnCalendar=", timer_txt)
        svc_txt = (REPO_ROOT / "systemd" / "sub2api-daily-relogin.service").read_text(encoding="utf-8")
        self.assertIn("TimeoutStartSec=28800", svc_txt)

        # Rolling full-queue deadline resolution: 0/default => None (finish whole queue before 2h cooldown starts)
        cfg_ex = json.loads((REPO_ROOT / "services" / "daily_relogin" / "config.example.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg_ex["max_runtime_seconds"], 0)
        self.assertIsNone(dr.resolve_run_deadline(None, {"max_runtime_seconds": 0}, now_mono=1000.0))
        self.assertIsNone(dr.resolve_run_deadline(0, {"max_runtime_seconds": 3600}, now_mono=1000.0))
        self.assertEqual(dr.resolve_run_deadline(45, {"max_runtime_seconds": 0}, now_mono=1000.0), 3700.0)
        self.assertEqual(dr.resolve_run_deadline(None, {"max_runtime_seconds": 1800}, now_mono=1000.0), 2800.0)

    def test_qq_bot_compose_and_templates_loopback_hardened(self) -> None:
        secrets_ex = (REPO_ROOT / "config" / "secrets.example.env").read_text(encoding="utf-8")
        self.assertIn("QQ_ONEBOT_URL=http://127.0.0.1:3000/send_group_msg", secrets_ex)
        self.assertIn(f"QQ_TARGET_GROUP_ID={ALLOWED_GROUP_ID}", secrets_ex)

        bot_dir = REPO_ROOT / "bots" / "astrbot"
        if not bot_dir.is_dir():
            # deploy_156.py intentionally excludes bots/ from /opt/sub2api-ops/releases bundles
            return

        compose_txt = (bot_dir / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("image: local/snowluma:v2.4.2", compose_txt)
        self.assertIn("pull_policy: never", compose_txt)
        self.assertIn('VNC_PASSWD=${VNC_PASSWD}', compose_txt)
        port_lines = [
            ln.strip()
            for ln in compose_txt.splitlines()
            if re.match(r'^-\s*"[^"]*:\d+"$', ln.strip())
        ]
        self.assertEqual(
            port_lines,
            [
                '- "127.0.0.1:6180:6185"',
                '- "127.0.0.1:6199:6199"',
                '- "127.0.0.1:6081:6081"',
                '- "127.0.0.1:5099:5099"',
                '- "127.0.0.1:3000:3000"',
                '- "127.0.0.1:3001:3001"',
            ],
        )

        cmd_cfg = json.loads((bot_dir / "cmd_config.example.json").read_text(encoding="utf-8"))
        self.assertTrue(cmd_cfg["platform_settings"]["enable_id_white_list"])
        self.assertEqual(cmd_cfg["platform_settings"]["id_whitelist"], [str(ALLOWED_GROUP_ID)])
        self.assertTrue(cmd_cfg["platform_settings"]["ignore_bot_self_message"])
        self.assertEqual(cmd_cfg["provider"][0]["model"], "gpt-6.1-terra")
        self.assertEqual(cmd_cfg["agent"]["config"]["model"]["provider_id"], "openai-responses/gpt-6.1-terra")
        self.assertEqual(cmd_cfg["provider_sources"][0]["key"], ["__REPLACE_WITH_SUB2API_KEY__"])
        self.assertEqual(cmd_cfg["platform"][0]["ws_reverse_token"], "__REPLACE_WITH_ONEBOT_TOKEN__")

        onebot_cfg = json.loads((bot_dir / "onebot.example.json").read_text(encoding="utf-8"))
        ws_clients = onebot_cfg["networks"]["wsClients"]
        self.assertEqual(ws_clients[0]["url"], "ws://astrbot:6199/ws")
        self.assertEqual(ws_clients[0]["accessToken"], "__REPLACE_WITH_ONEBOT_TOKEN__")

    def test_vip_account_watch_business_and_fenjue_transitions(self) -> None:
        from services.error_watch import vip_account_watch as vw

        cfg = {
            "vip_watch_enabled": True,
            "vip_watch_plan_patterns": ["business"],
            "vip_watch_account_ids": [2041],
            "vip_watch_name_patterns": ["焚诀"],
            "vip_watch_siwc_enabled": True,
            "vip_watch_error_lookback_minutes": 3,
            "vip_watch_burst_5xx_threshold": 5,
            "vip_watch_notify_rate_limit": True,
            "vip_watch_notify_recovery": True,
            "vip_watch_repeat_reminder_minutes": 0,
        }
        now_ts = 1798200000

        def mk_acct(
            aid: int,
            name: str,
            *,
            atype: str = "oauth",
            plan: str = "self_serve_business_prolite",
            status: str = "active",
            schedulable: bool = True,
            error_message: str = "",
            quality_degraded: bool = False,
            latest_quality_result: dict | None = None,
            active_group_ids: list[int] | None = None,
            active_group_names: list[str] | None = None,
            rl_reset: str | None = None,
            pool_mode: bool = False,
            recent_err_stats: dict | None = None,
            recent_ok_cnt: int = 20,
        ) -> dict:
            return {
                "id": aid,
                "name": name,
                "platform": "openai",
                "type": atype,
                "status": status,
                "schedulable": schedulable,
                "plan_type": plan,
                "chatgpt_plan_type": "",
                "pool_mode": pool_mode,
                "error_message": error_message,
                "temp_unschedulable_reason": "",
                "temp_unschedulable_until": None,
                "overload_until": None,
                "rate_limit_reset_at": rl_reset,
                "active_group_ids": [6, 15] if active_group_ids is None else active_group_ids,
                "active_group_names": ["GPT X20", "全模型不降智分组"] if active_group_names is None else active_group_names,
                "quality_degraded": quality_degraded,
                "quality_retest_after": "2026-12-25T21:30:00+08:00" if quality_degraded else None,
                "latest_quality_result": latest_quality_result,
                "recent_err_stats": recent_err_stats or {"auth_err_cnt": 0, "pool_unavail_cnt": 0, "err_5xx_cnt": 0},
                "recent_ok_cnt": recent_ok_cnt,
            }

        healthy_siwc = {
            "reachable": True,
            "http_status": 200,
            "source": "admin_status",
            "gateway_status": "ok",
            "pool": {"total": 1, "healthy": 1, "ineligible": 0, "rate_limited": 0, "usage_limit": 0, "refresh_failed": 0, "transport_error": 0},
            "accounts": [{"id": "dd2beaa74ec3", "label": "mi***k@ic***.com", "status": "healthy", "cooldown_remaining_ms": 0, "last_error": ""}],
            "error": "",
        }

        # 1. Cold start seeds baseline silently even when historical dead/degraded Business accounts exist
        t0_accounts = [
            mk_acct(2008, "old-dead-biz", status="error", error_message="Token revoked (401)"),
            mk_acct(2007, "old-deg-biz", quality_degraded=True, active_group_ids=[], active_group_names=[]),
            mk_acct(2044, "69chokers_crimp@icloud.com"),
            mk_acct(2045, "suites.sandmen-7h@icloud.com"),
            mk_acct(2041, "焚诀", atype="apikey", plan="", pool_mode=True, active_group_ids=[15], active_group_names=["全模型不降智分组"]),
        ]
        alerts0, rec0, st0, changed0, seeded0 = vw.evaluate_vip_watch(cfg, t0_accounts, healthy_siwc, None, now_ts)
        self.assertTrue(seeded0)
        self.assertTrue(changed0)
        self.assertEqual(alerts0, [])
        self.assertEqual(rec0, [])

        # 2. #2044 gets degraded (降智) AND #2045 hits 401 Token revoked -> both alert immediately
        t1_accounts = [
            t0_accounts[0],
            t0_accounts[1],
            mk_acct(
                2044,
                "69chokers_crimp@icloud.com",
                quality_degraded=True,
                active_group_ids=[],
                active_group_names=[],
                latest_quality_result={
                    "status": "failed",
                    "error_message": "state_degraded",
                    "quality_action": "groups_removed",
                    "verdict": "incorrect",
                    "reason": "带原门票续接时上游回了新的门票（x-codex-turn-state），符合降智特征",
                },
            ),
            mk_acct(
                2045,
                "suites.sandmen-7h@icloud.com",
                status="error",
                error_message="Token revoked (401): Encountered invalidated oauth token Bearer secret-tok-1234567890",
            ),
            t0_accounts[4],
        ]
        alerts1, rec1, st1, _, seeded1 = vw.evaluate_vip_watch(cfg, t1_accounts, healthy_siwc, st0, now_ts + 60)
        self.assertFalse(seeded1)
        self.assertEqual(rec1, [])
        self.assertEqual([(a["account_id"], [f["tag"] for f in a["faults"]]) for a in alerts1], [
            (2044, ["降智"]),
            (2045, ["401失效/崩溃"]),
        ])
        summary1 = vw.summarize_vip_health(t1_accounts, healthy_siwc, cfg, now_ts + 60)
        msg1 = vw.format_vip_alert_message(alerts1, summary1, "2026-12-25 20:35:00")
        self.assertIn("[Sub2API 重点账号异常告警]", msg1)
        self.assertIn("【Business｜降智】#2044", msg1)
        self.assertIn("【Business｜401失效/崩溃】#2045", msg1)
        self.assertNotIn("secret-tok-1234567890", msg1)
        self.assertIn("Business 满血可用 0/4", msg1)

        # 3. Same state on next minute does NOT spam; escalating #2044 from 降智 -> also 401 DOES alert!
        alerts2_dup, _, st2_dup, _, _ = vw.evaluate_vip_watch(cfg, t1_accounts, healthy_siwc, st1, now_ts + 120)
        self.assertEqual(alerts2_dup, [])

        t2_escalated = list(t1_accounts)
        t2_escalated[2] = mk_acct(
            2044,
            "69chokers_crimp@icloud.com",
            status="error",
            error_message="Token revoked (401): invalidated oauth token",
            quality_degraded=True,
            active_group_ids=[],
            active_group_names=[],
        )
        # Also simulate #2041 焚诀 siwc-gateway slot failing refresh (401) + Sub2API seeing No available SIWC account
        t2_escalated[4] = mk_acct(
            2041,
            "焚诀",
            atype="apikey",
            plan="",
            pool_mode=True,
            active_group_ids=[15],
            active_group_names=["全模型不降智分组"],
            recent_err_stats={"auth_err_cnt": 0, "pool_unavail_cnt": 3, "pool_unavail_sample": "503: No available SIWC account", "err_5xx_cnt": 3},
            recent_ok_cnt=0,
        )
        bad_siwc = {
            "reachable": True,
            "http_status": 200,
            "source": "admin_status",
            "gateway_status": "degraded",
            "pool": {"total": 1, "healthy": 0, "ineligible": 0, "rate_limited": 0, "usage_limit": 0, "refresh_failed": 1, "transport_error": 0},
            "accounts": [{"id": "dd2beaa74ec3", "label": "mi***k@ic***.com", "status": "refresh_failed", "cooldown_remaining_ms": 58000, "last_error": "SIWC refresh rejected sk-secretkey1234567890"}],
            "error": "",
        }
        alerts2, rec2, st2, _, _ = vw.evaluate_vip_watch(cfg, t2_escalated, bad_siwc, st2_dup, now_ts + 180)
        self.assertEqual(rec2, [])
        scopes_and_tags = [(a["scope"], a.get("account_id"), [f["tag"] for f in a["faults"]]) for a in alerts2]
        self.assertEqual(scopes_and_tags, [
            ("account", 2044, ["401失效/崩溃"]),
            ("account", 2041, ["SIWC不可用"]),
            ("siwc_gateway", None, ["Token 刷新失败(疑似401失效)"]),
        ])
        msg2 = vw.format_vip_alert_message(alerts2, vw.summarize_vip_health(t2_escalated, bad_siwc, cfg, now_ts + 180), "2026-12-25 20:37:00")
        self.assertNotIn("sk-secretkey1234567890", msg2)
        self.assertIn("【焚诀｜SIWC不可用】#2041", msg2)
        self.assertIn("【焚诀/SIWC网关｜Token 刷新失败(疑似401失效)】", msg2)

        # 4. Recovery notifies cleanly when #2041 and siwc-gateway return to healthy
        t3_recovered = list(t2_escalated)
        t3_recovered[4] = mk_acct(2041, "焚诀", atype="apikey", plan="", pool_mode=True, active_group_ids=[15], active_group_names=["全模型不降智分组"])
        alerts3, rec3, _, _, _ = vw.evaluate_vip_watch(cfg, t3_recovered, healthy_siwc, st2, now_ts + 240)
        self.assertEqual(alerts3, [])
        self.assertEqual([(r["scope"], r.get("account_id"), r["cleared_tags"]) for r in rec3], [
            ("account", 2041, ["SIWC不可用"]),
            ("siwc_gateway", None, ["Token 刷新失败(疑似401失效)"]),
        ])
        rec_msg = vw.format_vip_recovery_message(rec3, vw.summarize_vip_health(t3_recovered, healthy_siwc, cfg, now_ts + 240), "2026-12-25 20:38:00")
        self.assertIn("[Sub2API 重点账号已恢复]", rec_msg)
        self.assertIn("#2041「焚诀」", rec_msg)

    def test_relogin_paid_plan_business_and_queue_fairness_cooldown(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import relogin_engine as re_eng
        import daily_relogin as dr

        # 1. Business / structured paid plan slugs recognized; free & unknown still blocked
        for slug in ("plus", "pro", "team", "business", "enterprise", "edu", "self_serve_business_prolite", "self_serve_business", "chatgpt_team"):
            self.assertTrue(re_eng.is_paid_plan(slug), slug)
        for slug in ("", "free", "free_trial", "unknown", "guest", "free_plus"):
            self.assertFalse(re_eng.is_paid_plan(slug), slug)

        # Business -> free downgrade must be blocked by evaluate_identity_update
        dg = re_eng.evaluate_identity_update(
            {"chatgpt_account_id": "a1", "chatgpt_user_id": "u1", "plan_type": "self_serve_business_prolite"},
            {"chatgpt_account_id": "a1", "chatgpt_user_id": "u1", "plan_type": "free"},
            allow_id_change=True,
        )
        self.assertFalse(dg["ok"])
        self.assertEqual(dg["code"], "plan_downgrade_blocked")

        # The ID-change policy applies equally to work and personal accounts.
        # Historical IDs must not become allowed_workspace_id in automatic login.
        self.assertEqual(
            re_eng.resolve_expected_workspace(
                {"plan_type": "self_serve_business_prolite", "chatgpt_account_id": "ws-biz-1"},
                allow_upstream_id_change=True,
            ),
            "",
        )
        self.assertEqual(
            re_eng.resolve_expected_workspace(
                {"plan_type": "team", "chatgpt_account_id": "ws-team-1"},
                allow_upstream_id_change=True,
            ),
            "",
        )
        # Ordinary Plus/Pro personal accounts (even with Personal organization_id) keep unpinned
        # when allow_upstream_id_change=True, and pin only when allow_upstream_id_change=False
        self.assertEqual(
            re_eng.resolve_expected_workspace(
                {"plan_type": "plus", "organization_id": "org-personal-123", "chatgpt_account_id": "acct-plus-1"},
                allow_upstream_id_change=True,
            ),
            "",
        )
        self.assertEqual(
            re_eng.resolve_expected_workspace(
                {"plan_type": "", "organization_id": "org-personal-123", "chatgpt_account_id": "ws-org-1"},
                allow_upstream_id_change=True,
            ),
            "",
        )
        self.assertEqual(
            re_eng.resolve_expected_workspace(
                {"plan_type": "plus", "organization_id": "org-personal-123", "chatgpt_account_id": "acct-plus-1"},
                allow_upstream_id_change=False,
            ),
            "acct-plus-1",
        )

        for plan in ("team", "business", "enterprise", "edu", "self_serve_business_prolite", "plus", "pro", "free"):
            with self.subTest(plan=plan):
                previous = {"plan_type": plan, "chatgpt_account_id": "historical-workspace", "organization_id": "historical-org"}
                self.assertEqual(re_eng.resolve_expected_workspace(previous, allow_upstream_id_change=True), "")
                self.assertEqual(re_eng.resolve_expected_workspace(previous, allow_upstream_id_change=False), "historical-workspace")
        self.assertEqual(re_eng.resolve_expected_workspace({"account_id": "fallback-id"}, allow_upstream_id_change=False), "fallback-id")
        self.assertEqual(re_eng.resolve_expected_workspace(None, allow_upstream_id_change=False), "")
        changed_work_identity = re_eng.evaluate_identity_update(
            {"plan_type": "self_serve_business_prolite", "chatgpt_account_id": "historical-workspace", "chatgpt_user_id": "historical-user"},
            {"plan_type": "self_serve_business_prolite", "chatgpt_account_id": "current-workspace", "chatgpt_user_id": "current-user"},
            allow_id_change=True,
        )
        self.assertTrue(changed_work_identity["ok"])
        self.assertTrue(changed_work_identity["identity_changed"])

        # 2. Preflight credential partitioning avoids wasting worker time on missing creds
        #    while respecting DB otp_url and relogin.json mailbox fallback
        raw_targets = [
            {"id": 2025, "name": "no-cfg", "has_reauth_cfg": False, "has_pw": False, "has_totp": False, "has_otp_url": False, "cred_email": "nocfg@example.com"},
            {"id": 2024, "name": "cfg-empty", "has_reauth_cfg": True, "has_pw": True, "has_totp": False, "has_otp_url": False, "reauth_login_email": "empty@example.com"},
            {"id": 2023, "name": "cfg-mailbox-file", "has_reauth_cfg": True, "has_pw": False, "has_totp": False, "has_otp_url": False, "reauth_login_email": "mb@example.com"},
            {"id": 2022, "name": "cfg-pw-totp", "has_reauth_cfg": True, "has_pw": True, "has_totp": True, "has_otp_url": False, "reauth_login_email": "ok@example.com"},
            {"id": 2021, "name": "cfg-db-otp", "has_reauth_cfg": True, "has_pw": False, "has_totp": False, "has_otp_url": True, "reauth_login_email": "otp@example.com"},
        ]
        eligible, missing = dr.partition_missing_credentials(raw_targets, mailboxes={"mb@example.com": "https://mail.example/box"})
        self.assertEqual([t["id"] for t in eligible], [2023, 2022, 2021])
        self.assertEqual([m["account_id"] for m in missing], [2025, 2024])
        self.assertTrue(all(m["code"] == "credentials_missing" and m["preflight_skipped_worker"] for m in missing))

        # 3. Cold-start seed from latest-summary.json places sticky/mailbox blockers on cooldown immediately
        now_ts = dr._parse_ts("2026-12-26 11:00:00 CST")
        hist_summary = {
            "run_id": "20261226-100000",
            "run_at_cst": "2026-12-26 10:00:00 CST",
            "dry_run": False,
            "failed_groups": [
                {"code": "portal_credentials_invalid", "stage": "mailbox_lookup", "accounts": [{"account_id": 1889}]},
                {"code": "existing_identity_conflict", "stage": "preflight", "accounts": [{"account_id": 1776}]},
                {"code": "mailbox", "stage": "email_otp_resent", "accounts": [{"account_id": 1510}]},
                {"code": "credentials_missing", "stage": "preflight", "accounts": [{"account_id": 2025}]},
                {"code": "route_retest_failed", "stage": "login_verified", "accounts": [{"account_id": 1273}]},
            ],
        }
        seeded = dr.seed_queue_state_from_summary(hist_summary, sticky_cooldown_hours=24, mailbox_cooldown_hours=12)
        self.assertNotIn("2025", seeded["accounts"])
        self.assertGreater(seeded["accounts"]["1889"]["cooldown_until_ts"], now_ts)
        self.assertGreater(seeded["accounts"]["1776"]["cooldown_until_ts"], now_ts)
        self.assertGreater(seeded["accounts"]["1510"]["cooldown_until_ts"], now_ts)
        self.assertEqual(seeded["accounts"]["1273"]["cooldown_until_ts"], 0.0)

        # 4. Fair ordering & config-update cooldown bypass:
        #    - #1889 (cooldown) skipped
        #    - #1776 (reauth_updated_at AFTER last_attempt_ts) breaks cooldown -> prioritized in bucket 0!
        #    - #1510 (mailbox cooldown) skipped
        #    - #1200 (never attempted / deferred) prioritized ahead of #1273 (recent transient failure)
        #    - #1100 (deferred) also ahead of #1273
        plan_targets = [
            {"id": 1889, "name": "pci", "reauth_updated_at": "2026-12-20T00:00:00Z"},
            {"id": 1776, "name": "fixed-conflict", "reauth_updated_at": "2026-12-26T02:30:00Z"},  # 10:30 CST > 10:00 CST
            {"id": 1510, "name": "slow-mb", "reauth_updated_at": "2026-12-20T00:00:00Z"},
            {"id": 1273, "name": "transient-fail", "reauth_updated_at": "2026-12-20T00:00:00Z"},
            {"id": 1200, "name": "fresh-1200", "reauth_updated_at": "2026-12-20T00:00:00Z"},
            {"id": 1100, "name": "fresh-1100", "reauth_updated_at": "2026-12-20T00:00:00Z"},
        ]
        ordered, skipped = dr.plan_relogin_queue(plan_targets, seeded, now_ts=now_ts, ignore_cooldown=False)
        self.assertEqual([t["id"] for t in ordered], [1776, 1200, 1100, 1273])
        self.assertEqual(sorted(s["account_id"] for s in skipped), [1510, 1889])
        self.assertTrue(all(s["code"] == "failure_cooldown" for s in skipped))

        # ignore_cooldown=True runs skipped blockers at the back of the queue (bucket 2)
        ordered_force, skipped_force = dr.plan_relogin_queue(plan_targets, seeded, now_ts=now_ts, ignore_cooldown=True)
        self.assertEqual(skipped_force, [])
        self.assertEqual([t["id"] for t in ordered_force][:4], [1776, 1200, 1100, 1273])
        self.assertEqual(set(t["id"] for t in ordered_force[4:]), {1889, 1510})

        # 5. State updates after run: succeeded/moved_banned cleared, transient streak>=3 cools down, deferred stays priority 0
        st_after = dr.update_queue_state_after_run(
            seeded,
            [
                {"account_id": 1776, "status": "succeeded"},
                {"account_id": 1200, "status": "moved_banned"},
                {"account_id": 1100, "status": "deferred_timeout"},
                {"account_id": 1273, "status": "failed", "code": "route_retest_failed", "stage": "login_verified"},
                {"account_id": 1889, "status": "skipped", "code": "failure_cooldown"},
            ],
            now_ts=now_ts + 600,
            sticky_cooldown_hours=24,
            mailbox_cooldown_hours=12,
            transient_repeat_cooldown_hours=4,
            active_error_ids={1100, 1273, 1889, 1510},
        )
        self.assertNotIn("1776", st_after["accounts"])
        self.assertNotIn("1200", st_after["accounts"])
        self.assertNotIn("1100", st_after["accounts"])
        self.assertEqual(st_after["accounts"]["1273"]["fail_streak"], 2)
        self.assertEqual(st_after["accounts"]["1273"]["cooldown_until_ts"], 0.0)
        # 3rd consecutive transient failure triggers 4h short cooldown
        st_after2 = dr.update_queue_state_after_run(
            st_after,
            [{"account_id": 1273, "status": "failed", "code": "route_retest_failed", "stage": "login_verified"}],
            now_ts=now_ts + 1200,
            transient_repeat_cooldown_hours=4,
        )
        self.assertEqual(st_after2["accounts"]["1273"]["fail_streak"], 3)
        self.assertEqual(st_after2["accounts"]["1273"]["cooldown_until_ts"], now_ts + 1200 + 4 * 3600)

        # 6. Summary & fallback report reflect skipped_cooldown & preflight_missing_credentials cleanly
        summary = dr.build_summary(
            run_id="20261226-110000",
            run_at_cst="2026-12-26 11:00:00 CST",
            dry_run=False,
            targets=raw_targets,
            outcomes=missing + skipped + [{"account_id": 1200, "name": "fresh-1200", "status": "succeeded"}],
        )
        self.assertEqual(summary["counts"]["skipped_cooldown"], 2)
        self.assertEqual(summary["counts"]["preflight_missing_credentials"], 2)
        rep = dr.format_fallback_report(summary)
        self.assertIn("失败冷却暂跳过: 2 个", rep)

        # 7. relogin_engine must use fast per-account read-only DB lookup instead of full-list GET OPS/accounts
        eng_src = (REPO_ROOT / "services" / "daily_relogin" / "relogin_engine.py").read_text(encoding="utf-8")
        self.assertNotIn('c.request("GET", b.OPS + "/accounts")', eng_src)
        self.assertIn("openai_oauth_reauth_tasks", eng_src)
        self.assertIn("account_token_guard_v2_accounts", eng_src)

    def test_business_vip_401_auto_relogin_queue_guards_and_formatting(self) -> None:
        import inspect
        from common import vip_relogin_queue as vq
        from services.error_watch import vip_account_watch as vw
        sys.path.insert(0, str(REPO_ROOT / "services" / "error_watch"))
        import error_watch as ew
        sys.path.insert(0, str(REPO_ROOT / "services" / "daily_relogin"))
        import daily_relogin as dr
        import relogin_engine as re_eng

        cfg = {
            "vip_watch_plan_patterns": ["business"],
            "vip_watch_account_ids": [2041],
            "vip_watch_name_patterns": ["焚诀"],
            "vip_watch_auto_relogin_enabled": True,
            "vip_watch_auto_relogin_cooldown_minutes": 30,
            "vip_watch_auto_relogin_max_attempts_per_24h": 4,
        }
        now_ts = 1798261500

        def mk_biz(aid: int, *, status: str = "error", err: str = "Token revoked (401): invalidated oauth token",
                   plan: str = "self_serve_business_prolite", atype: str = "oauth", pool: bool = False,
                   has_cfg: bool = True, has_pw: bool = True, has_totp: bool = True, has_otp: bool = False,
                   email: str = "biz@icloud.com", reauth_upd: str | None = None, name: str | None = None) -> dict:
            return {
                "id": aid,
                "name": name or email,
                "platform": "openai",
                "type": atype,
                "status": status,
                "schedulable": True,
                "plan_type": plan,
                "chatgpt_plan_type": "",
                "email": email,
                "pool_mode": pool,
                "has_reauth_cfg": has_cfg,
                "reauth_login_email": email if has_cfg else "",
                "reauth_updated_at": reauth_upd,
                "has_pw": has_pw,
                "has_totp": has_totp,
                "has_otp_url": has_otp,
                "error_message": err,
                "active_group_ids": [6, 15],
                "active_group_names": ["GPT X20", "全模型不降智分组"],
            }

        # 1. Strict candidate eligibility: Business OAuth 401 with local creds ONLY
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2048), cfg), (True, "eligible"))
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2047, has_pw=False, has_totp=False, has_otp=True), cfg), (True, "eligible"))
        self.assertEqual(
            vw.is_business_401_relogin_candidate(
                mk_biz(2046, has_pw=False, has_totp=False, email="mb@icloud.com"),
                cfg,
                mailbox_emails={"mb@icloud.com"},
            ),
            (True, "eligible"),
        )
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2025, has_cfg=False, has_pw=False, has_totp=False), cfg), (False, "credentials_missing"))
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2048, err="403 account_deactivated"), cfg), (False, "confirmed_ban"))
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2048, status="active", err=""), cfg), (False, "not_error"))
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(1200, plan="plus"), cfg), (False, "not_business"))
        self.assertEqual(vw.is_business_401_relogin_candidate(mk_biz(2041, name="焚诀", plan="", atype="apikey", pool=True), cfg), (False, "not_business"))

        # 2. Planning enforces 30m cooldown, 24h cap, relogin_queue_state cooldown (bypassing stale unknown_plan), and pending dedup
        accounts = [
            mk_biz(2048, email="a2048@icloud.com"),
            mk_biz(2047, email="a2047@icloud.com"),
            mk_biz(2046, email="a2046@icloud.com"),
            mk_biz(2025, has_cfg=False, has_pw=False, has_totp=False, email="a2025@icloud.com"),
        ]
        relogin_qstate = {
            "accounts": {
                # Stale pre-fix unknown_plan must NOT block Business #2048
                "2048": {"last_attempt_ts": now_ts - 3600, "last_code": "unknown_plan", "cooldown_until_ts": now_ts + 72000},
                # Active portal_credentials_invalid MUST block #2047
                "2047": {"last_attempt_ts": now_ts - 3600, "last_code": "portal_credentials_invalid", "cooldown_until_ts": now_ts + 72000},
            }
        }
        due1, auto1, skip1 = vw.plan_vip_auto_relogin(
            cfg,
            accounts,
            prev_vip_state={},
            now_ts=now_ts,
            relogin_queue_state=relogin_qstate,
            pending_queue_ids={2046},
        )
        self.assertEqual([d["account_id"] for d in due1], [2048])
        skip_map = {s["account_id"]: s["reason"] for s in skip1}
        self.assertEqual(skip_map[2047], "relogin_cooldown:portal_credentials_invalid")
        self.assertEqual(skip_map[2046], "already_queued")
        self.assertEqual(skip_map[2025], "credentials_missing")

        # Next minute: #2048 is blocked by 30-min trigger cooldown
        due2, auto2, skip2 = vw.plan_vip_auto_relogin(
            cfg,
            [mk_biz(2048)],
            prev_vip_state={"auto_relogin": auto1},
            now_ts=now_ts + 60,
        )
        self.assertEqual(due2, [])
        self.assertEqual(skip2[0]["reason"], "trigger_cooldown")

        # After 4 attempts within 24h: 5th attempt hits daily_cap_reached even after 30m cooldown
        capped_state = {"auto_relogin": {"2048": {"last_trigger_ts": now_ts - 3600, "trigger_timestamps_24h": [now_ts - 14400, now_ts - 10800, now_ts - 7200, now_ts - 3600]}}}
        due_cap, _, skip_cap = vw.plan_vip_auto_relogin(cfg, [mk_biz(2048)], prev_vip_state=capped_state, now_ts=now_ts)
        self.assertEqual(due_cap, [])
        self.assertEqual(skip_cap[0]["reason"], "daily_cap_reached")

        # 3. Cross-process priority queue FIFO enqueue / list / pop(exclude_ids) / remove
        with tempfile.TemporaryDirectory() as td:
            qpath = Path(td) / "vip-priority-queue.json"
            added = vq.enqueue_vip_relogin([
                {"account_id": 2048, "name": "a2048", "reason": "business_401"},
                {"account_id": 2047, "name": "a2047", "reason": "business_401"},
            ], queue_path=qpath, now_ts=1000.0)
            self.assertEqual(added, [2048, 2047])
            self.assertEqual([x["account_id"] for x in vq.list_vip_relogin_items(queue_path=qpath)], [2047, 2048])
            popped = vq.pop_vip_relogin_items(queue_path=qpath, max_items=1, exclude_ids={2047})
            self.assertEqual([x["account_id"] for x in popped], [2048])
            self.assertEqual([x["account_id"] for x in vq.list_vip_relogin_items(queue_path=qpath)], [2047])
            self.assertEqual(vq.remove_vip_relogin_ids([2047], queue_path=qpath), 1)
            self.assertEqual(vq.list_vip_relogin_items(queue_path=qpath), [])

        # 4. Alert note + result formatting + systemd unit & engine preemption signature
        sample_alerts = [{
            "scope": "account",
            "category": "Business",
            "account_id": 2048,
            "name": "a2048@icloud.com",
            "schedulable": True,
            "active_group_names": ["GPT X20"],
            "faults": [{"fault_kind": "error", "tag": "401失效/崩溃", "detail": "Token revoked (401)"}],
        }]
        note_started = ew._build_vip_auto_relogin_note(sample_alerts, due1, skip1, "started")
        self.assertIn("已立即触发 Business 401 自动补登（#2048）", note_started)
        note_preempt = ew._build_vip_auto_relogin_note(sample_alerts, due1, skip1, "preempt_queued")
        self.assertIn("优先插队队列", note_preempt)

        res_msg = dr.format_vip_relogin_result_message(
            [
                {"account_id": 2048, "name": "a2048@icloud.com", "status": "succeeded", "plan_type": "self_serve_business_prolite", "proxy_id": 220, "old_proxy_id": 220, "proxy_name": "US-LA", "exit_ip": "1.2.3.4", "latency_ms": 145.2},
                {"account_id": 2047, "name": "a2047@icloud.com", "status": "moved_banned", "raw_code": "account_deactivated", "target_group_name": "已封号"},
            ],
            preempted=True,
            ts_cst="2026-12-26 13:15:00 CST",
        )
        self.assertIn("[Sub2API Business 401 优先插队补登结果]", res_msg)
        self.assertIn("#2048", res_msg)
        self.assertIn("沿用代理 #220", res_msg)
        self.assertIn("确认封禁(account_deactivated)", res_msg)

        sig = inspect.signature(re_eng.run_relogin_batch)
        self.assertIn("vip_pop_fn", sig.parameters)
        self.assertIn("on_vip_result_fn", sig.parameters)

        vip_svc = (REPO_ROOT / "systemd" / "sub2api-vip-relogin.service").read_text(encoding="utf-8")
        self.assertIn("--vip-queue-only", vip_svc)
        self.assertIn("TimeoutStartSec=900", vip_svc)


if __name__ == "__main__":
    unittest.main()
