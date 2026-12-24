#!/usr/bin/env python3
"""Inspect all Mihomo instances for silent COMPATIBLE (DIRECT) fallback and enforce Sub2API proxy deactivation/alerts."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))

from common.ledger import record_change
from common_ops import Sub2ApiAdmin, pg_query_json
from geoip_tz import atomic_write_json
from qq_notify import send_qq_message

CN = dt.timezone(dt.timedelta(hours=8))
LOG_DIR = Path("/var/log/sub2api-proxy-watchdog")
GUARD_STATE_PATH = LOG_DIR / "compat-guard-state.json"


def _load_guard_state() -> dict[str, Any]:
    if not GUARD_STATE_PATH.exists():
        return {"alerts": {}, "host_public_ip": None, "host_ip_ts": 0}
    try:
        data = json.loads(GUARD_STATE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("alerts", {})
            data.setdefault("host_public_ip", None)
            data.setdefault("host_ip_ts", 0)
            return data
    except Exception:
        pass
    return {"alerts": {}, "host_public_ip": None, "host_ip_ts": 0}


def get_host_public_ip(guard_state: dict[str, Any] | None = None, now_ts: int | None = None) -> str | None:
    now_ts = now_ts or int(dt.datetime.now(dt.timezone.utc).timestamp())
    if guard_state and guard_state.get("host_public_ip") and (now_ts - int(guard_state.get("host_ip_ts") or 0)) < 3600:
        return guard_state["host_public_ip"]
    try:
        proc = subprocess.run(
            ["curl", "-sS", "--max-time", "4", "https://1.1.1.1/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            timeout=6,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.startswith("ip="):
                    ip_val = line.split("=", 1)[1].strip()
                    if ip_val:
                        if guard_state is not None:
                            guard_state["host_public_ip"] = ip_val
                            guard_state["host_ip_ts"] = now_ts
                        return ip_val
    except Exception:
        pass
    return guard_state.get("host_public_ip") if guard_state else None


def _inspect_controller_proxies(ctrl: str, secret: str) -> dict[str, Any]:
    req = urllib.request.Request(f"http://{ctrl}/proxies")
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    with urllib.request.urlopen(req, timeout=4) as resp:
        return json.loads(resp.read(4 * 1024 * 1024).decode("utf-8")).get("proxies", {})


def _inspect_provider_cache(home: str, cfg: dict[str, Any]) -> list[str]:
    provs: dict[str, list[str]] = {}
    for pname, pinfo in (cfg.get("proxy-providers") or {}).items():
        if not isinstance(pinfo, dict):
            continue
        rel = str(pinfo.get("path") or "").lstrip("./")
        fpath = os.path.join(home, rel) if rel else ""
        if fpath and os.path.isfile(fpath):
            try:
                pdata = yaml.safe_load(open(fpath, encoding="utf-8")) or {}
                provs[pname] = [str(x.get("name") or "") for x in (pdata.get("proxies") or []) if isinstance(x, dict)]
            except Exception:
                provs[pname] = []
        else:
            provs[pname] = []

    compat_groups: list[str] = []
    for g in cfg.get("proxy-groups") or []:
        if not isinstance(g, dict) or g.get("type") != "select" or not g.get("use"):
            continue
        flt = g.get("filter") or ""
        names: list[str] = []
        for u in g.get("use") or []:
            names.extend(provs.get(u, []))
        matched = [n for n in names if not flt or re.search(flt, n)]
        if not matched:
            compat_groups.append(str(g.get("name") or ""))
    return compat_groups


def scan_mihomo_compatible() -> list[dict[str, Any]]:
    units_out = subprocess.check_output(
        ["systemctl", "list-units", "*mihomo*", "--no-legend", "--no-pager"],
        text=True,
        timeout=10,
    ).splitlines()

    findings: list[dict[str, Any]] = []
    for line in units_out:
        parts = line.split()
        if not parts:
            continue
        unit = parts[0]
        if unit == "mihomo.service":
            continue
        cat = subprocess.check_output(["systemctl", "cat", unit, "--no-pager"], text=True, timeout=10)
        m = re.search(r"ExecStart=.*?-d\s+(\S+)\s+-f\s+(\S+)", cat)
        if not m:
            continue
        home, cfg_path = m.group(1), m.group(2)
        if not os.path.isfile(cfg_path):
            continue
        cfg = yaml.safe_load(open(cfg_path, encoding="utf-8")) or {}
        ctrl = str(cfg.get("external-controller") or "").strip()
        secret = str(cfg.get("secret") or "").strip()

        compat_groups: dict[str, str] = {}
        if ctrl:
            try:
                pdata = _inspect_controller_proxies(ctrl, secret)
                for gname, ginfo in pdata.items():
                    if ginfo.get("type") == "Selector":
                        g_all = ginfo.get("all") or []
                        g_now = ginfo.get("now")
                        if g_now == "COMPATIBLE" or g_all == ["COMPATIBLE"] or not g_all:
                            compat_groups[gname] = "controller_compatible"
            except Exception as exc:
                findings.append({
                    "unit": unit,
                    "cfg_path": cfg_path,
                    "controller": ctrl,
                    "group": None,
                    "port": None,
                    "reason": f"controller_unreachable:{type(exc).__name__}",
                })
                continue
        elif cfg.get("proxy-providers") and cfg.get("proxy-groups"):
            for gname in _inspect_provider_cache(home, cfg):
                compat_groups[gname] = "provider_filter_empty"

        if not compat_groups:
            continue

        group_to_ports: dict[str, list[int]] = {}
        for lst in cfg.get("listeners") or []:
            if not isinstance(lst, dict):
                continue
            pg = str(lst.get("proxy") or "")
            if pg in compat_groups and lst.get("port"):
                group_to_ports.setdefault(pg, []).append(int(lst["port"]))

        for gname, reason in sorted(compat_groups.items()):
            ports = group_to_ports.get(gname) or [None]
            for port in ports:
                findings.append({
                    "unit": unit,
                    "cfg_path": cfg_path,
                    "controller": ctrl or None,
                    "group": gname,
                    "port": port,
                    "reason": reason,
                })
    return findings


def run_compat_guard(
    dry_run: bool = False,
    qq_target_group_id: int | None = 1108970818,
    ts_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    ts_utc = ts_utc or dt.datetime.now(dt.timezone.utc)
    now_ts = int(ts_utc.timestamp())
    ts_cn = ts_utc.astimezone(CN).strftime("%Y-%m-%d %H:%M:%S")
    gstate = _load_guard_state()
    host_ip = get_host_public_ip(gstate, now_ts)

    findings = scan_mihomo_compatible()
    ports = sorted({int(f["port"]) for f in findings if f.get("port") is not None})

    db_by_port: dict[int, list[dict[str, Any]]] = {}
    soft_deleted_by_port: dict[int, dict[str, int]] = {}
    if ports:
        in_sql = ",".join(str(p) for p in ports)
        rows = pg_query_json(
            "SELECT p.id, p.name, p.host, p.port, p.status, "
            "(SELECT COUNT(*)::int FROM accounts a WHERE a.deleted_at IS NULL AND a.proxy_id = p.id) AS acct_cnt "
            "FROM proxies p "
            f"WHERE p.deleted_at IS NULL AND p.port IN ({in_sql}) "
            "ORDER BY p.port, p.id"
        )
        for r in rows:
            db_by_port.setdefault(int(r["port"]), []).append(r)

        del_rows = pg_query_json(
            "SELECT p.port, COUNT(*)::int AS soft_deleted_cnt, "
            "COALESCE(SUM((SELECT COUNT(*)::int FROM accounts a WHERE a.deleted_at IS NULL AND a.proxy_id = p.id)), 0)::int AS acct_cnt "
            "FROM proxies p "
            f"WHERE p.deleted_at IS NOT NULL AND p.port IN ({in_sql}) "
            "GROUP BY p.port"
        )
        for r in del_rows:
            soft_deleted_by_port[int(r["port"])] = {
                "soft_deleted_cnt": int(r["soft_deleted_cnt"]),
                "acct_cnt": int(r["acct_cnt"]),
            }

    disabled_proxies: list[dict[str, Any]] = []
    awaiting_migration: list[dict[str, Any]] = []
    offline_proxy_ids: set[int] = set()
    all_compat_proxy_ids: set[int] = set()
    enriched: list[dict[str, Any]] = []

    admin: Sub2ApiAdmin | None = None
    for f in findings:
        port = f.get("port")
        matches = db_by_port.get(int(port), []) if port is not None else []
        if not matches:
            sd = soft_deleted_by_port.get(int(port)) if port is not None else None
            if sd and sd["soft_deleted_cnt"] > 0 and sd["acct_cnt"] == 0:
                action = "ignored_soft_deleted_unmapped"
                acct_cnt = 0
            else:
                action = "unmapped_in_db"
                acct_cnt = sd["acct_cnt"] if sd else 0
            enriched.append({**f, "proxy_id": None, "proxy_status": None, "acct_cnt": acct_cnt, "action": action})
            continue

        for pr in matches:
            pid = int(pr["id"])
            acct_cnt = int(pr["acct_cnt"])
            status = str(pr["status"])
            all_compat_proxy_ids.add(pid)
            if status == "active":
                offline_proxy_ids.add(pid)

            action = "already_inactive"
            if status == "active":
                if acct_cnt == 0:
                    if dry_run:
                        action = "would_disable_inactive"
                    else:
                        if admin is None:
                            admin = Sub2ApiAdmin()
                        cur = admin.get_proxy(pid)
                        if cur.get("status") == "active":
                            admin.update_proxy(pid, {"status": "inactive"})
                            ver = admin.get_proxy(pid)
                            if ver.get("status") != "inactive":
                                raise RuntimeError(f"proxy_disable_verify_failed:{pid}")
                            action = "disabled_inactive"
                            disabled_proxies.append({
                                "id": pid,
                                "name": pr["name"],
                                "port": port,
                                "unit": f["unit"],
                                "group": f["group"],
                            })
                            offline_proxy_ids.discard(pid)
                else:
                    action = "awaiting_account_migration"
                    awaiting_migration.append({
                        "id": pid,
                        "name": pr["name"],
                        "port": port,
                        "acct_cnt": acct_cnt,
                        "unit": f["unit"],
                        "group": f["group"],
                    })

            enriched.append({
                **f,
                "proxy_id": pid,
                "proxy_name": pr["name"],
                "proxy_status": status,
                "acct_cnt": acct_cnt,
                "action": action,
            })

    if disabled_proxies and not dry_run:
        try:
            record_change(
                actor="mihomo_compat_guard",
                action="disable_compatible_proxies",
                summary_zh=f"检测到 Mihomo 退化为 COMPATIBLE 直连且无绑定账号，已停用代理 {', '.join('#' + str(x['id']) for x in disabled_proxies)}",
                items=disabled_proxies,
            )
        except Exception:
            pass

    alert_items = [e for e in enriched if e.get("action") in ("disabled_inactive", "awaiting_account_migration", "unmapped_in_db", "would_disable_inactive") or e.get("group") is None]
    qq_sent = False
    qq_detail = None
    if alert_items and not dry_run:
        sig_payload = [
            {"u": e["unit"], "g": e["group"], "p": e["port"], "pid": e["proxy_id"], "act": e["action"], "cnt": e["acct_cnt"]}
            for e in alert_items
        ]
        sig = hashlib.sha256(json.dumps(sig_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]
        prev = gstate["alerts"].get("compat_alert") or {}
        if prev.get("sig") != sig or (now_ts - int(prev.get("ts") or 0)) >= 3600:
            lines = [f"[Mihomo COMPATIBLE 直连退化巡检告警] {ts_cn}"]
            for e in alert_items[:15]:
                if e.get("proxy_id") is not None:
                    lines.append(
                        f"- {e['unit']} 组 `{e['group']}` (:{e['port']}) -> 代理 #{e['proxy_id']}「{e.get('proxy_name')}」"
                        f" | 绑定账号={e['acct_cnt']} | 处理={e['action']}"
                    )
                else:
                    lines.append(f"- {e['unit']} 组 `{e.get('group')}` (:{e.get('port')}) | 原因={e['reason']} | 处理={e['action']}")
            if len(alert_items) > 15:
                lines.append(f"... 另有 {len(alert_items) - 15} 条")
            qq_sent, qq_detail = send_qq_message("\n".join(lines), qq_target_group_id)
            if qq_sent:
                gstate["alerts"]["compat_alert"] = {"sig": sig, "ts": now_ts}

    if not alert_items and not dry_run:
        gstate["alerts"].pop("compat_alert", None)

    if not dry_run:
        LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write_json(GUARD_STATE_PATH, gstate)

    return {
        "checked_at": ts_utc.isoformat(),
        "dry_run": dry_run,
        "host_public_ip": host_ip,
        "findings_count": len(enriched),
        "findings": enriched,
        "disabled_proxies": disabled_proxies,
        "awaiting_migration": awaiting_migration,
        "offline_proxy_ids": sorted(offline_proxy_ids),
        "all_compat_proxy_ids": sorted(all_compat_proxy_ids),
        "qq_sent": qq_sent,
        "qq_detail": qq_detail,
    }


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--qq-group", type=int, default=1108970818)
    args = parser.parse_args()
    out = run_compat_guard(dry_run=args.dry_run, qq_target_group_id=args.qq_group)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
