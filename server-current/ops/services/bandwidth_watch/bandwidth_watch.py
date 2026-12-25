#!/usr/bin/env python3
"""High-frequency (5s) sliding-window server bandwidth saturation monitor with live Sub2API concurrency QQ alerts."""
from __future__ import annotations

import argparse
import datetime as dt
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

OPS_ROOT = Path(__file__).resolve().parents[2]
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))
WATCHDOG_DIR = OPS_ROOT / "services" / "proxy_watchdog"
if str(WATCHDOG_DIR) not in sys.path:
    sys.path.insert(0, str(WATCHDOG_DIR))

from common.qq_notify import send_qq_group
from common_ops import RedisRO, pg_query_json

WORKDIR = Path(__file__).resolve().parent
CONFIG_PATH = next(
    (
        p
        for p in (
            Path("/etc/sub2api-ops/bandwidth_watch.json"),
            WORKDIR / "config.json",
            WORKDIR / "config.example.json",
        )
        if p.is_file()
    ),
    WORKDIR / "config.example.json",
)
LOG_DIR = Path("/var/log/sub2api-bandwidth-watch")
STATE_PATH = LOG_DIR / "state.json"
LATEST_PATH = LOG_DIR / "latest.json"
EVENTS_LOG = LOG_DIR / "events.jsonl"
LOCK_PATH = Path("/run/sub2api-bandwidth-watch.lock")
CN = dt.timezone(dt.timedelta(hours=8))


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def default_state() -> dict[str, Any]:
    return {
        "last_sample": None,
        "window_samples": [],
        "in_saturation": False,
        "saturation_started_ts": 0,
        "last_alert_ts": 0,
        "alert_count_in_episode": 0,
    }


def load_state(state_path: Path | None = None) -> dict[str, Any]:
    sp = state_path or STATE_PATH
    base = default_state()
    if not sp.exists():
        return base
    try:
        data = json.loads(sp.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            base.update(data)
            if not isinstance(base.get("window_samples"), list):
                base["window_samples"] = []
    except Exception:
        pass
    return base


def append_event(event: dict[str, Any], events_path: Path | None = None) -> None:
    ep = events_path or EVENTS_LOG
    ep.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(ep, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def detect_default_interface(route_text: str | None = None) -> str:
    """Detect default outbound network interface from /proc/net/route or ip route."""
    if route_text is None:
        proc_route = Path("/proc/net/route")
        if proc_route.is_file():
            try:
                route_text = proc_route.read_text(encoding="utf-8")
            except Exception:
                route_text = ""
    if route_text:
        for line in route_text.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "00000000":
                return parts[0]
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=5)
        for line in out.splitlines():
            toks = line.split()
            if "dev" in toks:
                idx = toks.index("dev")
                if idx + 1 < len(toks):
                    return toks[idx + 1]
    except Exception:
        pass
    return "eth0"


def parse_proc_net_dev(text: str, interface: str) -> tuple[int, int]:
    """Parse (rx_bytes, tx_bytes) for an interface from /proc/net/dev content."""
    target = interface.strip()
    for line in text.splitlines():
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() != target:
            continue
        cols = rest.split()
        if len(cols) >= 9:
            return int(cols[0]), int(cols[8])
    raise RuntimeError(f"interface_not_found:{target}")


def read_nic_bytes(interface: str) -> tuple[int, int]:
    text = Path("/proc/net/dev").read_text(encoding="utf-8")
    return parse_proc_net_dev(text, interface)


def detect_host_label(cfg: dict[str, Any], interface: str) -> str:
    explicit = str(cfg.get("host_label") or "").strip()
    if explicit:
        return explicit
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", interface], text=True, timeout=5)
        for line in out.splitlines():
            toks = line.split()
            if "inet" in toks:
                idx = toks.index("inet")
                if idx + 1 < len(toks):
                    return toks[idx + 1].split("/")[0]
    except Exception:
        pass
    return socket.gethostname()


def compute_mbps(rx1: int, tx1: int, rx2: int, tx2: int, dt_sec: float) -> tuple[float, float]:
    if dt_sec <= 0:
        return 0.0, 0.0
    d_rx = max(0, int(rx2) - int(rx1))
    d_tx = max(0, int(tx2) - int(tx1))
    rx_mbps = round(d_rx * 8.0 / dt_sec / 1e6, 2)
    tx_mbps = round(d_tx * 8.0 / dt_sec / 1e6, 2)
    return rx_mbps, tx_mbps


def sample_bandwidth_mbps(
    interface: str,
    last_sample: dict[str, Any] | None,
    now_ts: float,
    *,
    fallback_seconds: float = 2.0,
    max_bridge_seconds: float = 30.0,
) -> tuple[float, float, float, dict[str, Any]]:
    """Measure rx/tx Mbps since last_sample if recent (<= max_bridge_seconds), else take a live short sample."""
    rx_now, tx_now = read_nic_bytes(interface)
    if (
        isinstance(last_sample, dict)
        and last_sample.get("interface") == interface
        and last_sample.get("ts") is not None
    ):
        dt_sec = float(now_ts) - float(last_sample["ts"])
        prev_rx = int(last_sample.get("rx_bytes") or 0)
        prev_tx = int(last_sample.get("tx_bytes") or 0)
        if 1.0 <= dt_sec <= max_bridge_seconds and rx_now >= prev_rx and tx_now >= prev_tx:
            rx_mbps, tx_mbps = compute_mbps(prev_rx, prev_tx, rx_now, tx_now, dt_sec)
            return (
                rx_mbps,
                tx_mbps,
                round(dt_sec, 1),
                {"interface": interface, "ts": now_ts, "rx_bytes": rx_now, "tx_bytes": tx_now},
            )

    wait_s = max(0.5, min(10.0, float(fallback_seconds)))
    t0 = time.monotonic()
    time.sleep(wait_s)
    rx_after, tx_after = read_nic_bytes(interface)
    dt_real = max(0.1, time.monotonic() - t0)
    rx_mbps, tx_mbps = compute_mbps(rx_now, tx_now, rx_after, tx_after, dt_real)
    ts_after = now_ts + dt_real
    return (
        rx_mbps,
        tx_mbps,
        round(dt_real, 1),
        {"interface": interface, "ts": ts_after, "rx_bytes": rx_after, "tx_bytes": tx_after},
    )


def _scan_redis_pattern(client: Any, pattern: str, max_keys: int = 5000) -> list[str]:
    cursor = "0"
    keys: list[str] = []
    while True:
        res = client.command("SCAN", cursor, "MATCH", pattern, "COUNT", 500)
        cursor = str(res[0])
        keys.extend(str(k) for k in (res[1] or []))
        if cursor == "0" or len(keys) >= max_keys:
            break
    return keys


def _resolve_user_labels(user_ids: list[int]) -> dict[int, str]:
    if not user_ids:
        return {}
    ids_sql = ",".join(str(int(uid)) for uid in sorted(set(user_ids)))
    try:
        rows = pg_query_json(
            "SELECT id, COALESCE(NULLIF(BTRIM(username), ''), NULLIF(BTRIM(email), ''), 'user#' || id::text) AS label "
            f"FROM users WHERE id IN ({ids_sql})"
        )
        return {int(r["id"]): str(r.get("label") or f"user#{r['id']}") for r in rows}
    except Exception:
        return {}


def collect_sub2api_concurrency() -> dict[str, Any]:
    """Read live Sub2API concurrency slots from Redis (read-only)."""
    out: dict[str, Any] = {
        "ok": False,
        "account_slots": 0,
        "active_accounts": 0,
        "user_slots": 0,
        "active_users": 0,
        "api_key_slots": 0,
        "active_api_keys": 0,
        "wait_slots": 0,
        "top_users": [],
        "error": None,
    }
    client = None
    try:
        client = RedisRO()
        conc_keys = _scan_redis_pattern(client, "concurrency:*")
        wait_keys = _scan_redis_pattern(client, "wait:*")

        acct_counts: dict[str, int] = {}
        user_counts: dict[int, int] = {}
        key_counts: dict[str, int] = {}

        for k in conc_keys:
            if k.startswith("concurrency:account:"):
                aid = k.split(":", 2)[2]
                cnt = int(client.command("ZCARD", k) or 0)
                if cnt > 0:
                    acct_counts[aid] = acct_counts.get(aid, 0) + cnt
            elif k.startswith("concurrency:live:account:"):
                aid = k.split(":", 3)[3]
                cnt = int(client.command("ZCARD", k) or 0)
                if cnt > 0:
                    acct_counts[aid] = acct_counts.get(aid, 0) + cnt
            elif k.startswith("concurrency:user:"):
                uid_str = k.split(":", 2)[2]
                cnt = int(client.command("ZCARD", k) or 0)
                if cnt > 0 and uid_str.isdigit():
                    uid = int(uid_str)
                    user_counts[uid] = user_counts.get(uid, 0) + cnt
            elif k.startswith("concurrency:api_key:"):
                kid = k.split(":", 2)[2]
                cnt = int(client.command("ZCARD", k) or 0)
                if cnt > 0:
                    key_counts[kid] = key_counts.get(kid, 0) + cnt

        wait_total = 0
        for wk in wait_keys:
            if wk.startswith(("wait:account:", "wait:user:")):
                val = client.command("GET", wk)
                if val is not None and str(val).isdigit():
                    wait_total += int(val)

        top_raw = sorted(user_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        labels = _resolve_user_labels([uid for uid, _ in top_raw])
        top_users = [
            {"user_id": uid, "label": labels.get(uid, f"user#{uid}"), "slots": slots}
            for uid, slots in top_raw
        ]

        out.update(
            {
                "ok": True,
                "account_slots": sum(acct_counts.values()),
                "active_accounts": len(acct_counts),
                "user_slots": sum(user_counts.values()),
                "active_users": len(user_counts),
                "api_key_slots": sum(key_counts.values()),
                "active_api_keys": len(key_counts),
                "wait_slots": wait_total,
                "top_users": top_users,
            }
        )
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}:{str(exc)[:120]}"
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
    return out


def collect_system_brief() -> dict[str, Any]:
    load_1m = None
    mem_used_gb = None
    mem_total_gb = None
    try:
        load_1m = round(float(Path("/proc/loadavg").read_text(encoding="utf-8").split()[0]), 2)
    except Exception:
        pass
    try:
        kv: dict[str, int] = {}
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                kv[parts[0][:-1]] = int(parts[1])
        total_kb = kv.get("MemTotal", 0)
        avail_kb = kv.get("MemAvailable", kv.get("MemFree", 0))
        if total_kb > 0:
            mem_total_gb = round(total_kb / (1024 * 1024), 1)
            mem_used_gb = round((total_kb - avail_kb) / (1024 * 1024), 1)
    except Exception:
        pass
    return {"load_1m": load_1m, "mem_used_gb": mem_used_gb, "mem_total_gb": mem_total_gb}


def summarize_window(samples: list[dict[str, Any]], tx_thresh: float, rx_thresh: float) -> dict[str, Any]:
    total = len(samples)
    if total == 0:
        return {
            "total": 0,
            "sat_count": 0,
            "tx_sat_count": 0,
            "rx_sat_count": 0,
            "sat_ratio_pct": 0.0,
            "sat_seconds": 0.0,
            "tx_peak_mbps": 0.0,
            "tx_avg_mbps": 0.0,
            "rx_peak_mbps": 0.0,
            "rx_avg_mbps": 0.0,
        }
    tx_vals = [float(s.get("tx_mbps") or 0.0) for s in samples]
    rx_vals = [float(s.get("rx_mbps") or 0.0) for s in samples]
    tx_sat = sum(1 for v in tx_vals if v >= tx_thresh)
    rx_sat = sum(1 for v in rx_vals if v >= rx_thresh)
    sat_items = [s for s in samples if float(s.get("tx_mbps") or 0.0) >= tx_thresh or float(s.get("rx_mbps") or 0.0) >= rx_thresh]
    sat_count = len(sat_items)
    sat_seconds = sum(float(s.get("dt_sec") or 5.0) for s in sat_items)
    return {
        "total": total,
        "sat_count": sat_count,
        "tx_sat_count": tx_sat,
        "rx_sat_count": rx_sat,
        "sat_ratio_pct": round(sat_count * 100.0 / total, 1),
        "sat_seconds": round(sat_seconds, 0),
        "tx_peak_mbps": round(max(tx_vals), 1),
        "tx_avg_mbps": round(sum(tx_vals) / total, 1),
        "rx_peak_mbps": round(max(rx_vals), 1),
        "rx_avg_mbps": round(sum(rx_vals) / total, 1),
    }


def format_qq_bandwidth_alert(
    *,
    ts_str: str,
    host_label: str,
    interface: str,
    tx_mbps: float,
    rx_mbps: float,
    tx_cap_mbps: float,
    rx_cap_mbps: float,
    threshold_pct: float,
    window_seconds: int,
    saturation_ratio_pct: float,
    window_stats: dict[str, Any],
    concurrency: dict[str, Any],
    sys_brief: dict[str, Any],
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    tx_pct = (tx_mbps / tx_cap_mbps * 100.0) if tx_cap_mbps > 0 else 0.0
    rx_pct = (rx_mbps / rx_cap_mbps * 100.0) if rx_cap_mbps > 0 else 0.0
    tx_thresh = tx_cap_mbps * threshold_pct / 100.0
    win_min = round(window_seconds / 60.0, 1)
    win_label = f"{int(win_min)} 分钟" if win_min == int(win_min) else f"{win_min} 分钟"

    dirs: list[str] = []
    if window_stats.get("tx_sat_count", 0) > 0:
        dirs.append("出站 TX")
    if window_stats.get("rx_sat_count", 0) > 0:
        dirs.append("入站 RX")
    dir_str = " + ".join(dirs) if dirs else "出/入站"

    cap_str = (
        f"套餐上限 {tx_cap_mbps:g} Mbps（告警线 ≥{threshold_pct:g}% / {tx_thresh:.1f} Mbps）"
        if tx_cap_mbps == rx_cap_mbps
        else f"上限 出站 {tx_cap_mbps:g} / 入站 {rx_cap_mbps:g} Mbps（告警线 ≥{threshold_pct:g}%）"
    )

    lines = [
        f"[Sub2API 服务器带宽持续跑满告警] {ts_clean}",
        f"主机网卡: {host_label} ({interface}) ｜ {cap_str}",
        (
            f"拥堵状态: 近 {win_label}打满占比 {window_stats['sat_ratio_pct']:.1f}%"
            f"（{window_stats['sat_count']}/{window_stats['total']} 次采样，累计约 {int(window_stats['sat_seconds'])}s，方向: {dir_str}，触发线 ≥{saturation_ratio_pct:g}%）"
        ),
        f"当前5秒带宽: 出站 {tx_mbps:.1f} Mbps ({tx_pct:.1f}%) ｜ 入站 {rx_mbps:.1f} Mbps ({rx_pct:.1f}%)",
        (
            f"近{win_label}统计: 出站 峰值 {window_stats['tx_peak_mbps']:.1f} / 均值 {window_stats['tx_avg_mbps']:.1f} Mbps"
            f" ｜ 入站 峰值 {window_stats['rx_peak_mbps']:.1f} / 均值 {window_stats['rx_avg_mbps']:.1f} Mbps"
        ),
    ]

    if concurrency.get("ok"):
        lines.append(
            f"当前并发: 账号并发 {concurrency['account_slots']}（{concurrency['active_accounts']} 个账号）"
            f"｜ 用户并发 {concurrency['user_slots']}（{concurrency['active_users']} 个用户）"
            f"｜ API Key 并发 {concurrency['api_key_slots']}（排队 {concurrency['wait_slots']}）"
        )
        top_users = concurrency.get("top_users") or []
        if top_users:
            top_str = "、".join(
                f"#{u['user_id']}「{str(u.get('label') or '')[:24]}」×{u['slots']}" for u in top_users[:4]
            )
            lines.append(f"高并发用户: {top_str}")
    else:
        lines.append(f"当前并发: 读取失败（{concurrency.get('error') or 'unknown'}）")

    sys_parts: list[str] = []
    if sys_brief.get("load_1m") is not None:
        sys_parts.append(f"1分钟负载 {sys_brief['load_1m']}")
    if sys_brief.get("mem_used_gb") is not None and sys_brief.get("mem_total_gb") is not None:
        sys_parts.append(f"内存 {sys_brief['mem_used_gb']}/{sys_brief['mem_total_gb']} GB")
    if sys_parts:
        lines.append("系统负载: " + " ｜ ".join(sys_parts))

    return "\n".join(lines)


def format_qq_bandwidth_recovery(
    *,
    ts_str: str,
    host_label: str,
    interface: str,
    tx_mbps: float,
    rx_mbps: float,
    tx_cap_mbps: float,
    rx_cap_mbps: float,
    window_seconds: int,
    window_stats: dict[str, Any],
    duration_minutes: int,
    concurrency: dict[str, Any],
) -> str:
    ts_clean = ts_str.replace(" CST", "")
    tx_pct = (tx_mbps / tx_cap_mbps * 100.0) if tx_cap_mbps > 0 else 0.0
    rx_pct = (rx_mbps / rx_cap_mbps * 100.0) if rx_cap_mbps > 0 else 0.0
    win_min = round(window_seconds / 60.0, 1)
    win_label = f"{int(win_min)} 分钟" if win_min == int(win_min) else f"{win_min} 分钟"
    lines = [
        f"[Sub2API 服务器带宽恢复正常] {ts_clean}",
        f"主机网卡: {host_label} ({interface}) ｜ 套餐上限 {tx_cap_mbps:g} Mbps",
        f"当前带宽: 出站 {tx_mbps:.1f} Mbps ({tx_pct:.1f}%) ｜ 入站 {rx_mbps:.1f} Mbps ({rx_pct:.1f}%)",
        f"近{win_label}打满占比: 已回落至 {window_stats['sat_ratio_pct']:.1f}%（{window_stats['sat_count']}/{window_stats['total']} 次采样）",
    ]
    if concurrency.get("ok"):
        lines.append(
            f"当前并发: 账号并发 {concurrency['account_slots']}（{concurrency['active_accounts']} 个账号）"
            f"｜ 用户并发 {concurrency['user_slots']}（{concurrency['active_users']} 个用户）"
        )
    lines.append(f"说明: 带宽高负载已缓解（本次拥堵累计持续约 {max(1, duration_minutes)} 分钟）。")
    return "\n".join(lines)


def evaluate_bandwidth_sample(
    *,
    cfg: dict[str, Any],
    state: dict[str, Any],
    rx_mbps: float,
    tx_mbps: float,
    dt_sec: float,
    now_ts: int,
    ts_cn: str,
    host_label: str,
    interface: str,
    concurrency_fn: Any = collect_sub2api_concurrency,
    sys_brief_fn: Any = collect_system_brief,
    send_qq_fn: Any = send_qq_group,
    dry_run: bool = False,
) -> dict[str, Any]:
    cap_default = float(cfg.get("bandwidth_cap_mbps", 150))
    tx_cap = float(cfg.get("tx_cap_mbps") or cap_default)
    rx_cap = float(cfg.get("rx_cap_mbps") or cap_default)
    threshold_pct = float(cfg.get("threshold_pct", 85))
    window_seconds = max(30, int(cfg.get("window_seconds", 180)))
    min_window_samples = max(3, int(cfg.get("min_window_samples", 12)))
    sat_ratio_thresh = float(cfg.get("saturation_ratio_pct", 50))
    rec_ratio_thresh = float(cfg.get("recovery_ratio_pct", 20))
    cooldown_sec = max(60, int(cfg.get("cooldown_minutes", 20)) * 60)
    notify_recovery = bool(cfg.get("notify_recovery", True))
    target_group = cfg.get("qq_target_group_id")

    tx_thresh = tx_cap * threshold_pct / 100.0
    rx_thresh = rx_cap * threshold_pct / 100.0
    is_sample_sat = (tx_mbps >= tx_thresh) or (rx_mbps >= rx_thresh)

    cutoff = now_ts - window_seconds
    samples = [
        s for s in (state.get("window_samples") or [])
        if isinstance(s, dict) and int(s.get("ts") or 0) >= cutoff
    ]
    samples.append({"ts": now_ts, "tx_mbps": tx_mbps, "rx_mbps": rx_mbps, "dt_sec": round(dt_sec, 1)})
    # Keep bounded in case of clock skew
    samples = samples[-120:]
    state["window_samples"] = samples

    wstats = summarize_window(samples, tx_thresh, rx_thresh)
    ready = wstats["total"] >= min_window_samples

    action = "none"
    qq_ok = None
    qq_detail = None
    preview_qq = None
    concurrency: dict[str, Any] | None = None

    if ready and wstats["sat_ratio_pct"] >= sat_ratio_thresh:
        if not state.get("saturation_started_ts"):
            state["saturation_started_ts"] = now_ts
        last_alert_ts = int(state.get("last_alert_ts") or 0)
        due_for_alert = (not state.get("in_saturation")) or ((now_ts - last_alert_ts) >= cooldown_sec)
        if due_for_alert:
            concurrency = concurrency_fn()
            sys_brief = sys_brief_fn()
            msg = format_qq_bandwidth_alert(
                ts_str=ts_cn,
                host_label=host_label,
                interface=interface,
                tx_mbps=tx_mbps,
                rx_mbps=rx_mbps,
                tx_cap_mbps=tx_cap,
                rx_cap_mbps=rx_cap,
                threshold_pct=threshold_pct,
                window_seconds=window_seconds,
                saturation_ratio_pct=sat_ratio_thresh,
                window_stats=wstats,
                concurrency=concurrency,
                sys_brief=sys_brief,
            )
            if dry_run:
                action = "dry_run_alert_ready"
                preview_qq = msg
            else:
                qq_ok, qq_detail = send_qq_fn(msg, target_group)
                state["in_saturation"] = True
                state["last_alert_ts"] = now_ts
                state["alert_count_in_episode"] = int(state.get("alert_count_in_episode") or 0) + 1
                action = "alerted"
        else:
            action = "throttled_cooldown"
    elif state.get("in_saturation") and ready and wstats["sat_ratio_pct"] <= rec_ratio_thresh:
        started_ts = int(state.get("saturation_started_ts") or now_ts)
        dur_min = max(1, int(round((now_ts - started_ts) / 60.0)))
        if notify_recovery:
            concurrency = concurrency_fn()
            rec_msg = format_qq_bandwidth_recovery(
                ts_str=ts_cn,
                host_label=host_label,
                interface=interface,
                tx_mbps=tx_mbps,
                rx_mbps=rx_mbps,
                tx_cap_mbps=tx_cap,
                rx_cap_mbps=rx_cap,
                window_seconds=window_seconds,
                window_stats=wstats,
                duration_minutes=dur_min,
                concurrency=concurrency,
            )
            if dry_run:
                action = "dry_run_recovery_ready"
                preview_qq = rec_msg
            else:
                qq_ok, qq_detail = send_qq_fn(rec_msg, target_group)
                action = "recovered_notified"
        else:
            action = "recovered_silent"
        if not dry_run:
            state["in_saturation"] = False
            state["saturation_started_ts"] = 0
            state["alert_count_in_episode"] = 0
    elif not ready:
        action = "warming_up"

    return {
        "checked_at": now_utc().isoformat(),
        "beijing": ts_cn,
        "dry_run": dry_run,
        "host": host_label,
        "interface": interface,
        "tx_mbps": tx_mbps,
        "rx_mbps": rx_mbps,
        "sample_seconds": round(dt_sec, 1),
        "tx_cap_mbps": tx_cap,
        "rx_cap_mbps": rx_cap,
        "threshold_pct": threshold_pct,
        "is_sample_saturated": is_sample_sat,
        "window_seconds": window_seconds,
        "saturation_ratio_pct_threshold": sat_ratio_thresh,
        "window_stats": wstats,
        "in_saturation": state["in_saturation"],
        "action": action,
        "concurrency": concurrency,
        "qq_ok": qq_ok,
        "qq_detail": qq_detail,
        "preview_qq": preview_qq,
    }


def run_cycle(dry_run: bool = False, force_preview: bool = False) -> dict[str, Any]:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    if not cfg.get("enabled", True):
        return {"status": "disabled"}

    state = load_state()
    interface = str(cfg.get("interface") or "").strip() or detect_default_interface()
    host_label = detect_host_label(cfg, interface)
    interval_sec = max(2.0, min(30.0, float(cfg.get("sample_interval_seconds", 5))))
    cycle_sec = max(interval_sec, min(58.0, float(cfg.get("cycle_seconds", 55))))

    if force_preview:
        ts_utc = now_utc()
        now_ts = int(ts_utc.timestamp())
        ts_cn = ts_utc.astimezone(CN).strftime("%Y-%m-%d %H:%M:%S CST")
        rx_mbps, tx_mbps, dt_sec, _ = sample_bandwidth_mbps(
            interface, state.get("last_sample"), time.time(), fallback_seconds=2.0
        )
        conc = collect_sub2api_concurrency()
        sys_b = collect_system_brief()
        cap_default = float(cfg.get("bandwidth_cap_mbps", 150))
        tx_cap = float(cfg.get("tx_cap_mbps") or cap_default)
        rx_cap = float(cfg.get("rx_cap_mbps") or cap_default)
        threshold_pct = float(cfg.get("threshold_pct", 85))
        window_seconds = max(30, int(cfg.get("window_seconds", 180)))
        samples = [
            s for s in (state.get("window_samples") or [])
            if isinstance(s, dict) and int(s.get("ts") or 0) >= (now_ts - window_seconds)
        ] + [{"ts": now_ts, "tx_mbps": tx_mbps, "rx_mbps": rx_mbps, "dt_sec": dt_sec}]
        wstats = summarize_window(samples, tx_cap * threshold_pct / 100.0, rx_cap * threshold_pct / 100.0)
        return {
            "mode": "preview",
            "host": host_label,
            "interface": interface,
            "sample_seconds": dt_sec,
            "tx_mbps": tx_mbps,
            "rx_mbps": rx_mbps,
            "window_stats": wstats,
            "concurrency": conc,
            "sys_brief": sys_b,
            "preview_qq": format_qq_bandwidth_alert(
                ts_str=ts_cn,
                host_label=host_label,
                interface=interface,
                tx_mbps=tx_mbps,
                rx_mbps=rx_mbps,
                tx_cap_mbps=tx_cap,
                rx_cap_mbps=rx_cap,
                threshold_pct=threshold_pct,
                window_seconds=window_seconds,
                saturation_ratio_pct=float(cfg.get("saturation_ratio_pct", 50)),
                window_stats=wstats,
                concurrency=conc,
                sys_brief=sys_b,
            ),
        }

    # In --dry-run, take 1 sample only; in normal minutely timer mode, loop every 5s for ~55s
    max_iters = 1 if dry_run else max(1, int(cycle_sec // interval_sec))
    deadline = time.monotonic() + cycle_sec
    last_res: dict[str, Any] = {}
    samples_taken = 0

    for i in range(max_iters):
        if i > 0:
            rem = deadline - time.monotonic()
            if rem < 1.0:
                break
            time.sleep(min(interval_sec, rem))

        ts_utc = now_utc()
        now_ts = int(ts_utc.timestamp())
        ts_cn = ts_utc.astimezone(CN).strftime("%Y-%m-%d %H:%M:%S CST")
        rx_mbps, tx_mbps, dt_sec, next_sample = sample_bandwidth_mbps(
            interface,
            state.get("last_sample"),
            time.time(),
            fallback_seconds=min(interval_sec, 2.0) if dry_run else interval_sec,
            max_bridge_seconds=max(30.0, interval_sec * 4.0),
        )
        state["last_sample"] = next_sample
        samples_taken += 1

        res = evaluate_bandwidth_sample(
            cfg=cfg,
            state=state,
            rx_mbps=rx_mbps,
            tx_mbps=tx_mbps,
            dt_sec=dt_sec,
            now_ts=now_ts,
            ts_cn=ts_cn,
            host_label=host_label,
            interface=interface,
            dry_run=dry_run,
        )
        last_res = res

        if not dry_run:
            LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_write_json(STATE_PATH, state)
            atomic_write_json(LATEST_PATH, res)
            if res["action"] in ("alerted", "recovered_notified", "recovered_silent"):
                append_event(res)

    last_res["samples_taken_in_cycle"] = samples_taken
    return last_res


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--preview", action="store_true", help="Print live bandwidth, window stats, concurrency, and sample QQ alert without sending")
    args = parser.parse_args()

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("a") as lf:
        if fcntl is not None:
            try:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(json.dumps({"status": "locked_already_running"}))
                return 0
        out = run_cycle(dry_run=args.dry_run, force_preview=args.preview)
        print(json.dumps(out, ensure_ascii=False))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
