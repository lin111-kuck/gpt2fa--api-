#!/usr/bin/env python3
"""Automatic proxy failover & OpenAI request timezone sync for daily_relogin."""
from __future__ import annotations

import collections
import json
import sys
from pathlib import Path
from typing import Any, Callable

OPS_ROOT = Path(__file__).resolve().parents[2]
WATCHDOG_DIR = OPS_ROOT / "services" / "proxy_watchdog"
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))
if str(WATCHDOG_DIR) not in sys.path:
    sys.path.insert(0, str(WATCHDOG_DIR))

from common.ledger import record_change
from common.proxy_capacity import (
    DEFAULT_CAPACITY_TIERS,
    evaluate_exit_capacity,
    max_eligible_latency_ms,
    normalize_capacity_tiers,
    pick_best_exit_id,
)
from common.quarantine import load_quarantine_group_filter
import probe as watchdog_probe

PROXY_FAILOVER_CODES = frozenset({
    "exit_detection_failed",
    "exit_ip_mismatch",
    "exit_country_mismatch",
    "exit_timezone_invalid",
    "unsupported_exit_country",
    "ip_capacity_exceeded",
    "ip_capacity_unknown",
    "proxy_required",
    "proxy_changed",
    "network",
    "sentinel_http",
    "security_check",
})

DEFAULT_SUPPORTED_COUNTRIES = frozenset({
    "US", "CA", "GB", "DE", "FR", "NL", "AU", "JP", "KR", "SG", "TW",
    "IE", "ES", "IT", "SE", "CH", "NO", "DK", "FI", "BE", "AT", "NZ",
})
DEFAULT_BLOCKED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY"}
DEFAULT_WATCHDOG_STATE = Path("/var/log/sub2api-proxy-watchdog/state.json")
DEFAULT_RELOGIN_CFG = Path("/etc/sub2api-login/relogin.json")
DEFAULT_WATCHDOG_CONFIG_PATHS = (
    Path("/etc/sub2api-ops/proxy_watchdog.json"),
    Path("/opt/sub2api-proxy-watchdog/config.json"),
)
DEFAULT_LATENCY_THRESHOLD_MS = 1000


def load_watchdog_capacity_tiers(
    config_paths: tuple[Path, ...] = DEFAULT_WATCHDOG_CONFIG_PATHS,
) -> tuple[dict[str, Any], ...]:
    for cfg_path in config_paths:
        if not cfg_path.is_file():
            continue
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(data.get("capacity_tiers"), list):
                return normalize_capacity_tiers(data["capacity_tiers"])
        except Exception:
            continue
    return DEFAULT_CAPACITY_TIERS


def load_watchdog_latency_threshold(
    config_paths: tuple[Path, ...] = DEFAULT_WATCHDOG_CONFIG_PATHS,
    default: int = DEFAULT_LATENCY_THRESHOLD_MS,
) -> int:
    for cfg_path in config_paths:
        if not cfg_path.is_file():
            continue
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            val = data.get("latency_threshold_ms")
            if val is not None:
                return int(val)
        except Exception:
            continue
    return int(default)


def is_proxy_failover_code(code: str, raw_code: str = "") -> bool:
    for item in (raw_code, code):
        norm = str(item or "").strip().lower()
        if norm in PROXY_FAILOVER_CODES:
            return True
    return False


def load_supported_countries() -> frozenset[str]:
    fp_dir = Path("/opt/sub2api-profile-login/current")
    if fp_dir.is_dir():
        try:
            if str(fp_dir) not in sys.path:
                sys.path.insert(0, str(fp_dir))
            from login_vendor.fingerprint import supported_country_codes  # type: ignore[import-not-found]

            codes = tuple(str(c).upper() for c in supported_country_codes())
            if codes:
                return frozenset(codes)
        except Exception:
            pass
    return DEFAULT_SUPPORTED_COUNTRIES


def infer_country_from_tz(tz: str | None) -> str:
    if not tz:
        return ""
    us_tzs = {
        "America/Los_Angeles",
        "America/Phoenix",
        "America/Denver",
        "America/Chicago",
        "America/New_York",
        "America/Anchorage",
        "Pacific/Honolulu",
    }
    if tz in us_tzs:
        return "US"
    return {
        "Asia/Tokyo": "JP",
        "Asia/Singapore": "SG",
        "Europe/London": "GB",
        "Europe/Berlin": "DE",
        "Asia/Seoul": "KR",
        "Asia/Taipei": "TW",
        "America/Toronto": "CA",
        "America/Vancouver": "CA",
        "Australia/Sydney": "AU",
    }.get(tz, "")


def select_best_candidate(
    account_info: dict[str, Any],
    candidates: dict[int, dict[str, Any]],
    exit_ip_counts: dict[str, int],
    proxy_acct_counts: dict[int, int],
    *,
    old_proxy_id: int | None,
    bad_proxy_ids: set[int],
    bad_exit_ips: set[str],
    max_per_exit_ip: int = 10,
    preferred_per_exit_ip: int = 5,
    supported_countries: frozenset[str] | None = None,
    old_proxy_geo: dict[str, Any] | None = None,
    capacity_tiers: tuple[dict[str, Any], ...] | None = None,
    allow_soft_overflow: bool = True,
) -> dict[str, Any] | None:
    tiers = normalize_capacity_tiers(capacity_tiers)
    allowed_countries = supported_countries if supported_countries is not None else DEFAULT_SUPPORTED_COUNTRIES
    old_tz = str(account_info.get("openai_request_timezone") or "").strip()
    src_country = str(
        (old_proxy_geo or {}).get("last_country")
        or infer_country_from_tz((old_proxy_geo or {}).get("last_timezone") or old_tz)
    ).upper()
    src_city = str((old_proxy_geo or {}).get("last_city") or "").strip().lower()
    src_tz = str((old_proxy_geo or {}).get("last_timezone") or old_tz).strip()

    eligible: list[int] = []
    for pid, res in candidates.items():
        if pid == old_proxy_id or pid in bad_proxy_ids:
            continue
        if not res.get("candidate_eligible"):
            continue
        ip = str(res.get("exit_ip") or "").strip()
        tz = str(res.get("timezone") or "").strip()
        country = str(res.get("country") or "").strip().upper()
        if not ip or not tz or ip in bad_exit_ips:
            continue
        if allowed_countries and country not in allowed_countries:
            continue
        lat = res.get("openai_latency_ms") if res.get("openai_latency_ms") is not None else res.get("latency_ms")
        ev = evaluate_exit_capacity(lat, exit_ip_counts.get(ip, 0), allow_soft_overflow=allow_soft_overflow, tiers=tiers)
        if not ev["eligible"]:
            continue
        eligible.append(int(pid))

    if not eligible:
        return None

    def _geo_tier(pid: int) -> int:
        res = candidates[pid]
        c_country = str(res.get("country") or "").strip().upper()
        c_city = str(res.get("city") or "").strip().lower()
        c_tz = str(res.get("timezone") or "").strip()
        if src_city and c_city and c_city == src_city and (not src_country or c_country == src_country):
            return 0
        if src_tz and c_tz == src_tz and (not src_country or c_country == src_country):
            return 1
        if src_country and c_country == src_country:
            return 2
        return 3

    best_pid, _ = pick_best_exit_id(
        eligible,
        lambda pid: candidates[pid].get("openai_latency_ms") if candidates[pid].get("openai_latency_ms") is not None else candidates[pid].get("latency_ms"),
        lambda pid: exit_ip_counts.get(str(candidates[pid]["exit_ip"]), 0),
        lambda pid: proxy_acct_counts.get(int(pid), 0),
        _geo_tier,
        allow_soft_overflow=allow_soft_overflow,
        tiers=tiers,
    )
    return candidates[best_pid] if best_pid is not None else None


class ProxyFailoverManager:
    """Lazy candidate-pool prober, capacity tracker, and audited Admin API migrator."""

    def __init__(
        self,
        pg_query_fn: Callable[[str], Any],
        admin_client: Any,
        *,
        max_per_exit_ip: int = 10,
        preferred_per_exit_ip: int = 5,
        latency_threshold_ms: int | None = None,
        capacity_tiers: tuple[dict[str, Any], ...] | None = None,
        watchdog_config_paths: tuple[Path, ...] = DEFAULT_WATCHDOG_CONFIG_PATHS,
        watchdog_state_path: Path = DEFAULT_WATCHDOG_STATE,
        relogin_cfg_path: Path = DEFAULT_RELOGIN_CFG,
    ) -> None:
        self.pg_query_fn = pg_query_fn
        self.admin_client = admin_client
        self.max_per_exit_ip = max_per_exit_ip
        self.preferred_per_exit_ip = preferred_per_exit_ip
        self.capacity_tiers = (
            normalize_capacity_tiers(capacity_tiers)
            if capacity_tiers is not None
            else load_watchdog_capacity_tiers(watchdog_config_paths)
        )
        self.latency_threshold_ms = (
            int(latency_threshold_ms)
            if latency_threshold_ms is not None
            else load_watchdog_latency_threshold(watchdog_config_paths, default=max_eligible_latency_ms(self.capacity_tiers))
        )
        self.watchdog_state_path = watchdog_state_path
        self.relogin_cfg_path = relogin_cfg_path
        self._initialized = False
        self._all_proxies: list[dict[str, Any]] = []
        self._proxy_acct_counts: dict[int, int] = {}
        self._exit_ip_counts: dict[str, int] = collections.Counter()
        self._probed_candidates: dict[int, dict[str, Any]] = {}
        self._probed_ids: set[int] = set()
        self._watchdog_proxies: dict[str, Any] = {}
        self._bad_proxy_ids: set[int] = set()
        self._bad_exit_ips: set[str] = set()
        self._quarantine_group_ids: set[int] = set()
        self._quarantine_group_names: set[str] = set()
        self._supported_countries = load_supported_countries()

    def _load_watchdog_proxies(self) -> dict[str, Any]:
        if not self.watchdog_state_path.is_file():
            return {}
        try:
            data = json.loads(self.watchdog_state_path.read_text(encoding="utf-8"))
            return data.get("proxies") or {}
        except Exception:
            return {}

    def _load_pending_exit_counts(self, live_emails: set[str]) -> dict[str, int]:
        counts: dict[str, int] = collections.Counter()
        if not self.relogin_cfg_path.is_file():
            return counts
        try:
            cfg = json.loads(self.relogin_cfg_path.read_text(encoding="utf-8"))
            for email, rec in (cfg.get("account_proxies") or {}).items():
                if email.strip().lower() in live_emails:
                    continue
                ip = str((rec or {}).get("expected_exit_ip") or "").strip()
                if ip:
                    counts[ip] += 1
        except Exception:
            pass
        return counts

    def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        ig_ids, ig_names = load_quarantine_group_filter()
        self._quarantine_group_ids = set(ig_ids)
        self._quarantine_group_names = set(ig_names)
        if ig_names:
            quoted_names = ",".join("'" + n.replace("'", "''") + "'" for n in ig_names)
            qrows = self.pg_query_fn(
                f"SELECT COALESCE(json_agg(id), '[]'::json) FROM groups WHERE deleted_at IS NULL AND name IN ({quoted_names});"
            )
            self._quarantine_group_ids.update(int(x) for x in (qrows or []) if x is not None)
        self._watchdog_proxies = self._load_watchdog_proxies()
        self._all_proxies = self.pg_query_fn(
            """
            SELECT COALESCE(json_agg(t), '[]'::json) FROM (
              SELECT p.id, p.name, p.protocol, p.host, p.port, p.username, p.password, p.status,
                     (SELECT COUNT(*)::int FROM accounts a
                      WHERE a.proxy_id = p.id AND a.deleted_at IS NULL
                        AND LOWER(COALESCE(a.credentials->>'plan_type', a.credentials->>'chatgpt_plan_type', '')) <> 'free') AS acct_cnt
              FROM proxies p
              WHERE p.deleted_at IS NULL
                AND p.status = 'active'
                AND (p.expires_at IS NULL OR p.expires_at > NOW())
              ORDER BY acct_cnt ASC, p.id ASC
            ) t;
            """
        )
        self._proxy_acct_counts = {int(p["id"]): int(p.get("acct_cnt") or 0) for p in self._all_proxies}

        # Live emails for pending reservation deduplication.
        email_rows = self.pg_query_fn(
            """
            SELECT COALESCE(json_agg(e), '[]'::json) FROM (
              SELECT DISTINCT lower(trim(coalesce(nullif(credentials->>'email', ''), name))) AS e
              FROM accounts
              WHERE deleted_at IS NULL
            ) x;
            """
        )
        live_emails = {str(x).strip().lower() for x in (email_rows or []) if x}
        pending_counts = self._load_pending_exit_counts(live_emails)

        # Measure live exit IP for occupied active proxies so exit-IP capacity is accurate.
        occupied = [p for p in self._all_proxies if self._proxy_acct_counts.get(int(p["id"]), 0) > 0]
        if occupied:
            occ_probes = watchdog_probe.run_targeted_probes(
                [(p, "trace_only") for p in occupied],
                latency_threshold_ms=self.latency_threshold_ms,
                blocked_countries=DEFAULT_BLOCKED_COUNTRIES,
                resolve_geo=False,
            )
        else:
            occ_probes = {}

        self._exit_ip_counts = collections.Counter(pending_counts)
        for p in occupied:
            pid = int(p["id"])
            pr = occ_probes.get(pid) or {}
            ip = pr.get("exit_ip") or (self._watchdog_proxies.get(str(pid)) or {}).get("last_known_exit_ip")
            if ip:
                self._exit_ip_counts[str(ip)] += self._proxy_acct_counts.get(pid, 0)

    def _probe_more_candidates(self, batch_size: int = 30) -> int:
        to_probe: list[dict[str, Any]] = []
        for p in self._all_proxies:
            pid = int(p["id"])
            if pid in self._probed_ids or pid in self._bad_proxy_ids:
                continue
            known_ip = (self._watchdog_proxies.get(str(pid)) or {}).get("last_known_exit_ip")
            if known_ip and known_ip in self._bad_exit_ips:
                continue
            to_probe.append(p)
            if len(to_probe) >= batch_size:
                break

        if not to_probe:
            return 0

        res = watchdog_probe.run_targeted_probes(
            [(p, "full_candidate") for p in to_probe],
            latency_threshold_ms=self.latency_threshold_ms,
            blocked_countries=DEFAULT_BLOCKED_COUNTRIES,
            resolve_geo=True,
        )
        for p in to_probe:
            self._probed_ids.add(int(p["id"]))
        self._probed_candidates.update(res)
        return len(to_probe)

    def mark_proxy_failed(self, proxy_id: int | None) -> None:
        if proxy_id is None:
            return
        self._bad_proxy_ids.add(int(proxy_id))
        wd = self._watchdog_proxies.get(str(int(proxy_id))) or {}
        if wd.get("last_known_exit_ip"):
            self._bad_exit_ips.add(str(wd["last_known_exit_ip"]))
        cand = self._probed_candidates.get(int(proxy_id)) or {}
        if cand.get("exit_ip"):
            self._bad_exit_ips.add(str(cand["exit_ip"]))

    def migrate_account_to_healthy_proxy(
        self,
        account_row: dict[str, Any],
        reason_code: str,
    ) -> tuple[bool, dict[str, Any]]:
        self._ensure_initialized()
        aid = int(account_row["id"])
        old_pid = account_row.get("proxy_id")
        if old_pid is not None:
            old_pid = int(old_pid)
            self._bad_proxy_ids.add(old_pid)
            # Only blacklist the old exit IP when the proxy itself failed/unreachable/network,
            # not when an individual account had a pinned IP mismatch on a live node.
            if reason_code != "exit_ip_mismatch":
                wd = self._watchdog_proxies.get(str(old_pid)) or {}
                if wd.get("last_known_exit_ip"):
                    self._bad_exit_ips.add(str(wd["last_known_exit_ip"]))

        fresh = self.admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
        fresh_gids = {int(g) for g in (fresh.get("group_ids") or [])}
        fresh_gnames = {
            str(g.get("name") or "").strip()
            for g in (fresh.get("groups") or [])
            if isinstance(g, dict)
        }
        if (fresh_gids & self._quarantine_group_ids) or (fresh_gnames & self._quarantine_group_names):
            return False, {"error": "refused_quarantine_group"}
        old_extra = dict(fresh.get("extra") or {})
        old_tz = old_extra.get("openai_request_timezone")
        acct_info = {
            "id": aid,
            "name": fresh.get("name") or account_row.get("name") or "",
            "openai_request_timezone": old_tz,
        }
        old_geo = self._watchdog_proxies.get(str(old_pid)) if old_pid is not None else None

        chosen: dict[str, Any] | None = None
        while True:
            chosen = select_best_candidate(
                acct_info,
                self._probed_candidates,
                self._exit_ip_counts,
                self._proxy_acct_counts,
                old_proxy_id=old_pid,
                bad_proxy_ids=self._bad_proxy_ids,
                bad_exit_ips=self._bad_exit_ips,
                max_per_exit_ip=self.max_per_exit_ip,
                preferred_per_exit_ip=self.preferred_per_exit_ip,
                supported_countries=self._supported_countries,
                old_proxy_geo=old_geo,
                capacity_tiers=self.capacity_tiers,
                allow_soft_overflow=True,
            )
            if chosen is not None:
                break
            if self._probe_more_candidates(batch_size=30) == 0:
                break

        if chosen is None:
            return False, {"error": "no_healthy_candidate_proxy"}

        new_pid = int(chosen["id"])
        new_tz = str(chosen.get("timezone") or "").strip()
        new_ip = str(chosen.get("exit_ip") or "").strip()
        new_name = str(chosen.get("name") or "")

        payload: dict[str, Any] = {"proxy_id": new_pid}
        if fresh.get("platform") == "openai" and new_tz:
            merged_extra = dict(old_extra)
            merged_extra["openai_request_timezone"] = new_tz
            payload["extra"] = merged_extra

        self.admin_client.request("PUT", f"/api/v1/admin/accounts/{aid}", payload)
        verify = self.admin_client.request("GET", f"/api/v1/admin/accounts/{aid}")
        if verify.get("proxy_id") != new_pid:
            raise RuntimeError(f"proxy_migrate_verify_failed:{aid}")
        if verify.get("status") != fresh.get("status") or verify.get("schedulable") != fresh.get("schedulable"):
            raise RuntimeError(f"proxy_migrate_status_drifted:{aid}")
        if fresh.get("platform") == "openai" and new_tz:
            if (verify.get("extra") or {}).get("openai_request_timezone") != new_tz:
                raise RuntimeError(f"proxy_migrate_tz_verify_failed:{aid}")

        # Update local capacity counts immediately.
        if old_pid is not None and old_pid in self._proxy_acct_counts and self._proxy_acct_counts[old_pid] > 0:
            self._proxy_acct_counts[old_pid] -= 1
        self._proxy_acct_counts[new_pid] = self._proxy_acct_counts.get(new_pid, 0) + 1
        self._exit_ip_counts[new_ip] = self._exit_ip_counts.get(new_ip, 0) + 1

        change_id = ""
        try:
            ledger_res = record_change(
                actor="daily_relogin",
                action="failover_migrate",
                summary_zh=f"账号 #{aid} ({acct_info['name']}) 代理故障({reason_code})切换至 #{new_pid} ({new_name}) 时区 {new_tz}",
                items=[{
                    "account_id": aid,
                    "name": acct_info["name"],
                    "from_proxy_id": old_pid,
                    "to_proxy_id": new_pid,
                    "to_proxy_name": new_name,
                    "to_exit_ip": new_ip,
                    "old_tz": old_tz,
                    "new_tz": new_tz,
                    "reason_code": reason_code,
                }],
                backup_data={
                    "before_accounts": [{
                        "account_id": aid,
                        "from_proxy_id": old_pid,
                        "old_tz": old_tz,
                    }],
                },
            )
            change_id = str(ledger_res.get("change_id") or "")
        except Exception:
            pass

        return True, {
            "account_id": aid,
            "name": acct_info["name"],
            "reason_code": reason_code,
            "from_proxy_id": old_pid,
            "from_proxy_name": account_row.get("proxy_name") or "",
            "to_proxy_id": new_pid,
            "to_proxy_name": new_name,
            "to_exit_ip": new_ip,
            "old_tz": old_tz or "",
            "new_tz": new_tz,
            "change_id": change_id,
        }
