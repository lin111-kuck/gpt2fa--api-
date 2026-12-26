#!/usr/bin/env python3
"""Two-worker in-place OpenAI OAuth relogin engine (exit-IP mutex, 403 retry once,
conditional upstream ID update with paid->free guard, and OpenAI-latency tiered soft-cap capacity).
"""
from __future__ import annotations

import collections
import copy
import datetime as dt
import importlib.util
import json
import os
import re
import signal
import sys
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

OPS_ROOT = Path(__file__).resolve().parents[2]
WATCHDOG_DIR = OPS_ROOT / "services" / "proxy_watchdog"
if str(OPS_ROOT) not in sys.path:
    sys.path.insert(0, str(OPS_ROOT))
if str(WATCHDOG_DIR) not in sys.path:
    sys.path.insert(0, str(WATCHDOG_DIR))

from common.proxy_capacity import (
    DEFAULT_CAPACITY_TIERS,
    evaluate_exit_capacity,
    max_eligible_latency_ms,
    normalize_capacity_tiers,
    pick_best_exit_id,
)
import probe as watchdog_probe

TZ_SHANGHAI = dt.timezone(dt.timedelta(hours=8))
PAID_PLANS = frozenset({
    "plus",
    "pro",
    "team",
    "business",
    "enterprise",
    "edu",
    "self_serve_business_prolite",
    "self_serve_business",
})
_PAID_PLAN_TOKENS = frozenset({"plus", "pro", "prolite", "team", "business", "enterprise", "edu"})
_WORKSPACE_PLAN_TOKENS = frozenset({"business", "team", "enterprise", "edu", "org", "organization", "prolite"})
DEFAULT_BASE_HELPER_PATH = Path("/var/lib/sub2api-profile-login/relogin-20261219-2352/run.py")
DEFAULT_MAILBOX_COMPAT_PATH = Path("/var/lib/sub2api-profile-login/relogin-five-lists-20261223/mailbox_compat.py")
DEFAULT_RELOGIN_CFG = Path("/etc/sub2api-login/relogin.json")
DEFAULT_RECOVERY_PATH = Path("/var/lib/sub2api-profile-login/recovery.json")
DEFAULT_ROUTE_LOCK_PATH = Path("/var/lib/sub2api-profile-login/route.lock")
DEFAULT_LOCATIONS_PATH = Path("/var/lib/sub2api-profile-login/proxy-locations.json")
DEFAULT_BLOCKED_COUNTRIES = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY"})

# Union of explicit permanent ban/deactivation machine codes.
BAN_CONFIRMED_CODES = frozenset({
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
})


def _stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def format_created_at_cst(raw: Any) -> str:
    """Format DB accounts.created_at timestamp in Beijing time (CST)."""
    if not raw:
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    try:
        norm = text.replace("Z", "+00:00")
        dt_obj = dt.datetime.fromisoformat(norm)
        if dt_obj.tzinfo is None:
            dt_obj = dt_obj.replace(tzinfo=dt.timezone.utc)
        return dt_obj.astimezone(TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S CST")
    except Exception:
        return text


def is_paid_plan(plan_type: Any) -> bool:
    """Return True for recognized paid ChatGPT/OpenAI subscription slugs (including Business variants)."""
    norm = str(plan_type or "").strip().lower()
    if not norm or norm == "free":
        return False
    tokens = {tok for tok in re.split(r"[^a-z0-9]+", norm) if tok}
    if "free" in tokens:
        return False
    if norm in PAID_PLANS:
        return True
    return bool(tokens & _PAID_PLAN_TOKENS)


def is_workspace_plan(plan_type: Any) -> bool:
    """Return True for team/business/enterprise/org plans that must select a work workspace."""
    norm = str(plan_type or "").strip().lower()
    if not norm or norm == "free":
        return False
    tokens = {tok for tok in re.split(r"[^a-z0-9]+", norm) if tok}
    if "free" in tokens:
        return False
    return bool(tokens & _WORKSPACE_PLAN_TOKENS)


def resolve_expected_workspace(
    old_creds: dict[str, Any] | None,
    *,
    allow_upstream_id_change: bool = True,
) -> str:
    """Return the workspace ID to pin via allowed_workspace_id during OAuth login.

    For Business/Team/Enterprise/Org plans, always pin the saved chatgpt_account_id
    so OpenAI's codex_cli_simplified_flow authorizes the Work workspace instead of
    silently selecting the Personal (free) workspace on direct callback.
    Ordinary personal plans (plus/pro/free) also carry a Personal organization_id,
    so they are only pinned when allow_upstream_id_change is False.
    """
    if not isinstance(old_creds, dict):
        return ""
    ws_id = str(old_creds.get("chatgpt_account_id") or old_creds.get("account_id") or "").strip()
    if not ws_id:
        return ""
    old_plan = str(old_creds.get("plan_type") or old_creds.get("chatgpt_plan_type") or "").strip().lower()
    if is_workspace_plan(old_plan) or not allow_upstream_id_change:
        return ws_id
    return ""


def evaluate_identity_update(
    old_creds: dict[str, Any],
    candidate: dict[str, Any],
    *,
    allow_id_change: bool = True,
) -> dict[str, Any]:
    """Validate upstream identity transition and block silent paid->free downgrades."""
    old_aid = str(old_creds.get("chatgpt_account_id") or "").strip()
    old_uid = str(old_creds.get("chatgpt_user_id") or "").strip()
    new_aid = str(candidate.get("chatgpt_account_id") or "").strip()
    new_uid = str(candidate.get("chatgpt_user_id") or "").strip()
    old_plan = str(old_creds.get("plan_type") or old_creds.get("chatgpt_plan_type") or "").strip().lower()
    new_plan = str(candidate.get("plan_type") or candidate.get("chatgpt_plan_type") or "").strip().lower()

    aid_changed = bool(old_aid and new_aid and old_aid != new_aid)
    uid_changed = bool(old_uid and new_uid and old_uid != new_uid)
    changed = aid_changed or uid_changed
    if changed and not allow_id_change:
        return {
            "ok": False,
            "code": "identity_mismatch",
            "identity_changed": True,
            "old_chatgpt_account_id": old_aid,
            "new_chatgpt_account_id": new_aid,
            "old_chatgpt_user_id": old_uid,
            "new_chatgpt_user_id": new_uid,
            "old_plan_type": old_plan,
            "new_plan_type": new_plan,
        }
    if is_paid_plan(old_plan) and new_plan == "free":
        return {
            "ok": False,
            "code": "plan_downgrade_blocked",
            "identity_changed": changed,
            "old_chatgpt_account_id": old_aid,
            "new_chatgpt_account_id": new_aid,
            "old_chatgpt_user_id": old_uid,
            "new_chatgpt_user_id": new_uid,
            "old_plan_type": old_plan,
            "new_plan_type": new_plan,
        }
    return {
        "ok": True,
        "code": "",
        "identity_changed": changed,
        "old_chatgpt_account_id": old_aid,
        "new_chatgpt_account_id": new_aid,
        "old_chatgpt_user_id": old_uid,
        "new_chatgpt_user_id": new_uid,
        "old_plan_type": old_plan,
        "new_plan_type": new_plan,
    }


def find_identity_conflicts(
    all_accounts: list[dict[str, Any]],
    target_aid: int,
    canonical_email: str,
    canonical_fn: Callable[[str], str],
    account_emails_fn: Callable[[dict[str, Any]], Any],
    *,
    new_chatgpt_account_id: str = "",
    new_chatgpt_user_id: str = "",
) -> list[dict[str, Any]]:
    """Return all other non-deleted accounts matching canonical email OR exact upstream (account_id, user_id) pair."""
    conflicts: list[dict[str, Any]] = []
    target_email_c = canonical_fn(canonical_email) if canonical_email else ""
    new_pair = (
        (str(new_chatgpt_account_id or "").strip(), str(new_chatgpt_user_id or "").strip())
        if (new_chatgpt_account_id and new_chatgpt_user_id)
        else None
    )
    for acc in all_accounts:
        oid = int(acc.get("id") or 0)
        if oid == int(target_aid):
            continue
        other_emails = [str(e or "") for e in account_emails_fn(acc)]
        other_canon = {canonical_fn(e) for e in other_emails if e}
        creds = acc.get("credentials") if isinstance(acc.get("credentials"), dict) else {}
        other_pair = (
            str(creds.get("chatgpt_account_id") or "").strip(),
            str(creds.get("chatgpt_user_id") or "").strip(),
        )
        email_hit = bool(target_email_c and target_email_c in other_canon)
        pair_hit = bool(new_pair and other_pair == new_pair)
        if email_hit or pair_hit:
            conflicts.append({
                "account_id": oid,
                "name": str(acc.get("name") or ""),
                "email": str(creds.get("email") or (other_emails[0] if other_emails else "")),
                "match_reason": "email+upstream_pair" if (email_hit and pair_hit) else ("email" if email_hit else "upstream_pair"),
            })
    return conflicts


def is_403_excluded(
    exclusions: list[dict[str, Any]],
    *,
    proxy_id: int,
    proxy_url: str,
    host: str = "",
    port: int | None = None,
    exit_ip: str = "",
) -> bool:
    """Enforce that a 403 retry uses a different proxy_id, proxy_url, host:port, AND measured exit_ip."""
    hp = (str(host or "").strip().lower(), int(port) if port is not None else None)
    for ex in exclusions:
        if int(ex.get("proxy_id") or 0) == int(proxy_id):
            return True
        if proxy_url and ex.get("proxy_url") == proxy_url:
            return True
        ex_hp = (str(ex.get("host") or "").strip().lower(), int(ex["port"]) if ex.get("port") is not None else None)
        if hp[0] and ex_hp == hp:
            return True
        if exit_ip and ex.get("exit_ip") and str(ex["exit_ip"]) == str(exit_ip):
            return True
    return False


def _is_free_account(acc: dict[str, Any], free_group_id: int) -> bool:
    if str(acc.get("platform") or "").lower() != "openai" or str(acc.get("type") or "").lower() != "oauth":
        return False
    creds = acc.get("credentials") if isinstance(acc.get("credentials"), dict) else {}
    plan = str(creds.get("plan_type") or creds.get("chatgpt_plan_type") or "").strip().lower()
    if plan == "free":
        return True
    gids = {int(g) for g in (acc.get("group_ids") or []) if g is not None}
    return gids == {int(free_group_id)}


def _atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd, name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, 0o600)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _write_config_preserving_mode(config_path: Path, value: dict[str, Any]) -> None:
    st = config_path.stat()
    fd, name = tempfile.mkstemp(prefix=".login-cfg-", dir=config_path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, st.st_mode & 0o777)
        os.chown(name, st.st_uid, st.st_gid)
        os.replace(name, config_path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _load_runtime_namespace(base_helper_path: Path, batch_dir: Path) -> dict[str, Any]:
    if not base_helper_path.is_file():
        raise RuntimeError(f"base_helper_missing:{base_helper_path}")
    src = base_helper_path.read_text(encoding="utf-8", errors="replace").split("\n# EPHEMERAL_MAILBOX_COMPAT", 1)[0]
    ns: dict[str, Any] = {}
    exec(compile(src, "<established-login-functions>", "exec"), ns)
    ns["ROOT"] = batch_dir
    ns["STATE"] = batch_dir / "engine-state.json"
    return ns


def _install_mailbox_compat(compat_path: Path, mail_map: dict[str, str]) -> None:
    if not mail_map or not compat_path.is_file():
        return
    spec = importlib.util.spec_from_file_location("sub2api_mailbox_compat", str(compat_path))
    if spec is None or spec.loader is None:
        return
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if hasattr(mod, "install"):
        mod.install(mail_map)


def _stable_account(old: dict[str, Any], current: dict[str, Any]) -> bool:
    if old.get("proxy_id") != current.get("proxy_id"):
        return False
    old_c = old.get("credentials") if isinstance(old.get("credentials"), dict) else {}
    cur_c = current.get("credentials") if isinstance(current.get("credentials"), dict) else {}
    return all(
        old_c.get(k) == cur_c.get(k)
        for k in ("access_token", "refresh_token", "chatgpt_account_id", "chatgpt_user_id", "email")
    )


def _probe_openai_endpoint(ns: dict[str, Any], route: str, country_code: str, locations: dict[str, Any], proxy_id: int) -> tuple[bool, dict[str, Any], float | None, str]:
    """Verify auth.openai.com/.well-known/openid-configuration over the route and return (ok, fp, latency_ms, err)."""
    t0 = time.monotonic()
    session = None
    try:
        session, fp = ns["make_session"](
            route,
            country_code=country_code or "",
            ipv4_only=True,
            verify_exit_ip=False,
            fallback_location=locations.get(str(proxy_id)),
        )
        resp = session.get("https://auth.openai.com/.well-known/openid-configuration", timeout=15, allow_redirects=False)
        lat_ms = (time.monotonic() - t0) * 1000.0
        if resp.status_code != 200:
            return False, fp, lat_ms, f"openid_http_{resp.status_code}"
        meta = resp.json()
        if not isinstance(meta, dict) or not str(meta.get("authorization_endpoint", "")).startswith("https://auth.openai.com/"):
            return False, fp, lat_ms, "openid_invalid_meta"
        return True, fp, lat_ms, ""
    except Exception as exc:
        return False, {}, None, getattr(exc, "code", "") or type(exc).__name__
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass


def run_relogin_batch(
    targets: list[dict[str, Any]],
    *,
    batch_dir: Path,
    free_group_id: int,
    banned_group_id: int,
    paid_group_id: int = 15,
    max_concurrency: int = 2,
    extra_403_attempts: int = 1,
    allow_upstream_id_change: bool = True,
    capacity_tiers: tuple[dict[str, Any], ...] | None = None,
    deadline: float | None = None,
    vip_pop_fn: Callable[[set[int]], list[dict[str, Any]]] | None = None,
    on_vip_result_fn: Callable[[dict[str, Any]], None] | None = None,
    base_helper_path: Path = DEFAULT_BASE_HELPER_PATH,
    mailbox_compat_path: Path = DEFAULT_MAILBOX_COMPAT_PATH,
    relogin_cfg_path: Path = DEFAULT_RELOGIN_CFG,
    recovery_path: Path = DEFAULT_RECOVERY_PATH,
    route_lock_path: Path = DEFAULT_ROUTE_LOCK_PATH,
    locations_path: Path = DEFAULT_LOCATIONS_PATH,
) -> dict[str, Any]:
    """Run in-place relogin for error OpenAI OAuth accounts with 2 workers & strict exit-IP mutex."""
    batch_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(batch_dir, 0o700)
    if not targets:
        return {"outcomes": [], "special_error_records": [], "halted_reason": ""}

    tiers = normalize_capacity_tiers(capacity_tiers or DEFAULT_CAPACITY_TIERS)
    max_lat_ms = max_eligible_latency_ms(tiers)
    workers = max(1, min(2, int(max_concurrency)))

    ns = _load_runtime_namespace(base_helper_path, batch_dir)
    b = ns["batch"]
    STOP = ns["STOP"]
    ProtocolError = ns["ProtocolError"]

    # Supported countries from fingerprint library.
    supported_countries: frozenset[str]
    try:
        from login_vendor.fingerprint import supported_country_codes  # type: ignore[import-not-found]
        supported_countries = frozenset(str(c).upper() for c in supported_country_codes())
    except Exception:
        supported_countries = frozenset({
            "US", "CA", "GB", "DE", "FR", "NL", "AU", "JP", "KR", "SG", "TW",
            "IE", "ES", "IT", "SE", "CH", "NO", "DK", "FI", "BE", "AT", "NZ",
        })

    io_lock = threading.RLock()
    route_guard = threading.RLock()
    worker_local = threading.local()
    snapshot_ttl_sec = 45.0
    admin_ttl_sec = 900.0
    inventory_cache: dict[str, Any] = {"ts": 0.0, "accounts": [], "proxies": []}
    active_exits: dict[str, int] = {}
    draining = threading.Event()
    retry_excluded: dict[int, list[dict[str, Any]]] = {}
    probe_cache: dict[int, dict[str, Any]] = {}
    special_error_records: list[dict[str, Any]] = []

    def get_admin(*, refresh: bool = False) -> Any:
        now_m = time.monotonic()
        client = getattr(worker_local, "admin_client", None)
        created_at = float(getattr(worker_local, "admin_created_at", 0.0) or 0.0)
        if refresh or client is None or (now_m - created_at) >= admin_ttl_sec:
            client = ns["admin"]()
            worker_local.admin_client = client
            worker_local.admin_created_at = now_m
        return client

    def list_accounts_safe(c: Any) -> list[dict[str, Any]]:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                return list(b.list_accounts(c))
            except Exception as exc:
                last_exc = exc
                if attempt < 2 and "pagination" in str(exc).lower():
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def invalidate_read_caches() -> None:
        with route_guard:
            inventory_cache["ts"] = 0.0

    def get_account_op_status(aid: int) -> dict[str, Any]:
        """Read-only per-account lookup replacing slow full-list GET /token-guard-v2/accounts."""
        res = ns["query"](
            f"""
            SELECT json_build_object(
              'auto_relogin_exhausted', coalesce(
                (SELECT tg.auto_relogin_exhausted FROM account_token_guard_v2_accounts tg WHERE tg.account_id = {int(aid)} LIMIT 1),
                false
              ),
              'active_task_status', coalesce(
                (SELECT t.status FROM openai_oauth_reauth_tasks t
                 WHERE t.account_id = {int(aid)}
                   AND t.status IN ('queued', 'running', 'pending', 'callback_processing')
                 ORDER BY t.id DESC LIMIT 1),
                ''
              )
            )
            """
        )
        return res if isinstance(res, dict) else {"auto_relogin_exhausted": False, "active_task_status": ""}

    def get_inventory(c: Any, *, force: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        with route_guard:
            now_m = time.monotonic()
            if not force and inventory_cache["ts"] > 0.0 and (now_m - float(inventory_cache["ts"])) < snapshot_ttl_sec:
                return list(inventory_cache["accounts"]), list(inventory_cache["proxies"])
            aa = list_accounts_safe(c)
            ps = list(c.list_proxies(100))
            inventory_cache["accounts"] = aa
            inventory_cache["proxies"] = ps
            inventory_cache["ts"] = time.monotonic()
            return list(aa), list(ps)
    state: dict[str, Any] = {
        "total": len(targets),
        "started": _stamp(),
        "max_concurrency": workers,
        "per_exit_concurrency": 1,
        "max_observed_active_workers": 0,
        "active_workers": {},
        "active_exit_leases": [],
        "security_retry_used": {},
        "results": [],
        "halted": False,
        "halt_code": "",
    }

    def save_state() -> None:
        with io_lock:
            state["active_exit_leases"] = [{"exit_ip": ip, "account_id": aid} for ip, aid in active_exits.items()]
            _atomic_write_json(batch_dir / "run-state.json", state)

    def emit(event: str, **kwargs: Any) -> None:
        with io_lock:
            row = {"time": _stamp(), "event": event, **kwargs}
            with (batch_dir / "progress.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
                stream.flush()

    def write_private(path: Path, value: Any) -> None:
        with io_lock:
            _atomic_write_json(path, value)

    class ConcurrentStore:
        def __init__(self, path: str) -> None:
            self.inner = ns["SharedStore"](path)

        @property
        def data(self) -> dict[str, Any]:
            with io_lock:
                return copy.deepcopy(self.inner.data)

        def update(self, *args: Any, **kwargs: Any) -> Any:
            with io_lock:
                return self.inner.update(*args, **kwargs)

    store = ConcurrentStore(str(recovery_path))
    locations = json.loads(locations_path.read_text(encoding="utf-8")) if locations_path.is_file() else {}
    relogin_cfg_init = json.loads(relogin_cfg_path.read_text(encoding="utf-8")) if relogin_cfg_path.is_file() else {}
    cfg_mailboxes = dict(relogin_cfg_init.get("mailboxes") or {})

    # Pre-install mailbox_compat for any stored mailbox URLs (only in-memory, never logged).
    _install_mailbox_compat(mailbox_compat_path, cfg_mailboxes)

    def canonical(email: str) -> str:
        cur = str(email or "")
        for _ in range(10):
            cur = cur.casefold()
            info = store.data.get(cur, {})
            if not ns["confirmed"](info) or info["current_email"].casefold() == cur:
                return cur
            cur = info["current_email"]
        raise ProtocolError("邮箱映射循环", "identity_mismatch")

    def reserve_exit(aid: int, ip: str, proxy_id: int) -> bool:
        with io_lock:
            owner = active_exits.get(ip)
            if owner is not None and owner != aid:
                return False
            if aid in active_exits.values() and owner != aid:
                return False
            if owner is None and len(active_exits) >= workers:
                return False
            active_exits[ip] = aid
            cur = state.get("active_workers", {}).get(str(aid))
            if isinstance(cur, dict):
                cur.update(exit_ip=ip, proxy_id=proxy_id)
            state["max_observed_active_workers"] = max(state["max_observed_active_workers"], len(active_exits))
            save_state()
            emit("exit_acquired", account_id=aid, exit_ip=ip, proxy_id=proxy_id, active_count=len(active_exits))
            return True

    def release_exit(aid: int) -> None:
        with route_guard:
            with io_lock:
                for ip in [k for k, owner in active_exits.items() if owner == aid]:
                    del active_exits[ip]
                    emit("exit_released", account_id=aid, exit_ip=ip, active_count=len(active_exits))
                save_state()

    def ensure_running(current: dict[str, Any] | None = None) -> None:
        if state.get("halted") and not (current or {}).get("write_started"):
            raise ProtocolError("Batch halted before any account write", "batch_halted")

    def halt(current: dict[str, Any] | None, code: str) -> None:
        with io_lock:
            state["halted"] = True
            state["halt_code"] = code
            if current is not None:
                current["needs_review"] = bool(current.get("write_started"))
            save_state()
            emit("batch_halted", account_id=(current or {}).get("account_id"), code=code)

    def allocation(c: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int], dict[int, int]]:
        aa, ps = get_inventory(c)
        cfg = json.loads(relogin_cfg_path.read_text(encoding="utf-8")) if relogin_cfg_path.is_file() else {}
        live = {canonical(e) for a in aa for e in b.account_emails(a)}
        pending = {
            canonical(e): r.get("expected_exit_ip")
            for e, r in (cfg.get("account_proxies") or {}).items()
            if canonical(e) not in live and (r or {}).get("expected_exit_ip")
        }
        proxy_loads: dict[int, int] = collections.Counter()
        for a in aa:
            if _is_free_account(a, free_group_id):
                continue
            pid = a.get("proxy_id")
            if pid is not None:
                proxy_loads[int(pid)] += 1
        exit_used: dict[str, int] = collections.Counter(ip for ip in pending.values() if ip)
        for p in ps:
            ip = (probe_cache.get(int(p["id"])) or {}).get("exit_ip") or p.get("ip_address")
            if ip:
                exit_used[str(ip)] += proxy_loads.get(int(p["id"]), 0)
        return aa, ps, exit_used, proxy_loads

    def _credit_self(a: dict[str, Any], ps: list[dict[str, Any]], ip: str) -> int:
        if _is_free_account(a, free_group_id):
            return 0
        pid = a.get("proxy_id")
        if pid is None:
            return 0
        cur_ip = (probe_cache.get(int(pid)) or {}).get("exit_ip") or next(
            (x.get("ip_address") for x in ps if int(x["id"]) == int(pid)), None
        )
        return 1 if (cur_ip and str(cur_ip) == str(ip)) else 0

    def _probe_candidates_with_openai(ps: list[dict[str, Any]], target_ids: list[int]) -> dict[int, dict[str, Any]]:
        now_t = time.time()
        to_probe = [
            p for p in ps
            if int(p["id"]) in target_ids
            and (
                int(p["id"]) not in probe_cache
                or now_t - float(probe_cache[int(p["id"])].get("_checked_at") or 0) > 240
            )
        ]
        if to_probe:
            res = watchdog_probe.run_targeted_probes(
                [(p, "full_candidate") for p in to_probe],
                latency_threshold_ms=max_lat_ms,
                blocked_countries=DEFAULT_BLOCKED_COUNTRIES,
                resolve_geo=True,
            )
            for pid, info in res.items():
                info = dict(info)
                info["_checked_at"] = now_t
                probe_cache[int(pid)] = info
        return {pid: probe_cache[pid] for pid in target_ids if pid in probe_cache}

    def _choose_route_once(c: Any, aid: int, a: dict[str, Any], *, keep_current_ok: bool) -> dict[str, Any]:
        ensure_running()
        excls = retry_excluded.get(aid, [])
        aa, ps, exit_used, proxy_loads = allocation(c)
        active_ps = [p for p in ps if b.active(p)]
        if not active_ps:
            raise ProtocolError("没有活跃代理", "insufficient_proxy_capacity")

        # 1. Try keeping the account's existing active proxy first (unless excluded by 403 retry).
        cur_pid = a.get("proxy_id")
        if keep_current_ok and cur_pid is not None:
            cur_p = next((p for p in active_ps if int(p["id"]) == int(cur_pid)), None)
            if cur_p is not None:
                cur_route = ns["proxy_url"](cur_p)
                if not is_403_excluded(excls, proxy_id=int(cur_p["id"]), proxy_url=cur_route, host=cur_p.get("host", ""), port=cur_p.get("port")):
                    pr_map = _probe_candidates_with_openai(active_ps, [int(cur_p["id"])])
                    pr = pr_map.get(int(cur_p["id"])) or {}
                    cur_ip = str(pr.get("exit_ip") or "").strip()
                    cur_cc = str(pr.get("country") or "").upper()
                    cur_lat = pr.get("openai_latency_ms") if pr.get("openai_latency_ms") is not None else pr.get("latency_ms")
                    if (
                        pr.get("candidate_eligible")
                        and cur_ip
                        and cur_cc in supported_countries
                        and cur_lat is not None
                        and float(cur_lat) < max_lat_ms
                        and not is_403_excluded(excls, proxy_id=int(cur_p["id"]), proxy_url=cur_route, host=cur_p.get("host", ""), port=cur_p.get("port"), exit_ip=cur_ip)
                    ):
                        if active_exits.get(cur_ip) not in (None, aid):
                            raise ProtocolError("Qualified exit already in use", "exit_busy")
                        ok_oai, fp, oai_lat, _ = _probe_openai_endpoint(ns, cur_route, cur_cc, locations, int(cur_p["id"]))
                        fp_ip = str(fp.get("exit_ip") or cur_ip) if fp.get("exit_observed") else cur_ip
                        if ok_oai and fp.get("timezone") and fp_ip == cur_ip and not is_403_excluded(excls, proxy_id=int(cur_p["id"]), proxy_url=cur_route, host=cur_p.get("host", ""), port=cur_p.get("port"), exit_ip=fp_ip):
                            eff_lat = max(float(cur_lat), float(oai_lat)) if oai_lat is not None else float(cur_lat)
                            if eff_lat < max_lat_ms and reserve_exit(aid, fp_ip, int(cur_p["id"])):
                                route_rec = {
                                    "proxy_id": int(cur_p["id"]),
                                    "proxy_name": str(cur_p.get("name") or ""),
                                    "proxy_url": cur_route,
                                    "host": str(cur_p.get("host") or ""),
                                    "port": cur_p.get("port"),
                                    "exit_ip": fp_ip,
                                    "country_code": str(fp.get("country_code") or cur_cc).upper(),
                                    "timezone": str(fp["timezone"]),
                                    "latency_ms": round(eff_lat, 1),
                                    "kept_existing": True,
                                }
                                emit("proxy_assigned", account_id=aid, proxy_id=route_rec["proxy_id"], exit_ip=fp_ip, latency_ms=route_rec["latency_ms"], kept_existing=True)
                                return route_rec

        # 2. Select best replacement proxy using OpenAI-latency 4-tier soft-cap capacity rules.
        old_tz = str((a.get("extra") or {}).get("openai_request_timezone") or "").strip()
        old_p_geo = probe_cache.get(int(cur_pid)) if cur_pid is not None else None
        old_country = str((old_p_geo or {}).get("country") or "").upper()
        old_city = str((old_p_geo or {}).get("city") or "").strip().lower()
        old_tz_geo = str((old_p_geo or {}).get("timezone") or old_tz).strip()

        def _sort_unprobed(p: dict[str, Any]) -> tuple[Any, ...]:
            lat_hint = p.get("latency_ms")
            ip_hint = (probe_cache.get(int(p["id"])) or {}).get("exit_ip") or p.get("ip_address") or ""
            return (
                int(exit_used.get(str(ip_hint), 0)) if ip_hint else 0,
                float(lat_hint) if isinstance(lat_hint, (int, float)) else 9999.0,
                int(p["id"]),
            )

        pool = [
            p for p in active_ps
            if not is_403_excluded(excls, proxy_id=int(p["id"]), proxy_url=ns["proxy_url"](p), host=p.get("host", ""), port=p.get("port"))
        ]
        pool.sort(key=_sort_unprobed)

        blocked_by_lease = False
        for start in range(0, len(pool), 24):
            batch_ps = pool[start : start + 24]
            pr_map = _probe_candidates_with_openai(active_ps, [int(p["id"]) for p in batch_ps])
            eligible_ids: list[int] = []
            for p in batch_ps:
                pid = int(p["id"])
                pr = pr_map.get(pid) or {}
                ip = str(pr.get("exit_ip") or "").strip()
                cc = str(pr.get("country") or "").upper()
                lat = pr.get("openai_latency_ms") if pr.get("openai_latency_ms") is not None else pr.get("latency_ms")
                if not pr.get("candidate_eligible") or not ip or cc not in supported_countries:
                    continue
                if is_403_excluded(excls, proxy_id=pid, proxy_url=ns["proxy_url"](p), host=p.get("host", ""), port=p.get("port"), exit_ip=ip):
                    emit("previous_403_exit_rejected", account_id=aid, proxy_id=pid, exit_ip=ip)
                    continue
                charged = max(0, exit_used.get(ip, 0) - _credit_self(a, ps, ip))
                if not evaluate_exit_capacity(lat, charged, allow_soft_overflow=True, tiers=tiers)["eligible"]:
                    continue
                if active_exits.get(ip) not in (None, aid):
                    blocked_by_lease = True
                    continue
                eligible_ids.append(pid)

            def _geo_tier(pid: int) -> int:
                pr = pr_map[pid]
                cc = str(pr.get("country") or "").upper()
                city = str(pr.get("city") or "").strip().lower()
                tz = str(pr.get("timezone") or "").strip()
                if old_city and city and city == old_city and (not old_country or cc == old_country):
                    return 0
                if old_tz_geo and tz == old_tz_geo and (not old_country or cc == old_country):
                    return 1
                if old_country and cc == old_country:
                    return 2
                return 3

            tried_ids: set[int] = set()
            while True:
                rem = [pid for pid in eligible_ids if pid not in tried_ids]
                if not rem:
                    break
                best_pid, cap_eval = pick_best_exit_id(
                    rem,
                    lambda pid: pr_map[pid].get("openai_latency_ms") if pr_map[pid].get("openai_latency_ms") is not None else pr_map[pid].get("latency_ms"),
                    lambda pid: max(0, exit_used.get(str(pr_map[pid]["exit_ip"]), 0) - _credit_self(a, ps, str(pr_map[pid]["exit_ip"]))),
                    lambda pid: proxy_loads.get(int(pid), 0),
                    _geo_tier,
                    allow_soft_overflow=True,
                    tiers=tiers,
                )
                if best_pid is None:
                    break
                tried_ids.add(best_pid)
                p = next(x for x in batch_ps if int(x["id"]) == best_pid)
                route = ns["proxy_url"](p)
                pr = pr_map[best_pid]
                ip = str(pr["exit_ip"])
                cc = str(pr["country"]).upper()
                if active_exits.get(ip) not in (None, aid):
                    blocked_by_lease = True
                    continue
                ok_oai, fp, oai_lat, _ = _probe_openai_endpoint(ns, route, cc, locations, best_pid)
                fp_ip = str(fp.get("exit_ip") or ip) if fp.get("exit_observed") else ip
                if not ok_oai or not fp.get("timezone") or fp_ip != ip:
                    continue
                if is_403_excluded(excls, proxy_id=best_pid, proxy_url=route, host=p.get("host", ""), port=p.get("port"), exit_ip=fp_ip):
                    continue
                base_lat = float(pr.get("openai_latency_ms") if pr.get("openai_latency_ms") is not None else pr.get("latency_ms") or 0.0)
                eff_lat = max(base_lat, float(oai_lat)) if oai_lat is not None else base_lat
                if eff_lat >= max_lat_ms:
                    continue
                charged = max(0, exit_used.get(fp_ip, 0) - _credit_self(a, ps, fp_ip))
                if not evaluate_exit_capacity(eff_lat, charged, allow_soft_overflow=True, tiers=tiers)["eligible"]:
                    continue
                if not reserve_exit(aid, fp_ip, best_pid):
                    blocked_by_lease = True
                    continue
                route_rec = {
                    "proxy_id": best_pid,
                    "proxy_name": str(p.get("name") or ""),
                    "proxy_url": route,
                    "host": str(p.get("host") or ""),
                    "port": p.get("port"),
                    "exit_ip": fp_ip,
                    "country_code": str(fp.get("country_code") or cc).upper(),
                    "timezone": str(fp["timezone"]),
                    "latency_ms": round(eff_lat, 1),
                    "soft_overflow": bool((cap_eval or {}).get("is_overflow")),
                    "kept_existing": False,
                }
                emit("proxy_assigned", account_id=aid, proxy_id=best_pid, exit_ip=fp_ip, latency_ms=route_rec["latency_ms"], charged_before=charged, soft_overflow=route_rec["soft_overflow"])
                return route_rec

        if blocked_by_lease:
            raise ProtocolError("Qualified exit already in use", "exit_busy")
        raise ProtocolError("没有符合分档容量及1000ms延迟要求的可用代理", "insufficient_proxy_capacity")

    def choose_route(c: Any, aid: int, a: dict[str, Any], *, keep_current_ok: bool) -> dict[str, Any]:
        waiting = False
        wait_start = time.monotonic()
        while True:
            ensure_running()
            if deadline is not None and time.monotonic() >= deadline:
                raise ProtocolError("本轮耗时达上限", "deferred_timeout")
            if time.monotonic() - wait_start > 180:
                raise ProtocolError("等待互斥出口超时", "exit_busy_timeout")
            try:
                with route_guard:
                    return _choose_route_once(c, aid, a, keep_current_ok=keep_current_ok)
            except ProtocolError as exc:
                if exc.code != "exit_busy":
                    raise
                if not waiting:
                    emit("waiting_for_distinct_exit", account_id=aid)
                    waiting = True
                time.sleep(2)

    def raw_account(aid: int) -> dict[str, Any] | None:
        return ns["query"](f"SELECT row_to_json(t) FROM accounts t WHERE id={int(aid)} AND deleted_at IS NULL")

    def mailbox_update(email: str, url: str) -> None:
        with route_guard:
            if not relogin_cfg_path.is_file():
                return
            conf = json.loads(relogin_cfg_path.read_text(encoding="utf-8"))
            conf.setdefault("mailboxes", {})[email] = url
            _write_config_preserving_mode(relogin_cfg_path, conf)

    def apply_login_config(c: Any, entry: Any, aid: int, co: dict[str, Any] | None) -> None:
        mode = "password_totp" if (entry.password and entry.mfa_secret) else "email_otp_url"
        if mode == "email_otp_url":
            assert entry.mail_url and not entry.password and not entry.mfa_secret
        payload: dict[str, Any] = {
            "account_id": aid,
            "login_email": entry.email,
            "credential_mode": mode,
            "engine": (co or {}).get("engine") or "local_worker",
            "proxy_source": "account",
        }
        if mode == "password_totp":
            payload.update(password=entry.password, totp_secret=entry.mfa_secret)
        else:
            payload["otp_url"] = entry.mail_url
        c.request("POST", b.OPS + "/accounts", payload)
        val = ns["query"](f"SELECT row_to_json(t) FROM openai_oauth_reauth_configs t WHERE account_id={int(aid)}")
        assert val["login_email"].casefold() == entry.email.casefold() and val["credential_mode"] == mode
        secret = ns["dec"](val.get("totp_secret_ciphertext"))
        if secret.lstrip().startswith("{"):
            secret = json.loads(secret)["secret"]
        assert ns["dec"](val.get("password_ciphertext")) == entry.password and secret == entry.mfa_secret
        if mode == "email_otp_url":
            assert ns["dec"](val.get("otp_url_ciphertext")) == entry.mail_url

    def _record_special_error(
        *,
        aid: int,
        name: str,
        listed_email: str,
        login_email: str,
        created_at_cst: str,
        code: str,
        stage: str,
        conflict_accounts: list[dict[str, Any]] | None = None,
        entry: Any = None,
    ) -> None:
        with io_lock:
            special_error_records.append({
                "account_id": aid,
                "name": name,
                "listed_email": listed_email,
                "login_email": login_email,
                "created_at_cst": created_at_cst,
                "code": code,
                "stage": stage,
                "material_source": "openai_oauth_reauth_configs",
                "conflict_accounts": conflict_accounts or [],
                # Private fields stripped when generating public/QQ markdown report.
                "_password": getattr(entry, "password", "") if entry is not None else "",
                "_mfa_secret": getattr(entry, "mfa_secret", "") if entry is not None else "",
                "_mail_url": getattr(entry, "mail_url", "") if entry is not None else "",
            })

    @contextmanager
    def committing(current: dict[str, Any]):
        with route_guard:
            ensure_running(current)
            try:
                yield
            except BaseException:
                if current.get("write_started"):
                    halt(current, "write_requires_review")
                raise
            finally:
                invalidate_read_caches()

    def process_item(index: int, target: dict[str, Any]) -> None:
        aid = int(target["id"])
        tname = str(target.get("name") or "")
        created_at_cst = format_created_at_cst(target.get("created_at"))
        listed_email = str(target.get("cred_email") or "").strip().lower()
        current: dict[str, Any] = {
            "account_id": aid,
            "index": index,
            "name": tname,
            "stage": "preflight",
            "write_started": False,
        }
        with io_lock:
            if state.get("halted"):
                raise RuntimeError("batch_halted")
            state["active_workers"][str(aid)] = current
            save_state()
        emit("account_started", account_id=aid, index=index, total=len(targets))

        portal = None
        entry = None
        proof = None
        route: dict[str, Any] | None = None
        stage = "preflight"
        security_retry_used = 0
        old_proxy_id = target.get("proxy_id")
        first_403_route: dict[str, Any] | None = None
        identity_meta: dict[str, Any] = {}
        conflict_accounts: list[dict[str, Any]] = []
        portal_lookup_invalid = False
        result: dict[str, Any] = {
            "account_id": aid,
            "name": tname,
            "listed_email": listed_email,
            "email": listed_email,
            "created_at_cst": created_at_cst,
            "status": "failed",
            "stage": stage,
            "code": "unexpected_abort",
            "raw_code": "",
        }

        def event(val: str) -> None:
            nonlocal stage
            ensure_running(current)
            stage = val
            with io_lock:
                current["stage"] = val
                save_state()
            emit("stage", account_id=aid, stage=val)

        try:
            c = get_admin()
            try:
                a = ns["account"](c, aid)
            except Exception as exc:
                if getattr(exc, "status", None) == 401 or "401" in str(exc):
                    c = get_admin(refresh=True)
                    a = ns["account"](c, aid)
                else:
                    raise
            old_proxy_id = a.get("proxy_id")
            if banned_group_id in {int(g) for g in (a.get("group_ids") or [])}:
                raise ProtocolError("Already banned", "already_banned")
            if a.get("platform") != "openai" or a.get("type") != "oauth":
                raise ProtocolError("Account type changed", "account_changed")
            if a.get("status") != "error":
                raise ProtocolError("No longer error", "account_not_error")
            current_op = get_account_op_status(aid)
            if str(current_op.get("active_task_status") or "").strip().lower() in ("queued", "running", "pending", "callback_processing"):
                raise ProtocolError("Account has an active task", "busy")

            old = raw_account(aid)
            if not old or old.get("deleted_at") is not None:
                raise ProtocolError("Account missing", "account_changed")
            created_at_cst = format_created_at_cst(old.get("created_at")) or created_at_cst
            write_private(batch_dir / f"account-{aid}-before.json", old)
            co = ns["query"](f"SELECT COALESCE((SELECT row_to_json(t) FROM openai_oauth_reauth_configs t WHERE account_id={aid}),'null'::json)")
            write_private(batch_dir / f"account-{aid}-config-before.json", co)
            if not co:
                raise ProtocolError("登录配置缺失", "credentials_missing")

            secret = ns["dec"](co.get("totp_secret_ciphertext"))
            factor = ""
            if secret.lstrip().startswith("{"):
                binding = json.loads(secret)
                secret = binding.get("secret", "")
                factor = binding.get("factor_id", "")
            login_email = str(co.get("login_email") or "").strip().lower()
            password = ns["dec"](co.get("password_ciphertext"))
            otp_url = ns["dec"](co.get("otp_url_ciphertext"))
            if not otp_url:
                with route_guard:
                    live_cfg = json.loads(relogin_cfg_path.read_text(encoding="utf-8")) if relogin_cfg_path.is_file() else {}
                    otp_url = str((live_cfg.get("mailboxes") or {}).get(login_email, "")).strip()
            listed_email = listed_email or login_email
            if (not password or not secret) and not otp_url.startswith("https://"):
                raise ProtocolError("登录凭据缺失", "credentials_missing")
            entry = b.Entry(login_email, password, secret, otp_url)
            original_email = entry.email

            portal = ns["PortalRecovery"](entry, store, STOP, event) if entry.password else None
            if portal is not None:
                prior = store.data.get(portal.original, {})
                if ns["confirmed"](prior):
                    entry, proof = portal.result(prior)
                if not entry.mail_url:
                    try:
                        entry, url, lookup_proof = portal.lookup()
                        entry.mail_url = url
                        proof = lookup_proof or proof
                    except Exception as exc:
                        err_c = getattr(exc, "code", "")
                        if err_c != "portal_credentials_invalid" and type(exc).__name__ != "MailboxError":
                            raise
                        if err_c == "portal_credentials_invalid":
                            portal_lookup_invalid = True
                        emit("mailbox_lookup_unavailable", account_id=aid, code=err_c or "mailbox_unavailable")

            all_accts, _ = get_inventory(c)
            conflict_accounts = find_identity_conflicts(all_accts, aid, entry.email, canonical, b.account_emails)
            if conflict_accounts:
                raise ProtocolError("Confirmed email already belongs to another record", "existing_identity_conflict")

            route = choose_route(c, aid, a, keep_current_ok=True)
            with io_lock:
                current.update(proxy_id=route["proxy_id"], exit_ip=route["exit_ip"], old_proxy_id=old_proxy_id)
                save_state()

            def network(info: dict[str, Any]) -> None:
                with route_guard:
                    ip = info.get("exit_ip") if info.get("exit_observed") else None
                    if is_403_excluded(retry_excluded.get(aid, []), proxy_id=route["proxy_id"], proxy_url=route["proxy_url"], host=route.get("host", ""), port=route.get("port"), exit_ip=str(ip or "")):
                        raise ProtocolError("Session uses an excluded 403 route", "retry_exit_not_changed")
                    if ip and str(ip) != route["exit_ip"]:
                        raise ProtocolError("Session uses a different measured exit", "active_exit_changed")
                    if info.get("country_code") and str(info["country_code"]).upper() not in supported_countries:
                        raise ProtocolError("Active route country unsupported", "exit_country_mismatch")
                    assert active_exits.get(route["exit_ip"]) == aid, "exit_lease_missing"
                    emit("network", account_id=aid, phase=info.get("phase"), country=info.get("country_code"), exit_ip=route["exit_ip"])

            expected_ws = resolve_expected_workspace(
                old.get("credentials") if isinstance(old.get("credentials"), dict) else {},
                allow_upstream_id_change=allow_upstream_id_change,
            )
            if expected_ws:
                emit("workspace_pinned", account_id=aid, workspace_id=expected_ws)

            rebound_count = 0
            while True:
                try:
                    candidate = ns["login"](
                        entry,
                        route["proxy_url"],
                        timeout=600,
                        mail_timeout=180,
                        stop_event=STOP,
                        on_step=event,
                        expected_exit_ip="",
                        on_network=network,
                        ipv4_only=True,
                        verify_exit_ip=False,
                        fallback_location=route,
                        mailbox_resolver=portal.resolver if portal else None,
                        expected_workspace=expected_ws,
                        expected_factor_id=factor,
                    )
                    break
                except ns["Rebound"] as changed:
                    if rebound_count:
                        raise ProtocolError("Repeated mailbox changes", "portal_unconfirmed")
                    rebound_count += 1
                    entry, proof = changed.entry, changed.proof
                    event("email_rebound")
                except Exception as exc:
                    up_status = getattr(exc, "upstream_status", None)
                    err_code = str(getattr(exc, "code", "") or "").lower()
                    if up_status != 403 or err_code in BAN_CONFIRMED_CODES or security_retry_used >= max(0, int(extra_403_attempts)):
                        raise
                    security_retry_used += 1
                    first_403_route = dict(route)
                    with route_guard:
                        with io_lock:
                            state["security_retry_used"][str(aid)] = security_retry_used
                            save_state()
                        retry_excluded.setdefault(aid, []).append(dict(route))
                        emit("security_403_retry", account_id=aid, old_proxy_id=route["proxy_id"], old_exit_ip=route["exit_ip"], extra_attempt=security_retry_used)
                        release_exit(aid)
                    event("retrying_different_exit")
                    route = choose_route(c, aid, a, keep_current_ok=False)
                    with io_lock:
                        current.update(proxy_id=route["proxy_id"], exit_ip=route["exit_ip"])
                        save_state()

            b.verify_login_identity(candidate, entry.email)
            if not candidate.get("access_token") or not candidate.get("refresh_token"):
                raise ProtocolError("fresh_oauth_tokens_incomplete", "fresh_oauth_tokens_incomplete")
            identity_meta = evaluate_identity_update(
                old.get("credentials") or {},
                candidate,
                allow_id_change=allow_upstream_id_change,
            )
            if not identity_meta["ok"]:
                raise ProtocolError(identity_meta["code"], identity_meta["code"])

            plan_type = str(candidate.get("plan_type") or candidate.get("chatgpt_plan_type") or "").strip().lower()
            if plan_type == "free":
                classification, gid = "free", free_group_id
            elif is_paid_plan(plan_type):
                classification, gid = "paid", paid_group_id
            else:
                raise ProtocolError("Unknown plan", "unknown_plan")

            if entry.email != original_email and not (proof and proof.get("remote_outcome") == "changed" and proof.get("current_email") == entry.email):
                raise ProtocolError("Email mapping not confirmed", "portal_unconfirmed")
            write_private(batch_dir / f"account-{aid}-candidate.json", candidate)

            with committing(current):
                all_accts_now = list_accounts_safe(c)
                conflict_accounts = find_identity_conflicts(
                    all_accts_now,
                    aid,
                    entry.email,
                    canonical,
                    b.account_emails,
                    new_chatgpt_account_id=str(candidate.get("chatgpt_account_id") or ""),
                    new_chatgpt_user_id=str(candidate.get("chatgpt_user_id") or ""),
                )
                if conflict_accounts:
                    raise ProtocolError("Confirmed email or upstream identity belongs to another record", "existing_identity_conflict")

                ok_oai, fp_retest, retest_lat, _ = _probe_openai_endpoint(ns, route["proxy_url"], route["country_code"], locations, route["proxy_id"])
                if not ok_oai or retest_lat is None or retest_lat >= max_lat_ms:
                    raise ProtocolError("Route no longer qualified", "route_retest_failed")
                route["latency_ms"] = round(retest_lat, 1)

                now_raw = raw_account(aid)
                if not now_raw or not _stable_account(old, now_raw):
                    raise ProtocolError("Account changed during login", "account_changed")
                fresh = ns["account"](c, aid)
                if set(fresh.get("group_ids") or []) != set(a.get("group_ids") or []):
                    raise ProtocolError("Groups changed during login", "account_changed")

                protected = {
                    "access_token", "refresh_token", "id_token", "expires_at", "_token_version",
                    "email", "chatgpt_account_id", "account_id", "chatgpt_user_id", "user_id",
                    "client_id", "plan_type", "subscription_expires_at",
                }
                credentials = {k: v for k, v in (old.get("credentials") or {}).items() if k not in protected}
                credentials.update({k: v for k, v in candidate.items() if k not in ("type", "last_refresh", "expired", "expires_in")})

                if classification == "free":
                    groups = [int(free_group_id)]
                    target_proxy_id = 0
                else:
                    groups = sorted((set(int(g) for g in (a.get("group_ids") or [])) - {int(paid_group_id), int(free_group_id), int(banned_group_id)}) | {int(gid)})
                    target_proxy_id = int(route["proxy_id"])

                payload: dict[str, Any] = {
                    "credentials": credentials,
                    "proxy_id": target_proxy_id,
                    "group_ids": groups,
                    "extra": dict(a.get("extra") or {}, openai_request_timezone=route["timezone"]),
                }
                if not (old.get("credentials") or {}).get("refresh_token") and old.get("expires_at") and (old.get("credentials") or {}).get("expires_at"):
                    try:
                        if dt.datetime.fromisoformat(str(old["expires_at"]).replace("Z", "+00:00")) == dt.datetime.fromisoformat(str(old["credentials"]["expires_at"]).replace("Z", "+00:00")):
                            payload["expires_at"] = 0
                    except Exception:
                        pass

                event("applying_credentials")
                with io_lock:
                    ensure_running()
                    current["write_started"] = True
                    save_state()

                c.request("PUT", f"/api/v1/admin/accounts/{aid}", payload)
                if classification == "free":
                    c.request("POST", f"/api/v1/admin/accounts/{aid}/schedulable", {"schedulable": False})
                mode_now = "password_totp" if (entry.password and entry.mfa_secret) else "email_otp_url"
                if (
                    entry.email.casefold() != original_email.casefold()
                    or (co or {}).get("credential_mode") != mode_now
                    or (mode_now == "email_otp_url" and ns["dec"]((co or {}).get("otp_url_ciphertext")) != entry.mail_url)
                ):
                    apply_login_config(c, entry, aid, co)
                if entry.mail_url:
                    mailbox_update(entry.email, entry.mail_url)
                c.request("POST", f"/api/v1/admin/accounts/{aid}/clear-error", {})
                if current_op.get("auto_relogin_exhausted"):
                    c.request("POST", b.OPS + f"/accounts/{aid}/resume-relogin-budget", {"confirm": True})

                final = ns["account"](c, aid)
                raw = raw_account(aid)
                assert raw is not None and raw.get("deleted_at") is None
                assert all(raw["credentials"].get(k) == candidate.get(k) for k in ("access_token", "refresh_token", "id_token", "chatgpt_account_id", "chatgpt_user_id", "email", "plan_type")), "fresh_token_readback_mismatch"
                assert raw["name"] == old["name"] and set(final.get("group_ids") or []) == set(groups), "settings_readback_mismatch"
                if classification == "free":
                    assert final.get("proxy_id") is None and final.get("schedulable") is False, "free_readback_mismatch"
                else:
                    assert raw.get("proxy_id") == target_proxy_id, "proxy_readback_mismatch"

            result = {
                "account_id": aid,
                "name": tname,
                "listed_email": listed_email,
                "email": entry.email,
                "created_at_cst": created_at_cst,
                "status": "succeeded",
                "stage": "verified_credentials",
                "code": "",
                "raw_code": "",
                "classification": classification,
                "plan_type": plan_type,
                "group_ids": groups,
                "proxy_id": None if classification == "free" else route["proxy_id"],
                "proxy_name": "" if classification == "free" else route["proxy_name"],
                "old_proxy_id": old_proxy_id,
                "exit_ip": route["exit_ip"],
                "latency_ms": route["latency_ms"],
                "extra_403_attempts": security_retry_used,
                "first_403_proxy_id": first_403_route["proxy_id"] if first_403_route else None,
                "first_403_exit_ip": first_403_route["exit_ip"] if first_403_route else None,
                "identity_changed": bool(identity_meta.get("identity_changed")),
                "old_chatgpt_account_id": identity_meta.get("old_chatgpt_account_id", ""),
                "new_chatgpt_account_id": identity_meta.get("new_chatgpt_account_id", ""),
                "old_chatgpt_user_id": identity_meta.get("old_chatgpt_user_id", ""),
                "new_chatgpt_user_id": identity_meta.get("new_chatgpt_user_id", ""),
                "old_tz": (a.get("extra") or {}).get("openai_request_timezone") or "",
                "new_tz": route["timezone"],
                "backend_status": final.get("status"),
            }
        except Exception as exc:
            raw_code = str(getattr(exc, "code", "") or "").lower()
            up_status = getattr(exc, "upstream_status", None)
            code = raw_code or (str(exc) if isinstance(exc, AssertionError) else type(exc).__name__)
            if up_status == 403 and raw_code not in BAN_CONFIRMED_CODES:
                code = "security_check"
            elif up_status == 429 and not raw_code:
                code = "rate_limited"
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,100}", code):
                code = "authorization_failed"
            if current.get("write_started"):
                halt(current, code)
                result = {
                    "account_id": aid,
                    "name": tname,
                    "status": "halted",
                    "stage": stage,
                    "code": code,
                    "raw_code": raw_code,
                    "upstream_status": up_status,
                    "reason_zh": f"写入阶段异常({code})，已中止批次待人工核查后台",
                }
            else:
                if code in ("portal_credentials_invalid", "existing_identity_conflict") or (portal_lookup_invalid and code in ("mailbox_required", "mailbox")):
                    rec_code = "portal_credentials_invalid" if (code != "existing_identity_conflict" and portal_lookup_invalid) else code
                    _record_special_error(
                        aid=aid,
                        name=tname,
                        listed_email=listed_email,
                        login_email=entry.email if entry is not None else listed_email,
                        created_at_cst=created_at_cst,
                        code=rec_code,
                        stage="portal_lookup" if (rec_code == "portal_credentials_invalid" and portal_lookup_invalid) else stage,
                        conflict_accounts=conflict_accounts,
                        entry=entry,
                    )
                skip_codes = ("already_banned", "account_not_error", "busy")
                result = {
                    "account_id": aid,
                    "name": tname,
                    "listed_email": listed_email,
                    "email": entry.email if entry is not None else listed_email,
                    "created_at_cst": created_at_cst,
                    "status": "deferred_timeout" if code == "deferred_timeout" else ("skipped" if code in skip_codes else "failed"),
                    "stage": stage,
                    "code": code,
                    "raw_code": raw_code,
                    "upstream_status": up_status,
                    "proxy_id": (route or {}).get("proxy_id") if route else old_proxy_id,
                    "proxy_name": (route or {}).get("proxy_name") or target.get("proxy_name") or "",
                    "proxy_status": target.get("proxy_status") or "",
                    "exit_ip": (route or {}).get("exit_ip") or "",
                    "extra_403_attempts": security_retry_used,
                    "first_403_proxy_id": first_403_route["proxy_id"] if first_403_route else None,
                    "first_403_exit_ip": first_403_route["exit_ip"] if first_403_route else None,
                    "conflict_accounts": conflict_accounts,
                }
        finally:
            if portal is not None:
                try:
                    portal.close()
                except Exception:
                    pass
            release_exit(aid)
            with io_lock:
                state["results"].append(result)
                state["active_workers"].pop(str(aid), None)
                save_state()
            emit("account_result", account_id=aid, status=result["status"], code=result.get("code", ""), stage=result.get("stage", ""), extra_403_attempts=result.get("extra_403_attempts", 0))
        return result

    def _on_signal(signum: int, frame: Any) -> None:
        draining.set()

    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)

    try:
        with ns["lease"](str(route_lock_path), STOP):
            save_state()
            emit("batch_started", total=len(targets), max_concurrency=workers, per_exit_concurrency=1)
            original_ids = {int(t["id"]) for t in targets}
            queue = iter(enumerate(targets, 1))
            vip_buffer: collections.deque[dict[str, Any]] = collections.deque()
            seen_ids: set[int] = set()
            vip_dispatched_ids: set[int] = set()
            next_vip_idx = len(targets)
            exhausted = False
            pending: dict[Any, tuple[dict[str, Any], bool]] = {}

            def _pull_vip_preempt() -> None:
                if vip_pop_fn is None or state.get("halted") or draining.is_set():
                    return
                if deadline is not None and time.monotonic() >= deadline:
                    return
                try:
                    popped = vip_pop_fn(set(seen_ids)) or []
                except Exception as exc:
                    emit("vip_preempt_poll_error", error=f"{type(exc).__name__}:{str(exc)[:100]}")
                    return
                for vt in popped:
                    if not isinstance(vt, dict) or vt.get("id") is None:
                        continue
                    vaid = int(vt["id"])
                    if vaid in seen_ids or any(int(x["id"]) == vaid for x in vip_buffer):
                        continue
                    vip_buffer.append(dict(vt))

            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="daily-relogin") as pool:
                while True:
                    _pull_vip_preempt()
                    while len(pending) < workers:
                        if state.get("halted") or draining.is_set() or (deadline is not None and time.monotonic() >= deadline):
                            if not exhausted:
                                for _, rem_t in queue:
                                    raid = int(rem_t["id"])
                                    if raid in seen_ids:
                                        continue
                                    seen_ids.add(raid)
                                    state["results"].append({
                                        "account_id": raid,
                                        "name": str(rem_t.get("name") or ""),
                                        "status": "deferred_timeout",
                                        "stage": "queue",
                                        "code": "deferred_timeout",
                                        "raw_code": "",
                                    })
                                exhausted = True
                            break
                        if vip_buffer:
                            vitem = vip_buffer.popleft()
                            vaid = int(vitem["id"])
                            if vaid in seen_ids:
                                continue
                            seen_ids.add(vaid)
                            vip_dispatched_ids.add(vaid)
                            next_vip_idx += 1
                            if vaid not in original_ids:
                                with io_lock:
                                    state["total"] = int(state.get("total") or 0) + 1
                                    save_state()
                            emit("vip_preempt_started", account_id=vaid, name=str(vitem.get("name") or ""))
                            pending[pool.submit(process_item, next_vip_idx, vitem)] = (vitem, True)
                            continue
                        if exhausted:
                            break
                        try:
                            idx, item = next(queue)
                        except StopIteration:
                            exhausted = True
                            break
                        aid = int(item["id"])
                        if aid in seen_ids:
                            continue
                        seen_ids.add(aid)
                        pending[pool.submit(process_item, idx, item)] = (item, False)
                    if not pending:
                        _pull_vip_preempt()
                        if vip_buffer and not state.get("halted") and not draining.is_set() and (deadline is None or time.monotonic() < deadline):
                            continue
                        break
                    done_futs, _ = wait(pending, timeout=1.0, return_when=FIRST_COMPLETED)
                    for fut in done_futs:
                        done_item, is_vip = pending.pop(fut)
                        try:
                            res_obj = fut.result()
                        except Exception as exc:
                            halt(None, getattr(exc, "code", "") or type(exc).__name__)
                            continue
                        if is_vip and on_vip_result_fn is not None and isinstance(res_obj, dict):
                            try:
                                on_vip_result_fn(dict(res_obj))
                            except Exception as exc:
                                emit("vip_preempt_callback_error", account_id=int(done_item["id"]), error=f"{type(exc).__name__}:{str(exc)[:100]}")
            state["finished"] = _stamp()
            save_state()
            emit("batch_finished", total=len(state["results"]), halted=state["halted"])
    finally:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)

    halted_reason = str(state.get("halt_code") or "") if state.get("halted") else ""
    return {
        "outcomes": list(state["results"]),
        "special_error_records": special_error_records,
        "halted_reason": halted_reason,
        "max_observed_active_workers": state.get("max_observed_active_workers", 0),
    }
