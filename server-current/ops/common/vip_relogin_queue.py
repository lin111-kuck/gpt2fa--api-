#!/usr/bin/env python3
"""Cross-process priority queue for Business VIP 401 instant relogin & running-batch preemption."""
from __future__ import annotations

import datetime as dt
try:
    import fcntl
except ImportError:  # Windows local test environment
    fcntl = None  # type: ignore[assignment]
import json
import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

TZ_SHANGHAI = dt.timezone(dt.timedelta(hours=8))
DEFAULT_VIP_QUEUE_PATH = Path("/var/lib/sub2api-profile-login/vip-priority-queue.json")


def _lock_path_for(queue_path: Path) -> Path:
    return queue_path.with_suffix(queue_path.suffix + ".lock")


@contextmanager
def _locked_queue(queue_path: Path) -> Iterator[None]:
    queue_path.parent.mkdir(parents=True, exist_ok=True)
    lock_p = _lock_path_for(queue_path)
    fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except Exception:
                pass
        os.close(fd)


def _read_unlocked(queue_path: Path) -> dict[str, Any]:
    if not queue_path.is_file():
        return {"version": 1, "items": {}}
    try:
        data = json.loads(queue_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("items"), dict):
            return data
    except Exception:
        pass
    return {"version": 1, "items": {}}


def _write_unlocked(queue_path: Path, data: dict[str, Any]) -> None:
    queue_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{queue_path.name}.", dir=str(queue_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, queue_path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def enqueue_vip_relogin(
    entries: list[dict[str, Any]],
    *,
    queue_path: Path = DEFAULT_VIP_QUEUE_PATH,
    now_ts: float | None = None,
) -> list[int]:
    """Atomically enqueue Business 401 account entries into the shared VIP priority queue."""
    if not entries:
        return []
    ts = float(now_ts if now_ts is not None else time.time())
    ts_cst = dt.datetime.fromtimestamp(ts, tz=TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S CST")
    added: list[int] = []
    with _locked_queue(queue_path):
        data = _read_unlocked(queue_path)
        items = dict(data.get("items") or {})
        for raw in entries:
            if not isinstance(raw, dict) or raw.get("account_id") is None:
                continue
            aid = int(raw["account_id"])
            key = str(aid)
            prev = items.get(key) if isinstance(items.get(key), dict) else None
            enq_ts = float(prev.get("enqueued_at_ts") or ts) if prev else ts
            enq_cst = str(prev.get("enqueued_at_cst") or ts_cst) if prev else ts_cst
            items[key] = {
                "account_id": aid,
                "name": str(raw.get("name") or (prev or {}).get("name") or ""),
                "reason": str(raw.get("reason") or "business_401"),
                "error_preview": str(raw.get("error_preview") or "")[:160],
                "enqueued_at_ts": enq_ts,
                "enqueued_at_cst": enq_cst,
                "updated_at_ts": ts,
            }
            if prev is None:
                added.append(aid)
        data["version"] = 1
        data["items"] = items
        data["updated_at_ts"] = ts
        _write_unlocked(queue_path, data)
    return added


def list_vip_relogin_items(
    *,
    queue_path: Path = DEFAULT_VIP_QUEUE_PATH,
) -> list[dict[str, Any]]:
    """Return currently queued VIP relogin entries in FIFO order."""
    if not queue_path.is_file():
        return []
    with _locked_queue(queue_path):
        data = _read_unlocked(queue_path)
        items = data.get("items") or {}
        out = [dict(v) for v in items.values() if isinstance(v, dict) and v.get("account_id") is not None]
    out.sort(key=lambda x: (float(x.get("enqueued_at_ts") or 0.0), int(x["account_id"])))
    return out


def pop_vip_relogin_items(
    *,
    queue_path: Path = DEFAULT_VIP_QUEUE_PATH,
    max_items: int = 1,
    exclude_ids: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Atomically pop up to max_items oldest queued VIP entries not in exclude_ids."""
    if max_items <= 0 or not queue_path.is_file():
        return []
    excl = {int(x) for x in (exclude_ids or set())}
    popped: list[dict[str, Any]] = []
    with _locked_queue(queue_path):
        data = _read_unlocked(queue_path)
        items = dict(data.get("items") or {})
        ordered = [
            (k, v)
            for k, v in items.items()
            if isinstance(v, dict) and v.get("account_id") is not None and int(v["account_id"]) not in excl
        ]
        ordered.sort(key=lambda kv: (float(kv[1].get("enqueued_at_ts") or 0.0), int(kv[1]["account_id"])))
        for k, v in ordered[:max_items]:
            popped.append(dict(v))
            items.pop(k, None)
        if popped:
            data["items"] = items
            data["updated_at_ts"] = time.time()
            _write_unlocked(queue_path, data)
    return popped


def remove_vip_relogin_ids(
    account_ids: list[int] | set[int],
    *,
    queue_path: Path = DEFAULT_VIP_QUEUE_PATH,
) -> int:
    """Remove specific account IDs from the VIP priority queue."""
    if not account_ids or not queue_path.is_file():
        return 0
    targets = {str(int(x)) for x in account_ids}
    removed = 0
    with _locked_queue(queue_path):
        data = _read_unlocked(queue_path)
        items = dict(data.get("items") or {})
        for k in targets:
            if k in items:
                items.pop(k, None)
                removed += 1
        if removed:
            data["items"] = items
            data["updated_at_ts"] = time.time()
            _write_unlocked(queue_path, data)
    return removed
