#!/usr/bin/env python3
"""Shared OpenAI-latency tiered proxy/exit-IP capacity rules with progressive soft-cap overflow."""
from __future__ import annotations

from typing import Any

# Ordered strictly by ascending max_latency_ms (exclusive upper bound).
# <200ms: 10 (soft), <400ms: 4 (soft), <600ms: 2 (hard), <1000ms: 1 (hard).
DEFAULT_CAPACITY_TIERS: tuple[dict[str, Any], ...] = (
    {"max_latency_ms": 200, "cap": 10, "soft": True},
    {"max_latency_ms": 400, "cap": 4, "soft": True},
    {"max_latency_ms": 600, "cap": 2, "soft": False},
    {"max_latency_ms": 1000, "cap": 1, "soft": False},
)


def normalize_capacity_tiers(raw: Any = None) -> tuple[dict[str, Any], ...]:
    """Validate and sort configured capacity tiers; fall back to defaults if empty/invalid."""
    if not isinstance(raw, (list, tuple)) or not raw:
        return DEFAULT_CAPACITY_TIERS
    parsed: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            max_ms = int(item["max_latency_ms"])
            cap = int(item["cap"])
        except (KeyError, TypeError, ValueError):
            continue
        if max_ms <= 0 or cap <= 0:
            continue
        parsed.append({
            "max_latency_ms": max_ms,
            "cap": cap,
            "soft": bool(item.get("soft", False)),
        })
    if not parsed:
        return DEFAULT_CAPACITY_TIERS
    parsed.sort(key=lambda t: t["max_latency_ms"])
    return tuple(parsed)


def max_eligible_latency_ms(tiers: tuple[dict[str, Any], ...] = DEFAULT_CAPACITY_TIERS) -> int:
    norm = normalize_capacity_tiers(tiers)
    return int(norm[-1]["max_latency_ms"])


def get_latency_tier(
    latency_ms: float | int | None,
    tiers: tuple[dict[str, Any], ...] = DEFAULT_CAPACITY_TIERS,
) -> tuple[int, int, bool] | None:
    """Return (tier_index, base_cap, is_soft) for an OpenAI latency measurement, or None if ineligible."""
    if latency_ms is None or isinstance(latency_ms, bool):
        return None
    try:
        lat = float(latency_ms)
    except (TypeError, ValueError):
        return None
    if lat < 0:
        return None
    norm = normalize_capacity_tiers(tiers)
    for idx, tier in enumerate(norm):
        if lat < float(tier["max_latency_ms"]):
            return idx, int(tier["cap"]), bool(tier["soft"])
    return None


def evaluate_exit_capacity(
    latency_ms: float | int | None,
    exit_count: int,
    *,
    allow_soft_overflow: bool = True,
    tiers: tuple[dict[str, Any], ...] = DEFAULT_CAPACITY_TIERS,
) -> dict[str, Any]:
    """Evaluate whether an exit IP can accept another paid/unknown account under tiered caps."""
    info = get_latency_tier(latency_ms, tiers)
    if info is None:
        return {
            "eligible": False,
            "is_overflow": False,
            "tier_index": 99,
            "base_cap": 0,
            "is_soft": False,
            "load_ratio": 9999.0,
            "latency_ms": None if latency_ms is None else float(latency_ms),
        }
    tier_idx, base_cap, is_soft = info
    cnt = max(0, int(exit_count))
    ratio = cnt / float(base_cap)
    under_base = cnt < base_cap
    eligible = under_base or (allow_soft_overflow and is_soft)
    return {
        "eligible": eligible,
        "is_overflow": bool(eligible and not under_base),
        "tier_index": tier_idx,
        "base_cap": base_cap,
        "is_soft": is_soft,
        "load_ratio": ratio,
        "latency_ms": float(latency_ms),
    }


def exit_rank_key(
    latency_ms: float | int | None,
    exit_count: int,
    proxy_count: int,
    geo_tier: int,
    proxy_id: int,
    *,
    tiers: tuple[dict[str, Any], ...] = DEFAULT_CAPACITY_TIERS,
) -> tuple[Any, ...]:
    """Rank eligible exits:
    Pass 0: strictly under base cap (faster tier -> geo -> lower exit load -> lower proxy load -> latency -> id).
    Pass 1: soft-cap overflow on soft tiers (<200ms & <400ms) ordered by proportional load_ratio (exit_count / base_cap).
    """
    ev = evaluate_exit_capacity(latency_ms, exit_count, allow_soft_overflow=True, tiers=tiers)
    lat_val = ev["latency_ms"] if ev["latency_ms"] is not None else 9999.0
    if not ev["is_overflow"]:
        return (
            0,
            ev["tier_index"],
            geo_tier,
            int(exit_count),
            int(proxy_count),
            lat_val,
            int(proxy_id),
        )
    return (
        1,
        round(ev["load_ratio"], 6),
        ev["tier_index"],
        geo_tier,
        int(exit_count),
        int(proxy_count),
        lat_val,
        int(proxy_id),
    )


def pick_best_exit_id(
    candidate_ids: list[int],
    latency_fn: Any,
    exit_count_fn: Any,
    proxy_count_fn: Any,
    geo_tier_fn: Any,
    *,
    allow_soft_overflow: bool = True,
    tiers: tuple[dict[str, Any], ...] = DEFAULT_CAPACITY_TIERS,
) -> tuple[int | None, dict[str, Any] | None]:
    """Pick the best candidate proxy ID under tiered caps, falling back to soft-cap overflow when enabled."""
    best_id: int | None = None
    best_key: tuple[Any, ...] | None = None
    best_eval: dict[str, Any] | None = None
    for pid in candidate_ids:
        lat = latency_fn(pid)
        ecnt = int(exit_count_fn(pid))
        pcnt = int(proxy_count_fn(pid))
        ev = evaluate_exit_capacity(lat, ecnt, allow_soft_overflow=allow_soft_overflow, tiers=tiers)
        if not ev["eligible"]:
            continue
        key = exit_rank_key(lat, ecnt, pcnt, int(geo_tier_fn(pid)), int(pid), tiers=tiers)
        if best_key is None or key < best_key:
            best_key = key
            best_id = int(pid)
            best_eval = ev
    return best_id, best_eval
