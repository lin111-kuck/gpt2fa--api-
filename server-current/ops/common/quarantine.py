#!/usr/bin/env python3
"""Shared helpers for excluding quarantine and no-report groups across ops services."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_QUARANTINE_GROUP_NAMES: tuple[str, ...] = ("free分组", "已封号")
DEFAULT_NO_REPORT_GROUP_NAMES: tuple[str, ...] = ("gpt破甲",)
DAILY_REL_CFG_PATHS: tuple[Path, ...] = (
    Path("/etc/sub2api-ops/daily_relogin.json"),
    Path(__file__).resolve().parents[1] / "services" / "daily_relogin" / "config.json",
)


def _sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _append_unique_name(names: list[str], val: Any) -> None:
    if isinstance(val, str) and val.strip() and val.strip() not in names:
        names.append(val.strip())


def _append_unique_id(ids: list[int], val: Any) -> None:
    if val is not None and val != "":
        gid = int(val)
        if gid not in ids:
            ids.append(gid)


def load_quarantine_group_filter(
    cfg: dict[str, Any] | None = None,
    *,
    daily_cfg_paths: tuple[Path, ...] = DAILY_REL_CFG_PATHS,
) -> tuple[list[int], list[str]]:
    """Return (group_ids, group_names) for quarantine groups excluded from proxy/relogin/monitoring."""
    names: list[str] = list(DEFAULT_QUARANTINE_GROUP_NAMES)
    ids: list[int] = []

    for path in daily_cfg_paths:
        if not path.is_file():
            continue
        try:
            dcfg = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(dcfg, dict):
            _append_unique_name(names, dcfg.get("free_group_name"))
            _append_unique_name(names, dcfg.get("banned_group_name"))
            _append_unique_id(ids, dcfg.get("free_group_id"))
            _append_unique_id(ids, dcfg.get("banned_group_id"))
            break

    if isinstance(cfg, dict):
        for n in cfg.get("ignored_group_names") or []:
            _append_unique_name(names, n)
        for gid in cfg.get("ignored_group_ids") or []:
            _append_unique_id(ids, gid)

    return ids, names


def load_no_report_group_filter(
    cfg: dict[str, Any] | None = None,
) -> tuple[list[int], list[str]]:
    """Return (group_ids, group_names) for non-quarantine groups suppressed from reporting."""
    names: list[str] = list(DEFAULT_NO_REPORT_GROUP_NAMES)
    ids: list[int] = []
    if isinstance(cfg, dict):
        for n in cfg.get("no_report_group_names") or []:
            _append_unique_name(names, n)
        for gid in cfg.get("no_report_group_ids") or []:
            _append_unique_id(ids, gid)
    return ids, names


def load_report_excluded_group_filter(
    cfg: dict[str, Any] | None = None,
    *,
    daily_cfg_paths: tuple[Path, ...] = DAILY_REL_CFG_PATHS,
) -> tuple[list[int], list[str]]:
    """Return combined (group_ids, group_names) suppressed from monitoring and QQ reporting."""
    ids, names = load_quarantine_group_filter(cfg, daily_cfg_paths=daily_cfg_paths)
    nr_ids, nr_names = load_no_report_group_filter(cfg)
    for n in nr_names:
        _append_unique_name(names, n)
    for gid in nr_ids:
        _append_unique_id(ids, gid)
    return ids, names


def _group_match_clauses(alias: str, group_ids: list[int], group_names: list[str]) -> list[str]:
    parts: list[str] = []
    if group_ids:
        id_sql = ",".join(str(int(g)) for g in group_ids)
        parts.append(f"{alias}.id IN ({id_sql})")
    if group_names:
        name_sql = ",".join(_sql_quote(n) for n in group_names)
        parts.append(f"{alias}.name IN ({name_sql})")
    return parts


def sql_group_not_quarantined(
    group_alias: str = "g",
    group_ids: list[int] | None = None,
    group_names: list[str] | None = None,
) -> str:
    """SQL predicate evaluating true when group_alias is NOT in the excluded group set."""
    ids = group_ids or []
    names = list(DEFAULT_QUARANTINE_GROUP_NAMES) if group_names is None else group_names
    clauses = _group_match_clauses(group_alias, ids, names)
    if not clauses:
        return "TRUE"
    return "NOT (" + " OR ".join(clauses) + ")"


def sql_group_id_not_excluded(
    group_id_expr: str = "e.group_id",
    group_ids: list[int] | None = None,
    group_names: list[str] | None = None,
) -> str:
    """SQL predicate evaluating true when group_id_expr is NULL or not an excluded group."""
    ids = group_ids or []
    names = list(DEFAULT_QUARANTINE_GROUP_NAMES) if group_names is None else group_names
    clauses = _group_match_clauses("xg", ids, names)
    if not clauses:
        return "TRUE"
    match_expr = " OR ".join(clauses)
    return (
        f"NOT EXISTS ("
        f"SELECT 1 FROM groups xg "
        f"WHERE xg.id = {group_id_expr} "
        f"AND ({match_expr})"
        f")"
    )


def sql_account_not_in_quarantine_groups(
    account_alias: str = "a",
    group_ids: list[int] | None = None,
    group_names: list[str] | None = None,
) -> str:
    """SQL predicate evaluating true when account_alias does NOT belong to any quarantine group."""
    ids = group_ids or []
    names = list(DEFAULT_QUARANTINE_GROUP_NAMES) if group_names is None else group_names
    clauses = _group_match_clauses("qg", ids, names)
    if not clauses:
        return "TRUE"
    match_expr = " OR ".join(clauses)
    return (
        f"NOT EXISTS ("
        f"SELECT 1 FROM account_groups qag "
        f"JOIN groups qg ON qg.id = qag.group_id "
        f"WHERE qag.account_id = {account_alias}.id "
        f"AND qg.deleted_at IS NULL "
        f"AND ({match_expr})"
        f")"
    )


def sql_account_not_in_report_excluded_groups(
    account_alias: str = "a",
    quarantine_ids: list[int] | None = None,
    quarantine_names: list[str] | None = None,
    no_report_ids: list[int] | None = None,
    no_report_names: list[str] | None = None,
) -> str:
    """Exclude accounts in any quarantine group or belonging solely to no-report groups."""
    parts: list[str] = [
        sql_account_not_in_quarantine_groups(account_alias, quarantine_ids, quarantine_names)
    ]
    nr_ids = no_report_ids or []
    nr_names = list(DEFAULT_NO_REPORT_GROUP_NAMES) if no_report_names is None else no_report_names
    nr_clauses = _group_match_clauses("nrg2", nr_ids, nr_names)
    if nr_clauses:
        match_expr = " OR ".join(nr_clauses)
        parts.append(
            f"NOT ("
            f"EXISTS ("
            f"SELECT 1 FROM account_groups nrag "
            f"JOIN groups nrg ON nrg.id = nrag.group_id "
            f"WHERE nrag.account_id = {account_alias}.id "
            f"AND nrg.deleted_at IS NULL"
            f") AND NOT EXISTS ("
            f"SELECT 1 FROM account_groups nrag2 "
            f"JOIN groups nrg2 ON nrg2.id = nrag2.group_id "
            f"WHERE nrag2.account_id = {account_alias}.id "
            f"AND nrg2.deleted_at IS NULL "
            f"AND NOT ({match_expr})"
            f"))"
        )
    return "(" + " AND ".join(parts) + ")"
