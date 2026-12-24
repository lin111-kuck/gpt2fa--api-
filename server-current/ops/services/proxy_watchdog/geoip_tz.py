#!/usr/bin/env python3
"""Exit IP geolocation & exact city-to-IANA timezone resolver with local TTL cache."""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CACHE_PATH = Path("/var/log/sub2api-proxy-watchdog/geoip_cache.json")
CACHE_TTL_SECONDS = 24 * 3600

CITY_REGION_TZ_OVERRIDES = {
    ("US", "san jose"): "America/Los_Angeles",
    ("US", "santa clara"): "America/Los_Angeles",
    ("US", "los angeles"): "America/Los_Angeles",
    ("US", "seattle"): "America/Los_Angeles",
    ("US", "california"): "America/Los_Angeles",
    ("US", "phoenix"): "America/Phoenix",
    ("US", "scottsdale"): "America/Phoenix",
    ("US", "arizona"): "America/Phoenix",
    ("US", "new york"): "America/New_York",
    ("US", "newark"): "America/New_York",
    ("US", "ashburn"): "America/New_York",
    ("US", "miami"): "America/New_York",
    ("US", "atlanta"): "America/New_York",
    ("US", "virginia"): "America/New_York",
    ("US", "dallas"): "America/Chicago",
    ("US", "houston"): "America/Chicago",
    ("US", "chicago"): "America/Chicago",
    ("US", "austin"): "America/Chicago",
    ("US", "denver"): "America/Denver",
    ("US", "salt lake city"): "America/Denver",
    ("JP", "tokyo"): "Asia/Tokyo",
    ("JP", "osaka"): "Asia/Tokyo",
    ("KR", "seoul"): "Asia/Seoul",
    ("SG", "singapore"): "Asia/Singapore",
    ("TW", "taipei"): "Asia/Taipei",
    ("GB", "london"): "Europe/London",
    ("DE", "frankfurt"): "Europe/Berlin",
    ("DE", "berlin"): "Europe/Berlin",
}

COUNTRY_DEFAULT_TZ = {
    "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul",
    "SG": "Asia/Singapore",
    "TW": "Asia/Taipei",
    "GB": "Europe/London",
    "DE": "Europe/Berlin",
    "FR": "Europe/Paris",
    "NL": "Europe/Amsterdam",
    "AU": "Australia/Sydney",
}


def valid_tz(tz: str | None) -> str | None:
    if not tz or not isinstance(tz, str):
        return None
    try:
        ZoneInfo(tz.strip())
        return tz.strip()
    except ZoneInfoNotFoundError:
        return None


def atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def load_cache() -> dict[str, Any]:
    if not CACHE_PATH.exists():
        return {}
    try:
        data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _fetch_json(url: str, timeout: int = 6) -> dict[str, Any] | None:
    req = urllib.request.Request(url, headers={"User-Agent": "sub2api-proxy-watchdog/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            obj = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _derive_tz(country: str, region: str, city: str, raw_tz: str | None) -> str | None:
    c = (country or "").strip().upper()
    for key in ((c, (city or "").strip().lower()), (c, (region or "").strip().lower())):
        if key in CITY_REGION_TZ_OVERRIDES:
            return CITY_REGION_TZ_OVERRIDES[key]
    checked = valid_tz(raw_tz)
    if checked:
        return checked
    if c in COUNTRY_DEFAULT_TZ:
        return COUNTRY_DEFAULT_TZ[c]
    return None


def resolve_ip_geo(ip: str, cache: dict[str, Any] | None = None, save: bool = True) -> dict[str, Any] | None:
    try:
        norm_ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return None

    own_cache = cache is None
    if cache is None:
        cache = load_cache()

    now = int(time.time())
    cached = cache.get(norm_ip)
    if isinstance(cached, dict) and now - int(cached.get("fetched_at", 0)) < CACHE_TTL_SECONDS:
        if valid_tz(cached.get("timezone")):
            return cached

    info = _fetch_json(f"https://ipinfo.io/{norm_ip}/json")
    geo: dict[str, Any] | None = None
    if info and info.get("country"):
        country = str(info.get("country") or "").upper()
        region = str(info.get("region") or "")
        city = str(info.get("city") or "")
        tz = _derive_tz(country, region, city, info.get("timezone"))
        if tz:
            geo = {
                "ip": norm_ip,
                "country": country,
                "region": region,
                "city": city,
                "timezone": tz,
                "source": "ipinfo.io",
                "fetched_at": now,
            }

    if geo is None:
        who = _fetch_json(f"https://ipwho.is/{norm_ip}")
        if who and who.get("success") is True:
            country = str(who.get("country_code") or "").upper()
            region = str(who.get("region") or "")
            city = str(who.get("city") or "")
            raw_tz = (who.get("timezone") or {}).get("id") if isinstance(who.get("timezone"), dict) else None
            tz = _derive_tz(country, region, city, raw_tz)
            if tz:
                geo = {
                    "ip": norm_ip,
                    "country": country,
                    "region": region,
                    "city": city,
                    "timezone": tz,
                    "source": "ipwho.is",
                    "fetched_at": now,
                }

    if geo is not None:
        cache[norm_ip] = geo
        if own_cache or save:
            atomic_write_json(CACHE_PATH, cache)
    return geo
