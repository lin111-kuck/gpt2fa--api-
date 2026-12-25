#!/usr/bin/env python3
"""Two-stage proxy probe: lightweight 2-min trace in normal mode; trace+codex in verifying/candidate mode."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import statistics
import subprocess
import time
from typing import Any
from urllib.parse import quote

from geoip_tz import CACHE_PATH, atomic_write_json, load_cache, resolve_ip_geo


def _build_proxy_url(p: dict[str, Any]) -> str:
    scheme = "socks5h" if p["protocol"] == "socks5" else p["protocol"]
    host = p["host"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    auth = ""
    if p.get("username"):
        auth = quote(str(p["username"]), safe="") + ":" + quote(str(p.get("password") or ""), safe="") + "@"
    return f"{scheme}://{auth}{host}:{int(p['port'])}"


def _curl_via_proxy(proxy_url: str, endpoint: str) -> dict[str, Any]:
    urls = {
        "trace": "https://1.1.1.1/cdn-cgi/trace",
        "api": "https://api.openai.com/v1/models",
        "codex": "https://chatgpt.com/backend-api/codex/responses",
    }
    cmd = [
        "curl",
        "-sS",
        "--config",
        "-",
        "--connect-timeout",
        "4",
        "--max-time",
        "8",
        "--max-filesize",
        "65536",
        "--write-out",
        "\n%{http_code}",
        urls[endpoint],
    ]
    if endpoint == "codex":
        cmd += ["-H", "Content-Type: application/json", "--data", "{}"]

    cfg = "proxy = " + json.dumps(proxy_url) + '\nnoproxy = ""\n'
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, input=cfg, text=True, capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        return {"ok": False, "http": 0, "curl_exit": -1, "latency_ms": round((time.monotonic() - t0) * 1000, 1), "error": "timeout"}

    ms = round((time.monotonic() - t0) * 1000, 1)
    body, _, status_str = proc.stdout.rpartition("\n")
    http_code = int(status_str) if status_str.isdigit() else 0

    if endpoint == "trace":
        if proc.returncode == 0 and http_code == 200:
            fields = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
            try:
                ip = str(ipaddress.ip_address(fields.get("ip", "").strip()))
                country = str(fields.get("loc", "")).strip().upper()
                return {"ok": True, "http": http_code, "curl_exit": 0, "latency_ms": ms, "ip": ip, "country": country}
            except ValueError:
                pass
        return {"ok": False, "http": http_code, "curl_exit": proc.returncode, "latency_ms": ms}

    parsed = False
    if proc.returncode == 0 and http_code == 401:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                parsed = True
        except ValueError:
            parsed = False
    return {
        "ok": bool(proc.returncode == 0 and http_code == 401 and parsed),
        "http": http_code,
        "curl_exit": proc.returncode,
        "latency_ms": ms,
    }


def _probe_task(item: tuple[dict[str, Any], str]) -> dict[str, Any]:
    """mode: 'trace_only' | 'trace_codex' | 'full_candidate'"""
    p, mode = item
    purl = _build_proxy_url(p)
    trace = _curl_via_proxy(purl, "trace")
    codex = None
    api = None
    if mode in ("trace_codex", "full_candidate"):
        codex = _curl_via_proxy(purl, "codex")
    if mode == "full_candidate":
        api = _curl_via_proxy(purl, "api")
    return {
        "proxy_id": p["id"],
        "mode": mode,
        "trace": trace,
        "codex": codex,
        "api": api,
    }


def run_targeted_probes(
    tasks: list[tuple[dict[str, Any], str]],
    latency_threshold_ms: int = 600,
    blocked_countries: set[str] | None = None,
    resolve_geo: bool = True,
) -> dict[int, dict[str, Any]]:
    if not tasks:
        return {}
    blocked = blocked_countries or {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY"}
    proxy_by_id = {p["id"]: p for p, _ in tasks}
    raw_results: dict[int, dict[str, Any]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for res in pool.map(_probe_task, tasks):
            raw_results[res["proxy_id"]] = res

    geo_cache = load_cache() if resolve_geo else {}
    cache_dirty = False
    out: dict[int, dict[str, Any]] = {}

    for pid, res in raw_results.items():
        p = proxy_by_id[pid]
        trace = res["trace"]
        codex = res["codex"]
        api = res["api"]

        trace_ok = bool(trace["ok"])
        codex_ok = bool(codex["ok"]) if codex is not None else None
        api_ok = bool(api["ok"]) if api is not None else None

        ip = trace.get("ip") if trace_ok else None
        country = trace.get("country") if trace_ok else None
        trace_lat = trace.get("latency_ms") if trace_ok else None
        api_lat = api.get("latency_ms") if (api is not None and api_ok) else None
        codex_lat = codex.get("latency_ms") if (codex is not None and codex_ok) else None
        country_ok = bool(country and country not in blocked)

        geo = None
        if resolve_geo and trace_ok and ip and country_ok:
            before_keys = set(geo_cache.keys())
            geo = resolve_ip_geo(ip, cache=geo_cache, save=False)
            if set(geo_cache.keys()) != before_keys or (geo and ip not in before_keys):
                cache_dirty = True

        mode = res["mode"]
        openai_lat: float | None = None
        if mode == "full_candidate":
            if api_lat is not None and codex_lat is not None:
                openai_lat = max(float(api_lat), float(codex_lat))
            lat = openai_lat
            latency_source = "openai_max(api,codex)"
            eligible = bool(
                p.get("status") == "active"
                and trace_ok
                and codex_ok
                and api_ok
                and country_ok
                and openai_lat is not None
                and openai_lat < latency_threshold_ms
                and geo is not None
                and bool(geo.get("timezone"))
            )
        elif mode == "trace_codex":
            openai_lat = float(codex_lat) if codex_lat is not None else None
            lat = openai_lat
            latency_source = "openai_codex"
            eligible = bool(trace_ok and codex_ok and country_ok and openai_lat is not None and openai_lat < latency_threshold_ms)
        else:
            lat = trace_lat
            latency_source = "trace"
            eligible = bool(trace_ok and country_ok and trace_lat is not None and trace_lat < latency_threshold_ms)

        out[pid] = {
            "id": pid,
            "name": p["name"],
            "status": p["status"],
            "port": p["port"],
            "mode": mode,
            "trace_ok": trace_ok,
            "codex_ok": codex_ok,
            "api_ok": api_ok,
            "exit_ip": ip,
            "country": geo["country"] if geo else country,
            "region": geo["region"] if geo else None,
            "city": geo["city"] if geo else None,
            "timezone": geo["timezone"] if geo else None,
            "latency_ms": lat,
            "latency_source": latency_source,
            "openai_latency_ms": openai_lat,
            "api_latency_ms": api_lat,
            "codex_latency_ms": codex_lat,
            "trace_latency_ms": trace_lat,
            "candidate_eligible": eligible,
            "trace": trace,
            "codex": codex,
            "api": api,
        }

    if cache_dirty:
        atomic_write_json(CACHE_PATH, geo_cache)

    return out
