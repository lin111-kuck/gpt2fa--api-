#!/usr/bin/env python3
"""Unified OneBot QQ group sender locked strictly to target group 1108970818."""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .io_utils import load_ops_env

ALLOWED_GROUP_ID = 1108970818


def split_chunks(message: str, max_chars: int = 2400) -> list[str]:
    chunks: list[str] = []
    cur = ""
    for line in message.splitlines():
        if len(line) > max_chars:
            if cur:
                chunks.append(cur)
                cur = ""
            for i in range(0, len(line), max_chars):
                chunks.append(line[i : i + max_chars])
            continue
        if len(cur) + len(line) + 1 > max_chars and cur:
            chunks.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        chunks.append(cur)
    return chunks or [""]


def send_qq_group(
    message: str,
    target_group_id: int | str | None = None,
    env_vars: dict[str, str] | None = None,
    max_chars: int = 2400,
) -> tuple[bool, str]:
    env = env_vars if env_vars is not None else load_ops_env()
    url = env.get("QQ_ONEBOT_URL", "").strip()
    token = env.get("QQ_ONEBOT_TOKEN", "").strip()
    group_raw = str(target_group_id if target_group_id is not None else env.get("QQ_TARGET_GROUP_ID", ALLOWED_GROUP_ID)).strip()

    if not url or not token:
        return False, "QQ_ONEBOT_URL or QQ_ONEBOT_TOKEN missing"
    if group_raw != str(ALLOWED_GROUP_ID):
        return False, f"refused_target_group:{group_raw}"

    chunks = split_chunks(message, max_chars=max_chars)
    total = len(chunks)
    for idx, part in enumerate(chunks, 1):
        text = f"({idx}/{total})\n{part}" if total > 1 else part
        payload = json.dumps(
            {"group_id": ALLOWED_GROUP_ID, "message": text, "auto_escape": True},
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                body: dict[str, Any] = json.loads(resp.read(2048).decode("utf-8", errors="replace"))
                if resp.status != 200 or body.get("retcode") != 0:
                    return False, f"onebot_err:http={resp.status}:ret={body.get('retcode')}"
        except urllib.error.URLError as exc:
            return False, f"onebot_url_err:{exc.reason}"
        except Exception as exc:
            return False, f"onebot_exc:{type(exc).__name__}"
        if idx < total:
            time.sleep(1.0)
    return True, f"ok(chunks={total})"


def derive_onebot_action_url(send_url: str, action: str) -> str:
    parsed = urllib.parse.urlsplit(send_url.strip())
    path = parsed.path.rstrip("/")
    if "/" in path:
        base_path = path.rsplit("/", 1)[0]
    else:
        base_path = ""
    new_path = f"{base_path}/{action.lstrip('/')}"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, new_path, "", ""))


def upload_qq_group_file(
    filename: str,
    content: str | bytes,
    target_group_id: int | str | None = None,
    env_vars: dict[str, str] | None = None,
    folder: str = "/",
) -> tuple[bool, str]:
    env = env_vars if env_vars is not None else load_ops_env()
    send_url = env.get("QQ_ONEBOT_URL", "").strip()
    token = env.get("QQ_ONEBOT_TOKEN", "").strip()
    group_raw = str(target_group_id if target_group_id is not None else env.get("QQ_TARGET_GROUP_ID", ALLOWED_GROUP_ID)).strip()

    if not send_url or not token:
        return False, "QQ_ONEBOT_URL or QQ_ONEBOT_TOKEN missing"
    if group_raw != str(ALLOWED_GROUP_ID):
        return False, f"refused_target_group:{group_raw}"

    raw_bytes = content.encode("utf-8") if isinstance(content, str) else content
    if not raw_bytes:
        return False, "empty_file_content"

    upload_url = derive_onebot_action_url(send_url, "upload_group_file")
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    payload = json.dumps(
        {
            "group_id": ALLOWED_GROUP_ID,
            "file": f"base64://{b64}",
            "name": filename,
            "folder": folder,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        upload_url,
        data=payload,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body: dict[str, Any] = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            if resp.status != 200 or body.get("retcode") != 0:
                return False, f"onebot_upload_err:http={resp.status}:ret={body.get('retcode')}"
            file_id = str((body.get("data") or {}).get("file_id") or "")
            return True, f"ok(file_id={file_id})" if file_id else "ok"
    except urllib.error.URLError as exc:
        return False, f"onebot_upload_url_err:{exc.reason}"
    except Exception as exc:
        return False, f"onebot_upload_exc:{type(exc).__name__}"
