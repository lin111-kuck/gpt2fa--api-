#!/usr/bin/env python3
"""QQ group notification sender strictly locked to group 1108970818."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from common_ops import load_env_file

ALLOWED_GROUP_ID = 1108970818
ENV_PATH = Path(os.environ.get("SUB2API_OPS_ENV", "/etc/sub2api-ops/secrets.env"))
if not ENV_PATH.is_file():
    ENV_PATH = Path("/opt/sub2api-check/.env")


def send_qq_message(message: str, target_group_id: int | None = None) -> tuple[bool, str]:
    env = load_env_file(ENV_PATH)
    url = env.get("QQ_ONEBOT_URL", "").strip()
    token = env.get("QQ_ONEBOT_TOKEN", "").strip()
    env_gid = env.get("QQ_TARGET_GROUP_ID", str(ALLOWED_GROUP_ID)).strip()
    gid = int(target_group_id if target_group_id is not None else env_gid)

    if gid != ALLOWED_GROUP_ID or int(env_gid) != ALLOWED_GROUP_ID:
        return False, f"refused_unauthorized_group:{gid}"
    if not url or not token:
        return False, "missing_qq_onebot_config"

    payload = json.dumps({"group_id": ALLOWED_GROUP_ID, "message": message[:3200]}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read(8192).decode("utf-8", errors="replace"))
            if resp.status == 200 and body.get("retcode") == 0:
                msg_id = (body.get("data") or {}).get("message_id")
                return True, f"sent_msg_id={msg_id}"
            return False, f"onebot_rejected:status={resp.status},retcode={body.get('retcode')}"
    except urllib.error.HTTPError as exc:
        return False, f"onebot_http_{exc.code}"
    except Exception as exc:
        return False, f"onebot_err:{type(exc).__name__}"
