#!/usr/bin/env python3
"""Sync AstrBot group-history plugin onto the QQ bot host (co-located on 154.40.41.190; migrated from 199.102.218.200)."""
from __future__ import annotations

import argparse
import getpass
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import paramiko

CST = timezone(timedelta(hours=8))
REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_NAME = "astrbot_plugin_onebot_group_history"


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy AstrBot plugin updates to 199 host.")
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password", default="")
    parser.add_argument("--restart", action="store_true", help="Restart astrbot container after sync")
    args = parser.parse_args()

    pw = args.password or os.environ.get("SUB2API_OPS_SSH_PASSWORD") or getpass.getpass(f"SSH password for {args.user}@{args.host}: ")
    local_plugin = REPO_ROOT / "bots" / "astrbot" / "plugins" / PLUGIN_NAME
    remote_plugin = f"/root/qq-deepseek-bot/data/astrbot/plugins/{PLUGIN_NAME}"
    backup_dir = f"/root/qq-deepseek-bot/backups/{PLUGIN_NAME}.{datetime.now(CST):%Y%m%d-%H%M%S}"

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(args.host, username=args.user, password=pw, timeout=15)
    c.exec_command(f"mkdir -p /root/qq-deepseek-bot/backups && cp -a {remote_plugin} {backup_dir} 2>/dev/null || true; mkdir -p {remote_plugin}")[1].channel.recv_exit_status()

    sftp = c.open_sftp()
    for fn in ("__init__.py", "metadata.yaml", "main.py"):
        sftp.put(str(local_plugin / fn), f"{remote_plugin}/{fn}")
        sftp.chmod(f"{remote_plugin}/{fn}", 0o644)
    sftp.close()

    cmd = f"docker exec astrbot python -m py_compile /AstrBot/data/plugins/{PLUGIN_NAME}/main.py"
    if args.restart:
        cmd += " && docker restart astrbot"
    _, out, err = c.exec_command(cmd, timeout=30)
    rc = out.channel.recv_exit_status()
    print(f"Synced {PLUGIN_NAME} (backup={backup_dir}, exit={rc})")
    print(out.read().decode("utf-8", "replace"))
    e = err.read().decode("utf-8", "replace").strip()
    if e:
        print("STDERR:", e)
    c.close()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
