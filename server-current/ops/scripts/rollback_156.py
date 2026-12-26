#!/usr/bin/env python3
"""Instant atomic symlink rollback of /opt/sub2api-ops/current on the Sub2API host (currently 154.40.41.190)."""
from __future__ import annotations

import argparse
import getpass
import os

import paramiko


def main() -> int:
    parser = argparse.ArgumentParser(description="Rollback /opt/sub2api-ops/current to previous release.")
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password", default="")
    parser.add_argument("--release", default="", help="Target release folder name (omit for previous release)")
    args = parser.parse_args()

    pw = args.password or os.environ.get("SUB2API_OPS_SSH_PASSWORD") or getpass.getpass(f"SSH password for {args.user}@{args.host}: ")
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(args.host, username=args.user, password=pw, timeout=15)

    cmd = f"""python3 - <<'PYEOF'
import os
from pathlib import Path

base = Path('/opt/sub2api-ops')
rels = sorted([p for p in (base / 'releases').iterdir() if p.is_dir()], key=lambda x: x.name)
cur = (base / 'current').resolve() if (base / 'current').exists() else None
target_name = {args.release!r}
if target_name:
    target = base / 'releases' / target_name
else:
    others = [p for p in rels if cur is None or p.resolve() != cur]
    if not others:
        raise SystemExit('No previous release available to rollback')
    target = others[-1]
if not target.is_dir():
    raise SystemExit(f'Release not found: {{target}}')
tmp = base / 'current.tmp'
if tmp.exists() or tmp.is_symlink():
    tmp.unlink()
os.symlink(str(target), str(tmp))
os.replace(str(tmp), str(base / 'current'))
os.system('systemctl daemon-reload')
print(f'Rolled back current -> {{target}}')
PYEOF"""
    _, out, err = c.exec_command(cmd, timeout=20)
    rc = out.channel.recv_exit_status()
    print(out.read().decode("utf-8", "replace"))
    e = err.read().decode("utf-8", "replace").strip()
    if e:
        print("STDERR:", e)
    c.close()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
