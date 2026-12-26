#!/usr/bin/env python3
"""Deploy sub2api-ops from local Git repo onto the Sub2API host (currently 154.40.41.190) with atomic release symlink."""
from __future__ import annotations

import argparse
import getpass
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import paramiko

CST = timezone(timedelta(hours=8))
REPO_ROOT = Path(__file__).resolve().parents[1]
REMOTE_BASE = "/opt/sub2api-ops"


def should_skip(rel_path: Path) -> bool:
    s = str(rel_path).replace("\\", "/")
    parts = rel_path.parts
    if any(p in (".git", "__pycache__", ".venv", "backups", "deleted-backups") for p in parts):
        return True
    name = rel_path.name
    if name in (".env", "secrets.env", "config.json", "opencode.json", "cmd_config.json", "state.json"):
        return True
    if name.endswith((".pyc", ".pyo", ".log")) or ".bak" in name:
        return True
    if s.startswith("bots/"):
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Atomic release deployment to 156 host.")
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password", default="")
    parser.add_argument("--reload-systemd", action="store_true", help="Install unified systemd units & daemon-reload")
    args = parser.parse_args()

    pw = args.password or os.environ.get("SUB2API_OPS_SSH_PASSWORD") or getpass.getpass(f"SSH password for {args.user}@{args.host}: ")
    sha = subprocess.check_output(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], text=True).strip()
    dirty = bool(subprocess.check_output(["git", "-C", str(REPO_ROOT), "status", "--porcelain"], text=True).strip())
    tag = f"{datetime.now(CST):%Y%m%d-%H%M%S}-{sha}{'-dirty' if dirty else ''}"
    rel_dir = f"{REMOTE_BASE}/releases/{tag}"

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(args.host, username=args.user, password=pw, timeout=15)
    sftp = c.open_sftp()

    def ensure_dir(rdir: str) -> None:
        cur = ""
        for p in rdir.strip("/").split("/"):
            cur += "/" + p
            try:
                sftp.stat(cur)
            except IOError:
                sftp.mkdir(cur)
                sftp.chmod(cur, 0o700)

    ensure_dir(rel_dir)
    count = 0
    for fpath in REPO_ROOT.rglob("*"):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(REPO_ROOT)
        if should_skip(rel):
            continue
        rpath = f"{rel_dir}/{str(rel).replace(os.sep, '/')}"
        ensure_dir(os.path.dirname(rpath))
        sftp.put(str(fpath), rpath)
        sftp.chmod(rpath, 0o700 if fpath.suffix in (".py", ".sh") else 0o600)
        count += 1
    sftp.close()

    verify_cmd = (
        f"for f in $(find {rel_dir}/services -name 'opencode.example.json'); do "
        f"cp -f \"$f\" \"$(dirname \"$f\")/opencode.json\" && chmod 600 \"$(dirname \"$f\")/opencode.json\"; "
        f"done && "
        f"python3 -m compileall -q {rel_dir} && "
        f"python3 -m unittest discover -s {rel_dir}/tests -p 'test_*.py' && "
        f"ln -sfn {rel_dir} {REMOTE_BASE}/current.tmp && "
        f"mv -Tf {REMOTE_BASE}/current.tmp {REMOTE_BASE}/current && "
        f"ls -l {REMOTE_BASE}/current"
    )
    if args.reload_systemd:
        verify_cmd += f" && cp -f {REMOTE_BASE}/current/systemd/*.service {REMOTE_BASE}/current/systemd/*.timer /etc/systemd/system/ && systemctl daemon-reload"

    _, out, err = c.exec_command(verify_cmd, timeout=60)
    rc = out.channel.recv_exit_status()
    print(f"Uploaded {count} files -> {rel_dir} (exit={rc})")
    print(out.read().decode("utf-8", "replace"))
    e = err.read().decode("utf-8", "replace").strip()
    if e:
        print("STDERR:", e)
    c.close()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
