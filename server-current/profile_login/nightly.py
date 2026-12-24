# SPDX-License-Identifier: AGPL-3.0-only
"""Wake native guarded inspection at midnight; --plan is strictly read-only."""
import argparse
from datetime import datetime, timezone, timedelta
import json
import os
import subprocess
from pathlib import Path

import batch_login as batch


def eligible(account, operation):
    if account.get('platform') != 'openai' or account.get('type') != 'oauth' or account.get('status') != 'error':
        return 'not_error_oauth'
    if not operation or not operation.get('enabled') or not operation.get('auto_relogin_enabled'):
        return 'disabled'
    if operation.get('auto_relogin_exhausted'):
        return 'budget_exhausted'
    config = operation.get('login_config') or {}
    if config.get('credential_mode') != 'password_totp' or not config.get('password_configured') or not config.get('totp_configured'):
        return 'credentials_missing'
    if config.get('engine') != 'local_worker' or config.get('proxy_source') != 'account' or not account.get('proxy_id'):
        return 'fixed_route_required'
    task = operation.get('task') or operation.get('latest_task') or {}
    if task.get('status') in ('queued', 'running', 'callback_processing'):
        return 'task_active'
    until = operation.get('cooldown_until')
    if until and datetime.fromisoformat(until.replace('Z', '+00:00')) > datetime.now(timezone.utc):
        return 'cooldown'
    return ''


def run(client, plan=True):
    accounts = batch.list_accounts(client)
    ops = client.request('GET', batch.OPS + '/accounts')
    operations = {o['account_id']: o for o in ops['accounts']}
    result = {'plan': plan, 'accounts': [], 'queued': 0, 'login_requests': 0}
    for account in accounts:
        if account.get('status') != 'error' or account.get('type') != 'oauth':
            continue
        reason = eligible(account, operations.get(account['id']))
        row = dict(account_id=account['id'], reason=reason or 'eligible')
        if not plan and not reason:
            # Recheck status immediately before waking the guarded probe. Its
            # native lease, authentication classification and DB budget decide.
            current = client.request('GET', f'/api/v1/admin/accounts/{account["id"]}')
            if current.get('status') == 'error':
                try:
                    client.request('POST', f'{batch.OPS}/accounts/{account["id"]}/probe', {})
                    row['reason'] = 'inspection_requested'
                except batch.ApiError:
                    row['reason'] = 'inspection_busy_or_failed'
            else:
                row['reason'] = 'already_recovered'
        result['accounts'].append(row)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args()
    if not args.plan and datetime.now(timezone(timedelta(hours=8))).hour != 0:
        raise SystemExit('Scheduled execution is restricted to 00:00-00:59 Asia/Shanghai')
    os.umask(0o077)
    env = dict(value.split('=', 1) for value in json.loads(subprocess.check_output(
        ['docker', 'inspect', 'sub2api']))[0]['Config']['Env'] if '=' in value)
    client = batch.SafeClient('http://127.0.0.1:8080', env['ADMIN_EMAIL'], env['ADMIN_PASSWORD'], '', 45, direct=True)
    client.login()
    client.password = None
    env.clear()
    result = run(client, args.plan)
    result['at_utc'] = datetime.now(timezone.utc).isoformat()
    if not args.plan:
        Path('/var/lib/sub2api-login/nightly-last.json').write_text(json.dumps(result))
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
