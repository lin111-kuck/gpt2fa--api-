# SPDX-License-Identifier: AGPL-3.0-only
"""Private NDJSON adapter for the native Sub2API queue; never imports accounts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import threading
import time
from urllib.parse import quote

import batch_login as batch
from mailbox_api import MailboxError
from protocol_login import login, make_session, ProtocolError
from recovery import PortalRecovery, PrivateStore, Rebound

STAGES = frozenset(('network_checking', 'network_verifying', 'network_matched', 'network_verified',
    'authorize', 'email_submitted', 'password_submitted', 'totp_challenge', 'email_otp_waiting',
    'email_otp_received', 'email_otp_resent', 'email_otp_rejected', 'workspace_loading',
    'workspace_selected', 'token_exchange', 'identity_verified', 'login_verified',
    'mailbox_lookup', 'mailbox_recovery', 'email_rebound', 'network_observed'))
CODES = frozenset(('network', 'sentinel', 'sentinel_http', 'mailbox', 'phone_required',
    'security_check', 'manual_required', 'unsupported_state', 'totp_secret_required',
    'factor_binding_required', 'mailbox_required', 'proxy_required', 'exit_detection_failed',
    'exit_ip_mismatch', 'exit_country_mismatch', 'unsupported_exit_country',
    'exit_timezone_invalid', 'exit_timezone_changed', 'portal_pending', 'portal_unconfirmed',
    'portal_credentials_invalid', 'identity_mismatch', 'account_changed', 'account_not_error',
    'ip_capacity_exceeded', 'ip_capacity_unknown', 'proxy_changed', 'busy', 'cancelled',
    'invalid_password', 'incorrect_password', 'invalid_otp', 'invalid_code', 'otp_expired',
    'mfa_invalid_code', 'rate_limited', 'protocol_error', 'workspace_selection_required'))


def proxy_url(proxy):
    scheme = proxy.get('protocol', '')
    if scheme not in ('http', 'https', 'socks5', 'socks5h'):
        raise ProtocolError('账号代理类型无效', 'proxy_required')
    host = proxy['host']
    host = '[' + host + ']' if ':' in host else host
    auth = ''
    if proxy.get('username'):
        auth = quote(proxy['username'], safe='') + ':' + quote(proxy.get('password') or '', safe='') + '@'
    return f'{scheme}://{auth}{host}:{proxy["port"]}'


@contextmanager
def lease(path, stop=None, timeout=1500):
    # Serial execution is deliberately below both 4-total and 2-per-exit limits.
    # The proxy rotation unit takes the same lease before it changes any routes.
    import fcntl
    with open(path, 'a') as stream:
        deadline = time.monotonic() + timeout
        stop = stop or threading.Event()
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if stop.is_set() or time.monotonic() >= deadline:
                    raise ProtocolError('代理轮换或其他补登正在执行', 'busy') from None
                stop.wait(.5)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


class Inventory:
    def __init__(self, client, config, history, verify_exit_ip=True):
        self.client, self.config, self.history = client, config, history
        self.verify_exit_ip = verify_exit_ip

    def check(self, account_id, expected_proxy, network=None):
        accounts = batch.list_accounts(self.client)
        account = next((a for a in accounts if a['id'] == account_id), None)
        if not account or account.get('platform') != 'openai' or account.get('type') != 'oauth':
            raise ProtocolError('账号记录已变化', 'account_changed')
        if account.get('status') != 'error':
            raise ProtocolError('账号已恢复或不再错误，跳过', 'account_not_error')
        proxies = self.client.list_proxies(100)
        proxy = next((p for p in proxies if p['id'] == account.get('proxy_id')), None)
        if not proxy or proxy_url(proxy) != expected_proxy or not batch.active(proxy):
            raise ProtocolError('账号固定代理已变化或不可用', 'proxy_changed')
        # Reauthentication keeps this existing account and proxy binding. It
        # creates no new allocation, including on an already full exit.
        if network and self.verify_exit_ip:
            ip = network['exit_ip']
            routes = self.config.get('account_proxies', {})
            aliases = {}
            for original, state in self.history.items():
                if (state.get('remote_outcome') == 'changed'
                    and state.get('current_email') == state.get('new_email')):
                    aliases[original.lower()] = state['current_email'].lower()
            live = set().union(*(batch.account_emails(a) for a in accounts))
            pending = {}
            for email, route in routes.items():
                email = aliases.get(email.lower(), email.lower())
                if email not in live:
                    if not route.get('expected_exit_ip'):
                        raise ProtocolError('历史预留缺少已验证出口', 'ip_capacity_unknown')
                    pending[email] = route['expected_exit_ip']
            # Group by freshly observed exits, including different listener IDs.
            # An unreachable occupied route with no pinned evidence is unknown,
            # so it cannot silently contribute zero to the shared-IP limit.
            def actual(p):
                if p['id'] == proxy['id']:
                    return p['id'], ip
                session = None
                try:
                    session, fp = make_session(proxy_url(p), ipv4_only=True)
                    return p['id'], fp['exit_ip']
                except Exception:
                    pinned = {r.get('expected_exit_ip') for r in routes.values()
                              if r.get('proxy_url') == proxy_url(p) and r.get('expected_exit_ip')}
                    if len(pinned) == 1:
                        return p['id'], next(iter(pinned))
                    return p['id'], None
                finally:
                    if session:
                        session.close()
            occupied = [p for p in proxies if batch.count(p.get('account_count')) is None
                        or p.get('account_count', 0) > 0]
            with ThreadPoolExecutor(max_workers=4) as pool:
                exits = dict(pool.map(actual, occupied))
            if any(value is None for value in exits.values()):
                raise ProtocolError('存在未确认出口的已占用代理', 'ip_capacity_unknown')
            counts = [batch.count(p.get('account_count')) for p in occupied if exits[p['id']] == ip]
            if any(value is None for value in counts):
                raise ProtocolError('出口占用计数缺失', 'ip_capacity_unknown')
            used = sum(counts)
            if used + sum(value == ip for value in pending.values()) > 5:
                raise ProtocolError('实际出口含历史预留已超过 5 个账号', 'ip_capacity_exceeded')
            # A changed pinned exit must not use capacity from the previous exit.
            known = {r.get('expected_exit_ip') for email, r in routes.items()
                     if aliases.get(email.lower(), email.lower()) in batch.account_emails(account)
                     and r.get('expected_exit_ip')}
            if known and known != {ip}:
                raise ProtocolError('固定出口已变化', 'exit_ip_mismatch')
        return account


class Engine:
    def __init__(self, config_path, state_path, lock_path, client_factory):
        self.config_path, self.state_path, self.lock_path = config_path, state_path, lock_path
        self.client_factory = client_factory

    def run(self, payload, stop, event):
        email = str(payload.get('email') or '').strip().lower()
        entry = batch.parse_entries('----'.join((email, payload.get('password', ''),
            payload.get('mfa_secret', ''), payload.get('otp_url', ''))))[0]
        account_id = payload.get('account_id')
        route = payload.get('proxy_url')
        if type(account_id) is not int or account_id <= 0 or not isinstance(route, str) or not route:
            raise ProtocolError('必须使用原账号固定代理', 'proxy_required')
        with lease(self.lock_path, stop):
            config = json.loads(Path(self.config_path).read_text())
            policy_path = Path(self.config_path).with_name('reauth-policy.json')
            policy = json.loads(policy_path.read_text()) if policy_path.exists() else {}
            verify_exit_ip = policy.get('verify_exit_ip', True)
            if type(verify_exit_ip) is not bool:
                raise ProtocolError('补登网络策略配置无效', 'protocol_error')
            locations_path = Path(self.state_path).with_name('proxy-locations.json')
            locations = json.loads(locations_path.read_text()) if locations_path.exists() else {}
            store = PrivateStore(self.state_path)
            portal = PortalRecovery(entry, store, stop, event)
            client = self.client_factory()
            inventory = Inventory(client, config, store.data, verify_exit_ip=verify_exit_ip)
            original = inventory.check(account_id, route)
            proxy_id = str(original['proxy_id'])
            options = {} if verify_exit_ip else dict(verify_exit_ip=False,
                                                    fallback_location=locations.get(proxy_id))
            proof = None
            if not entry.mail_url:
                entry.mail_url = config.get('mailboxes', {}).get(email, '')
            try:
                if not entry.mail_url:
                    try:
                        entry, url, proof = portal.lookup()
                        entry.mail_url = url
                    except ProtocolError as error:
                        if error.code != 'portal_credentials_invalid':
                            raise
                        # A rejected mailbox lookup does not prove the OpenAI
                        # password invalid. TOTP login can still finish normally.
                def network(info):
                    inventory.check(account_id, route, info)
                    if not verify_exit_ip and info.get('exit_observed') and info.get('exit_ip'):
                        locations[proxy_id] = {k: info[k] for k in ('exit_ip', 'country_code', 'timezone')}
                        locations[proxy_id]['observed_at'] = time.time()
                        temporary = locations_path.with_suffix('.json.tmp')
                        with temporary.open('w') as stream:
                            json.dump(locations, stream)
                            stream.flush()
                            os.fsync(stream.fileno())
                        temporary.chmod(0o600)
                        os.replace(temporary, locations_path)
                    event('network_' + info['phase'])
                for attempt in range(2):
                    try:
                        credential = login(entry, route, timeout=600, mail_timeout=180,
                            stop_event=stop, on_step=event, on_network=network,
                            ipv4_only=config.get('ipv4_only', True),
                            mailbox_resolver=portal.resolver,
                            expected_workspace=payload.get('expected_workspace', ''),
                            expected_factor_id=payload.get('totp_factor_id', ''), **options)
                        break
                    except Rebound as changed:
                        if attempt:
                            raise ProtocolError('邮箱发生多次变更，需人工核查', 'portal_unconfirmed')
                        entry, proof = changed.entry, changed.proof
                        event('email_rebound')
                batch.verify_login_identity(credential, entry.email)
                inventory.check(account_id, route)
                # Backend independently validates token claims and performs CAS.
                return dict(status='success', credential=credential,
                            extra={'mailbox_rebind': proof} if proof and entry.email != email else {})
            finally:
                portal.close()
                client.token = None


def admin_client():
    client = batch.SafeClient('http://127.0.0.1:8080', os.environ['SUB2API_ADMIN_EMAIL'],
        os.environ['SUB2API_ADMIN_PASSWORD'], '', 30, direct=True)
    client.login()
    client.password = None
    return client


def make_server(address, key, engine):
    if len(key) < 32:
        raise ValueError('PROFILE_API_KEY must contain at least 32 characters')
    slots = threading.BoundedSemaphore(4)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.send_response(200 if self.path == '/health' else 404)
            self.end_headers()
            if self.path == '/health':
                self.wfile.write(b'{"status":"ok"}')

        def do_POST(self):
            self.connection.settimeout(30)
            if self.path != '/api/v1/relogin' or not hmac.compare_digest(
                self.headers.get('Authorization', '').encode(), ('Bearer ' + key).encode()):
                self.send_error(403)
                return
            try:
                lengths = self.headers.get_all('Content-Length') or []
                if (len(lengths) != 1 or not lengths[0].isdigit()
                    or not 0 < int(lengths[0]) <= 65536 or self.headers.get('Transfer-Encoding')
                    or self.headers.get_content_type() != 'application/json'):
                    raise ValueError()
                payload = json.loads(self.rfile.read(int(lengths[0])))
                if not isinstance(payload, dict):
                    raise ValueError()
            except Exception:
                self.send_error(400)
                return
            if not slots.acquire(blocking=False):
                self.send_error(429)
                return
            stop, events = threading.Event(), queue.Queue()
            def event(stage):
                if stage in STAGES and not stop.is_set():
                    events.put({'type': 'progress', 'payload': {'stage': stage}})
            def work():
                try:
                    result = engine.run(payload, stop, event)
                except Exception as error:
                    code = getattr(error, 'code', '')
                    if getattr(error, 'upstream_status', None) == 403:
                        code = 'security_check'
                    elif getattr(error, 'upstream_status', None) == 429:
                        code = 'rate_limited'
                    result = dict(status='failed', error={'code': code if code in CODES else 'protocol_error'})
                finally:
                    payload.clear()
                    slots.release()
                events.put({'type': 'result', 'payload': result})
            threading.Thread(target=work, daemon=True).start()
            try:
                self.send_response(200)
                self.send_header('Content-Type', 'application/x-ndjson')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                while not stop.is_set():
                    try:
                        item = events.get(timeout=15)
                    except queue.Empty:
                        item = {'type': 'heartbeat'}
                    self.wfile.write(json.dumps(item).encode() + b'\n')
                    self.wfile.flush()
                    if item['type'] == 'result':
                        break
            except (OSError, ValueError):
                pass
            finally:
                stop.set()
    return ThreadingHTTPServer(address, Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='/etc/sub2api-login/relogin.json')
    parser.add_argument('--state', default='/var/lib/sub2api-profile-login/recovery.json')
    parser.add_argument('--lock', default='/var/lib/sub2api-profile-login/route.lock')
    parser.add_argument('--bind', default='172.19.0.1')
    parser.add_argument('--port', default=8767, type=int)
    args = parser.parse_args()
    engine = Engine(args.config, args.state, args.lock, admin_client)
    server = make_server((args.bind, args.port), os.environ['PROFILE_API_KEY'], engine)
    server.serve_forever()


if __name__ == '__main__':
    main()
