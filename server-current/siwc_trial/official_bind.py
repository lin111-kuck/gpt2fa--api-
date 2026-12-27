"""Isolated, official SIWC bind. No password replay or security-token solver."""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time
from urllib.parse import parse_qs, urljoin, urlsplit

import requests

AUTH_ORIGIN = 'https://auth.openai.com'
CALLBACK = 'http://127.0.0.1:1455/auth/callback'


class Handoff(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def checked_url(value):
    try:
        u = urlsplit(value)
        if u.username or u.password or u.fragment:
            raise ValueError()
        _ = u.port
        return u
    except (TypeError, ValueError):
        raise Handoff('invalid_oauth_url') from None


def authorize_params(value):
    u = checked_url(value)
    q = parse_qs(u.query, keep_blank_values=True)
    required = ('client_id', 'redirect_uri', 'state', 'nonce', 'scope',
                'code_challenge', 'code_challenge_method', 'response_type')
    if (u.scheme != 'https' or u.netloc != 'auth.openai.com'
            or u.path != '/api/accounts/authorize'
            or any(len(q.get(k, [])) != 1 or not q[k][0] for k in required)
            or q['redirect_uri'] != [CALLBACK]
            or q['response_type'] != ['code']
            or q['code_challenge_method'] != ['S256']
            or not re.fullmatch(r'[A-Za-z0-9_-]{43}', q['code_challenge'][0])
            or 'chatgpt.tokens.use.direct' not in q['scope'][0].split()):
        raise Handoff('invalid_signer_authorize_url')
    return q


def validate_callback(auth_url, callback):
    q = authorize_params(auth_url)
    u = checked_url(callback)
    c = parse_qs(u.query, keep_blank_values=True)
    if (u.scheme != 'http' or u.netloc != '127.0.0.1:1455'
            or u.path != '/auth/callback' or c.get('state') != q['state']
            or len(c.get('code', [])) != 1 or not c['code'][0]
            or any(k in c for k in ('error', 'error_description', 'access_token', 'refresh_token'))):
        raise Handoff('invalid_signer_callback')
    return callback


def candidate_from_saved(credentials, rec, now=None):
    """Use a still-valid server credential; never refresh the ordinary grant."""
    if not isinstance(credentials, dict):
        raise Handoff('saved_credential_missing')
    workspace = credentials.get('chatgpt_account_id') or credentials.get('account_id')
    if (credentials.get('email', '').casefold() != rec['email'].casefold()
            or workspace != rec['workspace']
            or credentials.get('account_id', workspace) != workspace
            or credentials.get('plan_type', credentials.get('chatgpt_plan_type')) != 'plus'):
        raise Handoff('saved_identity_or_plan_mismatch')
    if not all(isinstance(credentials.get(k), str) and credentials[k]
               for k in ('access_token', 'refresh_token', 'id_token')):
        raise Handoff('saved_token_missing')
    try:
        expiry = dt.datetime.fromisoformat(str(credentials.get('expires_at') or credentials.get('expired')).replace('Z', '+00:00'))
        if expiry.tzinfo is None:
            raise ValueError()
        current = now or dt.datetime.now(dt.timezone.utc)
        if (expiry-current).total_seconds() < 1200:
            raise Handoff('saved_credential_expired_or_near_expiry')
    except (ValueError, TypeError):
        raise Handoff('saved_credential_expiry_unknown') from None
    result = {k: copy.deepcopy(credentials[k]) for k in
              ('access_token', 'refresh_token', 'id_token', 'client_id') if k in credentials}
    result.update(type='codex', email=rec['email'], account_id=workspace,
                  plan_type='plus', expired=expiry.isoformat())
    return result


def initial_probe(auth_url, proxy, session_factory=requests.Session):
    """One ordinary authorization navigation; no passwords, TOTP or retries."""
    authorize_params(auth_url)
    if not proxy:
        raise Handoff('assigned_proxy_required')
    session = session_factory()
    session.trust_env = False
    session.proxies.update(http=proxy, https=proxy)
    target = auth_url
    try:
        for _ in range(6):
            u = checked_url(target)
            if u.scheme != 'https' or u.netloc != 'auth.openai.com':
                raise Handoff('authorization_redirect_requires_browser')
            try:
                response = session.get(target, timeout=(10, 20), allow_redirects=False)
            except requests.RequestException as exc:
                # Exception messages may contain proxy credentials or OAuth
                # parameters. Keep only a fixed diagnostic category.
                category = 'request_error'
                for kind, label in (
                        (requests.exceptions.ProxyError, 'proxy_connection'),
                        (requests.exceptions.SSLError, 'tls'),
                        (requests.exceptions.ConnectTimeout, 'connect_timeout'),
                        (requests.exceptions.ReadTimeout, 'read_timeout'),
                        (requests.exceptions.Timeout, 'timeout'),
                        (requests.exceptions.ConnectionError, 'connection')):
                    if isinstance(exc, kind):
                        category = label
                        break
                return {'stage':'siwc_authorize',
                        'reason':'official_authorize_network_error',
                        'network_error_kind':category}
            status = response.status_code
            if status == 403:
                return {'stage':'siwc_authorize', 'http_status':403,
                        'reason':'official_authorize_browser_verification_required'}
            if status == 429:
                return {'stage':'siwc_authorize', 'http_status':429,
                        'reason':'official_authorize_rate_limited'}
            if status in (301,302,303,307,308):
                target = urljoin(target, response.headers.get('Location', ''))
                if not response.headers.get('Location'):
                    raise Handoff('authorization_redirect_missing')
                if target.startswith(CALLBACK):
                    return {'stage':'siwc_authorize', 'http_status':status,
                            'callback':validate_callback(auth_url, target), 'reason':'callback_received'}
                continue
            return {'stage':'siwc_authorize', 'http_status':status,
                    'reason':('official_browser_authorization_required' if status in (200,401)
                              else 'official_authorize_http_error')}
        raise Handoff('authorization_redirect_limit')
    finally:
        session.close()


def callback_provider(rec, root, atomic, wait_seconds=0, password_flow=None):
    """Accept a callback only while the CPA that owns its PKCE session is alive."""
    def obtain(auth_url, proxy):
        authorize_params(auth_url)
        info = initial_probe(auth_url, proxy)
        atomic(root/'authorize-diagnostic.json', {k:v for k,v in info.items() if k != 'callback'})
        if info.get('callback'):
            return info['callback']
        # Use the existing ordinary password/TOTP adapter only after a reachable
        # official page. A 403 or 429 never triggers credential replay.
        if (info['reason']=='official_browser_authorization_required'
                and info['http_status']==200 and password_flow is not None):
            try:
                return validate_callback(auth_url, password_flow(auth_url, proxy))
            except Handoff as exc:
                info.update(reason=exc.code, password_flow_attempted=True)
                atomic(root/'authorize-diagnostic.json', info)
                if exc.code not in ('browser_interaction_required', 'official_consent_required', 'siwc_protocol_requires_review'):
                    raise
        if not wait_seconds:
            raise Handoff(info['reason'])
        if info['reason'] not in ('official_authorize_browser_verification_required',
                                  'official_browser_authorization_required',
                                  'browser_interaction_required', 'official_consent_required','siwc_protocol_requires_review'):
            raise Handoff(info['reason'])
        callback_file = root/'browser-callback.json'
        if callback_file.exists() or callback_file.is_symlink():
            raise Handoff('stale_callback_file')
        atomic(root/'browser-session.json', {'account_id':rec['id'], 'email':rec['email'],
               'auth_url':auth_url, 'live':True, 'expires_at_epoch':time.time()+wait_seconds,
               'callback_file':str(callback_file)})
        try:
            deadline = time.monotonic()+wait_seconds
            while time.monotonic() < deadline:
                if callback_file.exists():
                    # Only a private regular file owned by the trial operator is consumed.
                    import stat
                    st = callback_file.lstat()
                    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                            or st.st_mode & 0o077 or st.st_size > 16384):
                        raise Handoff('unsafe_callback_file')
                    value = json.loads(callback_file.read_text())
                    if value.get('account_id') != rec['id']:
                        raise Handoff('callback_account_mismatch')
                    cb = validate_callback(auth_url, value.get('callback_url', ''))
                    callback_file.unlink()
                    return cb
                time.sleep(.5)
            raise Handoff('browser_authorization_timed_out')
        finally:
            atomic(root/'browser-session.json', {'account_id':rec['id'], 'live':False})
    return obtain


def run_signer(rec, candidate, proxy, root, image, atomic, provide_callback):
    """Single-use CPA process, private auth directory, no production mounts."""
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', image):
        raise Handoff('unpinned_signer_image')
    authdir = root/'cpa-auth'
    authdir.mkdir(mode=0o700, exist_ok=True)
    mixed = authdir/'candidate.json'
    if mixed.exists():
        raise Handoff('existing_signer_candidate_requires_review')
    atomic(mixed, candidate)
    cfg={'config-version':8,'plugins':{'enabled':False},'requests':{'proxy-url':proxy},
         'server':{'host':'127.0.0.1','port':8317},'oauth':{'auth-dir':'/private/cpa-auth'},
         'management':{'disable-control-panel':True},'observability':{'logs':{'logging-to-file':False}}}
    # JSON is a YAML subset, so no extra serializer dependency is needed.
    atomic(root/'signer.yaml', cfg)
    name='siwc-isolated-bind-'+str(int(rec['id']))
    args=['docker','run','--pull=never','--rm','--name',name,
          '--label','sub2api.siwc-isolated=true','--network','sub2api_default','-i',
          '-v',str(root)+':/private','--entrypoint','/CLIProxyAPI/CLIProxyAPI', image,
          '-config','/private/signer.yaml','-no-browser','-siwc-bind','/private/cpa-auth/candidate.json']
    process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT,bufsize=0)
    captured=bytearray()
    selector=selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    submitted=False
    deadline=time.monotonic()+900
    try:
        while time.monotonic() < deadline:
            for key,_ in selector.select(timeout=.5):
                chunk=os.read(key.fileobj.fileno(),16384)
                if not chunk:
                    selector.unregister(key.fileobj)
                    break
                captured.extend(chunk)
                if len(captured)>2*1024*1024:
                    raise Handoff('signer_output_limit')
                if not submitted:
                    match=re.search(rb'https://auth\.openai\.com/api/accounts/authorize\?[^\s\x1b]+',captured)
                    if match and match.end()<len(captured):
                        auth_url=match.group().decode()
                        cb=validate_callback(auth_url, provide_callback(auth_url, proxy))
                        process.stdin.write((cb+'\n').encode())
                        process.stdin.flush()
                        submitted=True
            if process.poll() is not None and not selector.get_map():
                break
        else:
            raise Handoff('signer_timeout')
        if process.wait(timeout=15) != 0:
            raise Handoff('signer_rejected_callback' if submitted else 'signer_start_failed')
        value=json.loads(mixed.read_text())
        if (value.get('email','').casefold()!=rec['email'].casefold()
                or value.get('account_id')!=rec['workspace']
                or not isinstance(value.get('siwc'),dict)):
            raise Handoff('bound_identity_or_grant_mismatch')
        return mixed, value
    finally:
        selector.close()
        if process.poll() is None:
            subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=20)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for pipe in (process.stdin,process.stdout):
            if pipe:
                pipe.close()
        captured.clear()


def safe_to_restore(candidate, mixed):
    """A changed outer rotating grant or any SIWC grant requires review."""
    if not mixed.exists():
        return True
    try:
        value=json.loads(mixed.read_text())
    except (ValueError, OSError):
        return False
    return (isinstance(value, dict) and not value.get('siwc') and
            all(value.get(k)==candidate.get(k) for k in
                ('access_token','refresh_token','id_token','email','account_id')))
