# SPDX-License-Identifier: AGPL-3.0-only
"""Durable, bounded mailbox recovery. This module never logs provider responses."""
import json
import os
from pathlib import Path
import tempfile
import time

import requests
from batch_login import Entry
from mailbox_api import MailboxAPI, MailboxError, validate_url
from protocol_login import ProtocolError

PORTAL = 'https://jipwo.com/customer-mail/api/v1/'
PRE_CHANGE_FAILURES = frozenset(('LOGIN_HTTP_403', 'LOGIN_NETWORK_ERROR',
    'REQUEST_NETWORK_ERROR', 'REBIND_NETWORK_ERROR', 'TRACE_NETWORK_ERROR'))


class Rebound(ProtocolError):
    def __init__(self, entry, proof):
        super().__init__('邮箱变更已确认，需要重新建立登录会话', 'email_rebound')
        self.entry, self.proof = entry, proof


class PrivateStore:
    """Caller holds the process/file lease for the entire recovery operation."""
    def __init__(self, path):
        self.path = Path(path)
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {}

    def update(self, key, **values):
        self.data.setdefault(key, {}).update(values)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix='.recovery-', dir=self.path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump(self.data, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)


def confirmed(data):
    return (isinstance(data, dict) and data.get('remote_outcome') == 'changed'
            and data.get('current_email') == data.get('new_email')
            and isinstance(data.get('new_email'), str) and bool(data['new_email'])
            and isinstance(data.get('mailbox_url'), str) and bool(data['mailbox_url']))


class PortalRecovery:
    def __init__(self, entry, store, stop, event=lambda _: None, timeout=600, session=None):
        self.entry, self.store, self.stop, self.event = entry, store, stop, event
        self.deadline = time.monotonic() + timeout
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.session.headers.update({'Origin': 'https://jipwo.com',
            'Referer': 'https://jipwo.com/customer-mail/', 'Content-Type': 'application/json'})
        self.original = entry.email
        for original, state in store.data.items():
            if confirmed(state) and state['current_email'].casefold() == entry.email.casefold():
                self.original = original
                break

    def close(self):
        self.session.close()

    def remaining(self):
        left = self.deadline - time.monotonic()
        if self.stop.is_set() or left <= 0:
            raise ProtocolError('邮箱恢复等待结束', 'portal_pending')
        return left

    def call(self, action, assignment=None):
        self.event('mailbox_lookup' if action == 'mailbox/query' else 'mailbox_recovery')
        payload = dict(account=self.original, password=self.entry.password)
        if action in ('rebind', 'rebind/retry', 'rebind/verify'):
            payload['totp_secret'] = self.entry.mfa_secret
        if assignment:
            payload['assignment_id'] = assignment
        try:
            # Never retry or redirect an ambiguous state-changing POST.
            with self.session.post(PORTAL + action, json=payload,
                                   timeout=min(45, self.remaining()), allow_redirects=False) as response:
                if len(response.content) > 2 * 1024 * 1024:
                    return {}, 'REQUEST_UNKNOWN'
                data = response.json()
                if not isinstance(data, dict):
                    return {}, 'REQUEST_UNKNOWN'
                detail = data.get('detail') or {}
                code = detail.get('code') if isinstance(detail, dict) else None
                if code == 'CREDENTIALS_INVALID':
                    raise ProtocolError('邮箱门户拒绝凭据', 'portal_credentials_invalid')
                return data, code or ('' if response.status_code == 200 else 'REQUEST_UNKNOWN')
        except ProtocolError:
            raise
        except Exception:
            return {}, 'REQUEST_UNKNOWN'

    def remember(self, data, **extra):
        # Preserve local submission/retry markers when merging remote fields.
        keep = ('assignment_id', 'current_email', 'new_email', 'mailbox_url',
                'status', 'automatic_active', 'remote_outcome', 'error_code')
        self.store.update(self.original, **{k: data[k] for k in keep if k in data}, **extra)

    def result(self, data):
        if not confirmed(data):
            return None
        email = data['new_email'].lower()
        validate_url(data['mailbox_url'], email)
        self.remember(data)
        entry = Entry(email, self.entry.password, self.entry.mfa_secret, data['mailbox_url'])
        proof = dict(original_email=self.entry.email, current_email=email,
                     remote_outcome='changed', assignment_id=data.get('assignment_id', ''))
        return entry, proof

    def lookup(self):
        """Read-only preparation, before any authentication sends an email."""
        data, error = self.call('mailbox/query')
        if not error and str(data.get('account', '')).lower() == self.entry.email:
            url = data.get('mailbox_url')
            if url:
                validate_url(url, self.entry.email)
                return self.entry, url, None
        # A different mailbox owner is only accepted with confirmed history.
        prior, error = self.call('rebind/result', self.store.data.get(self.original, {}).get('assignment_id'))
        result = self.result(prior) if not error else None
        if result:
            entry, proof = result
            return entry, entry.mail_url, proof
        return self.entry, '', None

    def recover(self):
        """Called only on a real email challenge with an unavailable original inbox."""
        prior = self.store.data.get(self.original, {})
        data, error = self.call('rebind/result', prior.get('assignment_id'))
        result = self.result(data) if not error else None
        if result:
            return result
        action = None
        submitted = prior.get('submitted') or prior.get('batch21_rebind_submitted_at_utc') or prior.get('assignment_id')
        retried = prior.get('retried') or prior.get('batch21_controlled_retry_at_utc')
        if error == 'NOT_ASSIGNED' and not submitted:
            action = 'rebind'
        elif (not error and data.get('automatic_active') is False
              and data.get('remote_outcome') == 'none'
              and data.get('current_email', '').lower() == self.original.lower()
              and data.get('status') in ('failed', 'stopped')
              and data.get('error_code') in PRE_CHANGE_FAILURES
              and not retried):
            action = 'rebind/retry'
        elif not error and data.get('automatic_active') is False and data.get('remote_outcome') == 'unknown':
            action = 'rebind/verify' if data.get('assignment_id') else None
        if action:
            # Persist BEFORE the request, including verification. A crash or timeout
            # can only resume result polling; it cannot create another assignment.
            marker = 'retried' if action.endswith('retry') else 'verified' if action.endswith('verify') else 'submitted'
            if marker == 'verified' and prior.get('verified'):
                action = None
            else:
                self.remember(data, **{marker: True})
                data, error = self.call(action, data.get('assignment_id') or prior.get('assignment_id'))
                if not error:
                    self.remember(data)
        elif error and error != 'REQUEST_UNKNOWN':
            raise ProtocolError('邮箱恢复未满足提交条件', 'portal_pending')
        assignment = data.get('assignment_id') or self.store.data.get(self.original, {}).get('assignment_id')
        while self.remaining():
            if not error:
                self.remember(data)
                result = self.result(data)
                if result:
                    return result
                if data.get('automatic_active') is False:
                    raise ProtocolError('邮箱换绑未确认成功', 'portal_unconfirmed')
            self.stop.wait(min(10, self.remaining()))
            data, error = self.call('rebind/result', assignment)
            assignment = data.get('assignment_id') or assignment

    def resolver(self, flow):
        # Re-query before considering a write; the mailbox may have just appeared.
        entry, url, proof = self.lookup()
        if url and entry.email == self.entry.email:
            box = MailboxAPI(url, entry.email, stop_event=self.stop)
            try:
                box.snapshot(min(12, flow.remaining()))
                return box
            except MailboxError:
                box.close()
        result = (entry, proof) if proof else self.recover()
        raise Rebound(*result)
