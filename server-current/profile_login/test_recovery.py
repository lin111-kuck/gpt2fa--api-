import io
import json
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
import sys

from batch_login import Entry
from mailbox_api import MailboxAPI, MailboxError, Message
from protocol_login import ProtocolError, LoginFlow
from recovery import PortalRecovery, PrivateStore, Rebound
from nightly import eligible
from profile_service import Inventory


class MemoryStore:
    def __init__(self, state=None):
        self.data = state or {}

    def update(self, key, **values):
        self.data.setdefault(key, {}).update(values)


class RecoveryTests(unittest.TestCase):
    def portal(self, store=None):
        return PortalRecovery(Entry('old@example.com', 'synthetic-password', 'A' * 32),
            store or MemoryStore(), threading.Event())

    def test_ambiguous_submission_is_not_repeated_after_restart(self):
        store = MemoryStore()
        portal = self.portal(store)
        actions = []
        def api(action, assignment=None):
            actions.append(action)
            if action == 'rebind':
                self.assertTrue(store.data['old@example.com']['submitted'])
                return {}, 'REQUEST_UNKNOWN'
            return {}, 'NOT_ASSIGNED'
        portal.call = api
        portal.remaining = Mock(side_effect=[1, ProtocolError('pending', 'portal_pending')])
        portal.stop.wait = Mock()
        with self.assertRaises(ProtocolError):
            portal.recover()
        self.assertEqual(actions.count('rebind'), 1)
        resumed = self.portal(store)
        resumed.call = api
        with self.assertRaises(ProtocolError):
            resumed.recover()
        self.assertEqual(actions.count('rebind'), 1)

    def test_assigned_but_unconfirmed_email_is_never_used(self):
        portal = self.portal()
        portal.call = Mock(side_effect=[({'account': 'new@example.com', 'mailbox_url': 'https://mail.example/inbox'}, ''),
            ({'current_email': 'old@example.com', 'new_email': 'new@example.com', 'remote_outcome': 'none',
              'automatic_active': True, 'assignment_id': 'a'}, '')])
        entry, url, proof = portal.lookup()
        self.assertEqual(entry.email, 'old@example.com')
        self.assertEqual(url, '')
        self.assertIsNone(proof)
        self.assertNotIn('rebind', [call.args[0] for call in portal.call.call_args_list])

    def test_controlled_retry_survives_restart_and_is_bounded(self):
        store = MemoryStore({'old@example.com': {'retried': True}})
        portal = self.portal(store)
        portal.call = Mock(return_value=({'current_email': 'old@example.com', 'remote_outcome': 'none',
            'automatic_active': False, 'status': 'failed', 'error_code': 'LOGIN_HTTP_403'}, ''))
        with self.assertRaises(ProtocolError):
            portal.recover()
        self.assertEqual([c.args[0] for c in portal.call.call_args_list], ['rebind/result'])

    def test_handoff_submission_marker_is_preserved(self):
        for state in ({'batch21_rebind_submitted_at_utc': 'legacy'}, {'assignment_id': 'legacy'}):
            portal = self.portal(MemoryStore({'old@example.com': state}))
            portal.call = Mock(return_value=({}, 'NOT_ASSIGNED'))
            with self.assertRaises(ProtocolError):
                portal.recover()
            self.assertEqual([c.args[0] for c in portal.call.call_args_list], ['rebind/result'])

    def test_late_mailbox_lookup_resends_in_same_auth_session(self):
        flow = object.__new__(LoginFlow)
        flow.mailbox = None
        box = Mock()
        box.wait_code.return_value = '123456'
        flow.mailbox_resolver = Mock(return_value=box)
        flow.event = Mock()
        flow.remaining = Mock(return_value=180)
        flow.mail_timeout = 180
        flow.post = Mock(return_value={'ok': True})
        self.assertEqual(flow.email_step(1), {'ok': True})
        box.snapshot.assert_called_once()
        self.assertEqual([c.args[0] for c in flow.post.call_args_list],
                         ['/api/accounts/email-otp/resend', '/api/accounts/email-otp/validate'])

    def test_new_otp_does_not_accept_snapshot_or_old_timestamps(self):
        box = MailboxAPI('https://mail.example/inbox', 'old@example.com', poll_interval=.001)
        box.baseline = {Message('111111', 100).key}
        box.read = Mock(return_value=[Message('111111', 100), Message('222222', 100)])
        with self.assertRaises(MailboxError):
            box.wait_code(1000, .01)
        box.close()

    def test_nightly_leaves_active_exhausted_and_disabled_accounts(self):
        account = dict(platform='openai', type='oauth', status='active', proxy_id=1)
        op = dict(enabled=True, auto_relogin_enabled=True, auto_relogin_exhausted=True)
        self.assertEqual(eligible(account, op), 'not_error_oauth')
        account['status'] = 'error'
        self.assertEqual(eligible(account, op), 'budget_exhausted')

    def test_actual_shared_exit_includes_pending_historical_reservations(self):
        account = dict(id=42, platform='openai', type='oauth', status='error', proxy_id=1,
                       credentials={'email': 'old@example.com'})
        proxies = [dict(id=1, protocol='http', host='127.0.0.1', port=10001, status='active', account_count=3, ip_address='8.8.8.8'),
                   dict(id=2, protocol='http', host='127.0.0.1', port=10002, status='active', account_count=2, ip_address='1.1.1.1')]
        client = Mock()
        client.list_proxies.return_value = proxies
        config = {'account_proxies': {'pending@example.com': {'expected_exit_ip': '8.8.8.8', 'proxy_url': 'http://127.0.0.1:10002'}}}
        inventory = Inventory(client, config, {})
        with patch('profile_service.batch.list_accounts', return_value=[account]), \
             patch('profile_service.make_session', return_value=(Mock(), {'exit_ip': '8.8.8.8'})):
            with self.assertRaises(ProtocolError) as error:
                inventory.check(42, 'http://127.0.0.1:10001', {'exit_ip': '8.8.8.8'})
            self.assertEqual(error.exception.code, 'ip_capacity_exceeded')
            # The same existing account consumes no new slot at the exact limit.
            config['account_proxies'].clear()
            self.assertEqual(inventory.check(42, 'http://127.0.0.1:10001', {'exit_ip': '8.8.8.8'})['id'], 42)


if __name__ == '__main__':
    unittest.main()
