import copy
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import requests

from official_bind import (Handoff, authorize_params, callback_provider,
                           candidate_from_saved, initial_probe, safe_to_restore,
                           validate_callback)

AUTH=('https://auth.openai.com/api/accounts/authorize?client_id=client&response_type=code'
      '&redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fauth%2Fcallback'
      '&state=bound&nonce=nonce&scope=openid%20chatgpt.tokens.use.direct'
      '&code_challenge='+'A'*43+'&code_challenge_method=S256')
CB='http://127.0.0.1:1455/auth/callback?state=bound&code=nonsecret-test-code'
REC={'id':1833,'email':'test@example.invalid','workspace':'workspace-1'}
NOW=dt.datetime(2026,12,26,tzinfo=dt.timezone.utc)
SAVED={'email':REC['email'],'account_id':REC['workspace'],
       'chatgpt_account_id':REC['workspace'],'plan_type':'plus',
       'access_token':'test-at','refresh_token':'test-rt','id_token':'test-id',
       'expires_at':'2027-01-02T00:00:00+00:00'}


class Response:
    def __init__(self,status,location=''):
        self.status_code=status
        self.headers={'Location':location} if location else {}


class Session:
    def __init__(self,*responses):
        self.responses=list(responses);self.calls=[];self.proxies={};self.closed=False
    def get(self,url,**kw):
        self.calls.append((url,kw))
        return self.responses.pop(0)
    def close(self):
        self.closed=True


class BindTests(unittest.TestCase):
    def test_authorize_and_callback(self):
        self.assertEqual(authorize_params(AUTH)['state'],['bound'])
        self.assertEqual(validate_callback(AUTH,CB),CB)

    def test_authorize_rejects_duplicate_or_unsafe_parameters(self):
        variants=[AUTH+'&state=other', AUTH.replace('S256','plain'),
                  AUTH.replace('auth.openai.com','auth.openai.com.evil.invalid'),
                  AUTH.replace('https://','http://'), AUTH+'#fragment',
                  AUTH.replace('chatgpt.tokens.use.direct','openid'),
                  AUTH.replace('A'*43,'short'),AUTH+'&redirect_uri=bad']
        for value in variants:
            with self.subTest(value=value),self.assertRaises(Handoff):
                authorize_params(value)

    def test_callback_rejects_state_host_code_and_error_confusion(self):
        variants=[CB.replace('bound','wrong'),CB+'&code=again',CB+'&state=bound',
                  CB.replace('127.0.0.1:1455','evil.invalid:1455'),
                  CB.replace('/auth/callback','/auth/callback/extra'),CB+'#fragment',
                  CB+'&error=denied',CB+'&access_token=x',CB.replace('code=nonsecret-test-code','code='),
                  CB.replace('http://','http://user@')]
        for value in variants:
            with self.subTest(value=value),self.assertRaises(Handoff):
                validate_callback(AUTH,value)

    def test_saved_credential_identity_expiry_and_no_mutation(self):
        saved=copy.deepcopy(SAVED)
        candidate=candidate_from_saved(saved,REC,NOW)
        self.assertEqual(saved,SAVED)
        self.assertEqual(candidate['account_id'],REC['workspace'])
        self.assertEqual(candidate['type'],'codex')
        for key,value in [('email','wrong@example.invalid'),('account_id','workspace-2'),
                          ('plan_type','free'),('expires_at','2026-12-26T00:01:00Z'),
                          ('expires_at','2027-01-02T00:00:00'),('expires_at','bad'),
                          ('refresh_token','')]:
            saved=copy.deepcopy(SAVED);saved[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(Handoff):
                candidate_from_saved(saved,REC,NOW)

    def test_403_is_handoff_once_with_assigned_proxy(self):
        session=Session(Response(403))
        result=initial_probe(AUTH,'http://proxy.invalid:1234',lambda:session)
        self.assertEqual(result['reason'],'official_authorize_browser_verification_required')
        self.assertEqual(len(session.calls),1)
        self.assertEqual(session.proxies,{'http':'http://proxy.invalid:1234','https':'http://proxy.invalid:1234'})
        self.assertFalse(session.trust_env)
        self.assertTrue(session.closed)
        self.assertFalse(session.calls[0][1]['allow_redirects'])
        self.assertNotIn('subscription_sharing_user_not_eligible',str(result))

    def test_rate_limit_is_not_retried_or_classified_as_ban(self):
        session=Session(Response(429))
        result=initial_probe(AUTH,'http://proxy.invalid',lambda:session)
        self.assertEqual(result['reason'],'official_authorize_rate_limited')
        self.assertEqual(len(session.calls),1)

    def test_network_failure_is_redacted_saved_and_never_replayed(self):
        cases = [(requests.exceptions.ProxyError, 'proxy_connection'),
                 (requests.exceptions.SSLError, 'tls'),
                 (requests.exceptions.ConnectTimeout, 'connect_timeout'),
                 (requests.exceptions.ReadTimeout, 'read_timeout'),
                 (requests.exceptions.Timeout, 'timeout'),
                 (requests.exceptions.ConnectionError, 'connection'),
                 (requests.RequestException, 'request_error')]
        for kind, expected in cases:
            with self.subTest(kind=kind.__name__), tempfile.TemporaryDirectory() as td:
                session = Session()
                session.get = Mock(side_effect=kind('secret-password https://example.invalid/?code=secret'))
                saved = Mock()
                password = Mock()
                probe = lambda url, proxy: initial_probe(url, proxy, lambda: session)
                with patch('official_bind.initial_probe', side_effect=probe):
                    provider = callback_provider(REC, Path(td), saved, password_flow=password)
                    with self.assertRaises(Handoff) as caught:
                        provider(AUTH, 'http://proxy.invalid')
                self.assertEqual(caught.exception.code, 'official_authorize_network_error')
                self.assertEqual(saved.call_args.args[1]['network_error_kind'], expected)
                self.assertNotIn('secret', str(saved.call_args.args[1]))
                session.get.assert_called_once()
                password.assert_not_called()
                self.assertTrue(session.closed)

    def test_redirect_to_other_origin_is_never_requested(self):
        session=Session(Response(302,'https://evil.invalid/collect?code=x'))
        with self.assertRaises(Handoff):
            initial_probe(AUTH,'http://proxy.invalid',lambda:session)
        self.assertEqual(len(session.calls),1)

    def test_proxy_cannot_fall_back_to_direct(self):
        with self.assertRaises(Handoff):
            initial_probe(AUTH,'')

    def test_redirect_callback_is_bound(self):
        session=Session(Response(302,CB))
        self.assertEqual(initial_probe(AUTH,'http://proxy.invalid',lambda:session)['callback'],CB)

    def test_browser_login_page_requires_browser(self):
        session=Session(Response(302,'/log-in'),Response(200))
        result=initial_probe(AUTH,'http://proxy.invalid',lambda:session)
        self.assertEqual(result['reason'],'official_browser_authorization_required')
        self.assertEqual(len(session.calls),2)

    def test_rotated_or_issued_grant_prevents_restore(self):
        candidate=candidate_from_saved(SAVED,REC,NOW)
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'candidate.json'
            self.assertTrue(safe_to_restore(candidate,p))
            p.write_text(json.dumps(candidate));self.assertTrue(safe_to_restore(candidate,p))
            for doc in [{**candidate,'refresh_token':'rotated'},
                        {**candidate,'siwc':{'refresh_token':'issued'}},
                        {**candidate,'account_id':'other-workspace'}]:
                p.write_text(json.dumps(doc));self.assertFalse(safe_to_restore(candidate,p))
            p.write_text('broken-json');self.assertFalse(safe_to_restore(candidate,p))
            p.write_text('[]');self.assertFalse(safe_to_restore(candidate,p))

    def test_reachable_page_can_use_existing_password_adapter(self):
        password=Mock(return_value=CB)
        with tempfile.TemporaryDirectory() as td,patch('official_bind.initial_probe',return_value={
                'stage':'siwc_authorize','http_status':200,'reason':'official_browser_authorization_required'}):
            provider=callback_provider(REC,Path(td),Mock(),password_flow=password)
            self.assertEqual(provider(AUTH,'http://proxy.invalid'),CB)
        password.assert_called_once_with(AUTH,'http://proxy.invalid')

    def test_forbidden_page_never_submits_password(self):
        password=Mock()
        with tempfile.TemporaryDirectory() as td,patch('official_bind.initial_probe',return_value={
                'stage':'siwc_authorize','http_status':403,'reason':'official_authorize_browser_verification_required'}):
            provider=callback_provider(REC,Path(td),Mock(),password_flow=password)
            with self.assertRaises(Handoff):provider(AUTH,'http://proxy.invalid')
        password.assert_not_called()

    def test_password_adapter_cannot_return_other_callback_state(self):
        password=Mock(return_value=CB.replace('bound','wrong'))
        with tempfile.TemporaryDirectory() as td,patch('official_bind.initial_probe',return_value={
                'stage':'siwc_authorize','http_status':200,'reason':'official_browser_authorization_required'}):
            provider=callback_provider(REC,Path(td),Mock(),password_flow=password)
            with self.assertRaises(Handoff):provider(AUTH,'http://proxy.invalid')


if __name__=='__main__':
    unittest.main()
