#!/usr/bin/env python3
"""Opt-in trial for #1833. Never imported by the ordinary relogin service."""
import argparse
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback

from official_bind import (Handoff, callback_provider, candidate_from_saved,
                           run_signer, safe_to_restore)

CODE=Path(__file__).resolve().parent
ROOT=Path('/var/lib/sub2api-siwc-pilot-trials/corm-1833-v12')
FIXED=Path('/var/lib/sub2api-siwc-pilot')
AID=1833
EMAIL='corm-east.3f@icloud.com'


def load_runtime():
    manifest=json.loads((CODE/'runtime-manifest.json').read_text())
    for name,expected in manifest['frozen_files'].items():
        if hashlib.sha256((CODE/name).read_bytes()).hexdigest()!=expected:
            raise Handoff('frozen_runtime_hash_mismatch')
    import pilot, authorize
    pilot.ROOT=ROOT
    return pilot,authorize


def assert_restorable(pilot,before,now):
    b=before['accounts'][0];a=now['accounts'][0]
    for k in ('credentials','proxy_id','concurrency','priority'):
        if pilot.digest(a[k])!=pilot.digest(b[k]):
            raise Handoff('rollback_account_drift')
    if a['status'] not in (b['status'],'inactive') or a['schedulable'] not in (b['schedulable'],False):
        raise Handoff('rollback_switch_drift')
    if (pilot.digest(now['account_groups'])!=pilot.digest(before['account_groups'])
            or pilot.digest(now['account_quality_states'])!=pilot.digest(before['account_quality_states'])):
        raise Handoff('rollback_quality_or_group_drift')
    original={p['id']:p for p in before['scheduled_test_plans']}
    if set(original)!={p['id'] for p in now['scheduled_test_plans']}:
        raise Handoff('rollback_plan_membership_drift')
    for p in now['scheduled_test_plans']:
        b=original[p['id']]
        guarded=copy.deepcopy(b.get('pelican_config'))
        if guarded and isinstance(guarded.get('quality'),dict):
            guarded['quality']['auto_restore']=False
        if pilot.digest(p.get('pelican_config')) not in {pilot.digest(b.get('pelican_config')),pilot.digest(guarded)}:
            raise Handoff('rollback_plan_config_drift')
        for k in ('model_id','cron_expression','max_results'):
            if p[k]!=b[k]:
                raise Handoff('rollback_plan_drift')


def restore(pilot,before):
    assert_restorable(pilot,before,pilot.snapshot(AID))
    c=pilot.client()
    for p in before['scheduled_test_plans']:
        body={k:p[k] for k in ('model_id','cron_expression','max_results','auto_recover')}
        body.update(enabled=False,preserve_quality_state=True)
        if p.get('pelican_config') is not None:
            body['pelican_config']=p['pelican_config']
        c.request('PUT',f'/api/v1/admin/scheduled-test-plans/{p["id"]}',body)
    b=before['accounts'][0]
    c.request('PUT',f'/api/v1/admin/accounts/{AID}',{'status':b['status']})
    c.request('POST',f'/api/v1/admin/accounts/{AID}/schedulable',{'schedulable':b['schedulable']})
    if before['account_token_guard_v2_accounts']:
        g=before['account_token_guard_v2_accounts'][0]
        c.request('PATCH',f'/api/v1/admin/account-ops/token-guard-v2/accounts/{AID}/switches',
                  {k:g[k] for k in ('enabled','auto_relogin_enabled')})
    for p in before['scheduled_test_plans']:
        if p['enabled']:
            c.request('PUT',f'/api/v1/admin/scheduled-test-plans/{p["id"]}',
                      {'enabled':True,'preserve_quality_state':True})
    after=pilot.snapshot(AID)
    assert_restorable(pilot,before,after)
    if any(after['accounts'][0][k]!=b[k] for k in ('status','schedulable')):
        raise Handoff('restore_account_readback_failed')
    g0=before['account_token_guard_v2_accounts'];g1=after['account_token_guard_v2_accounts']
    if bool(g0)!=bool(g1) or (g0 and any(g0[0][k]!=g1[0][k] for k in ('enabled','auto_relogin_enabled'))):
        raise Handoff('restore_guard_readback_failed')
    for p in before['scheduled_test_plans']:
        current=next(v for v in after['scheduled_test_plans'] if v['id']==p['id'])
        if any(current[k]!=p[k] for k in ('enabled','auto_recover','pelican_config')):
            raise Handoff('restore_plan_readback_failed')


def isolate(pilot,rec,before):
    o=pilot.observe([AID])[AID]
    if not pilot.drained(o,pilot.concurrency([AID])[AID]):
        raise Handoff('account_has_inflight_work')
    c=pilot.client()
    c.request('POST',f'/api/v1/admin/accounts/{AID}/schedulable',{'schedulable':False})
    c.request('PUT',f'/api/v1/admin/accounts/{AID}',{'status':'inactive'})
    c.request('PATCH',f'/api/v1/admin/account-ops/token-guard-v2/accounts/{AID}/switches',
              {'enabled':False,'auto_relogin_enabled':False})
    pilot.guard_plans(c,AID,before['scheduled_test_plans'])
    for _ in range(40):
        current=pilot.observe([AID])[AID]
        if not pilot.isolation_ok(current,rec):
            raise Handoff('trial_isolation_failed')
        if pilot.drained(current,pilot.concurrency([AID])[AID]):
            return
        time.sleep(1)
    raise Handoff('account_drain_timeout')


def fixed_summary():
    s=json.loads((FIXED/'state.json').read_text())
    return {k:{field:r.get(field) for field in ('phase','rest_started_at','eligible_at','attempts')}
            for k,r in s['accounts'].items()}


def run(wait_browser, password_login=False):
    pilot,authorize=load_runtime()
    if (ROOT/'result.json').exists() or (ROOT/'backup.json').exists():
        raise Handoff('trial_already_started_review_existing_state')
    before=pilot.snapshot(AID)
    a=before['accounts'][0]
    creds=a['credentials']
    rec={'id':AID,'email':EMAIL,'proxy_id':a['proxy_id'],
         'workspace':creds.get('chatgpt_account_id') or creds.get('account_id'),'attempts':1}
    if a['status']!='active' or not a['schedulable']:
        raise Handoff('trial_account_not_active')
    fixed_before=fixed_summary()
    if str(AID) in fixed_before:
        raise Handoff('fixed50_account_not_allowed')
    candidate=candidate_from_saved(creds,rec)
    for directory in ('/opt/siwc-gateway/auths','/opt/cliproxy-cpa/auth'):
        for p in Path(directory).glob('*.json'):
            d=json.loads(p.read_text())
            if d.get('email','').casefold()==EMAIL.casefold() or d.get('account_id')==rec['workspace']:
                raise Handoff('existing_authorization_owner')
    proxy=pilot.sql(f"SELECT row_to_json(p) FROM proxies p WHERE id={int(rec['proxy_id'])} AND status='active' AND deleted_at IS NULL")
    if not proxy:
        raise Handoff('assigned_proxy_unavailable')
    sys.path.insert(0,str(Path('/opt/sub2api-profile-login/current').resolve()))
    from profile_service import proxy_url
    route=proxy_url(proxy)
    pilot.atomic(ROOT/'backup.json',before)
    pilot.atomic(ROOT/'settings.json',json.loads((FIXED/'settings.json').read_text()))
    work=authorize.work(rec)
    result={'account_id':AID,'email':EMAIL,'proxy_id':rec['proxy_id'],
            'implementation':'isolated-official-bind-v12','phase':'preflight',
            'used_existing_codex_credential':True,'ordinary_oauth_login_attempts':0,
            'password_submitted':False,'totp_submitted':False,
            'siwc_grant_acquired':False,'gateway_imported':False,
            'original_switches_restored':False}
    isolation_started=False
    def standard_password_flow(auth_url,proxy_route):
        # Read the existing encrypted material without changing its owner/service.
        import batch_login
        config=pilot.sql(f"SELECT row_to_json(c) FROM openai_oauth_reauth_configs c WHERE account_id={AID}")
        if not config or config.get('login_email','').casefold()!=EMAIL.casefold():
            raise Handoff('saved_login_identity_changed')
        env=pilot.env_for('sub2api')
        try:
            entry=batch_login.Entry(EMAIL,authorize.decrypt(config['password_ciphertext'],env),
                 authorize.decrypt(config['totp_secret_ciphertext'],env),
                 authorize.decrypt(config.get('otp_url_ciphertext'),env))
        finally:
            env.clear()
        if not entry.mail_url:
            import importlib.util
            spec=importlib.util.spec_from_file_location('siwc_material_reader',
                 '/opt/sub2api-ops/current/common/account_materials.py')
            reader=importlib.util.module_from_spec(spec)
            sys.modules[spec.name]=reader;spec.loader.exec_module(reader)
            records,_,_=reader.read_library()
            material=records.get(EMAIL.casefold())
            if material and material.mail_url:
                entry=batch_login.Entry(entry.email,entry.password,entry.mfa_secret,material.mail_url)
                result['mailbox_source']='fixed_account_materials_read_only'
        if not entry.password or not entry.mfa_secret:
            raise Handoff('saved_password_or_totp_missing')
        result.update(password_flow_attempted=True,password_submitted=None,totp_submitted=None)
        pilot.atomic(ROOT/'progress.json',result)
        from password_worker import password_callback
        manifest=json.loads((CODE/'runtime-manifest.json').read_text())
        return password_callback(authorize,rec,entry,proxy_route,auth_url,manifest['transport_python'])
    try:
        isolation_started=True
        isolate(pilot,rec,before)
        result['phase']='siwc_authorize'
        pilot.atomic(ROOT/'progress.json',result)
        mixed,doc=run_signer(rec,candidate,route,work,authorize.settings()['cpa_image'],
                            pilot.atomic,callback_provider(rec,work,pilot.atomic,wait_browser,
                                    standard_password_flow if password_login else None))
        result['siwc_grant_acquired']=True
        # The signer verified the exchange. The gateway extractor checks SIWC scope/type.
        sys.path.insert(0,str(authorize.GATEWAY/'scripts'))
        from strip_cpa_to_siwc import extract_pure_siwc
        pure,reason=extract_pure_siwc(doc,proxy_url=route)
        if pure is None:
            raise Handoff(reason)
        if not pure['siwc'].get('refresh_token') or not pure['siwc'].get('client_id'):
            raise Handoff('missing_refreshable_siwc_grant')
        pilot.atomic(work/'pure.json',pure)
        archive=work/'archive';archive.mkdir(mode=0o700,exist_ok=True)
        os.rename(mixed,archive/'cpa-mixed.json')
        result['phase']='verifying'
        pilot.atomic(ROOT/'progress.json',result)
        verification=authorize.verify(rec)
        pilot.atomic(ROOT/'verification.json',verification)
        if not verification['passed']:
            raise Handoff(verification['reason'])
        if not pilot.isolation_ok(pilot.observe([AID])[AID],rec):
            raise Handoff('pre_import_isolation_changed')
        result['phase']='import_pending'
        pilot.atomic(ROOT/'progress.json',result)
        authorize.promote(rec)
        result.update(phase='siwc_active',reason='six_of_six_and_gateway_handoff_verified',gateway_imported=True)
    except (Handoff,authorize.Handoff) as exc:
        result.update(reason=exc.code,stopped_at=result['phase'],phase='blocked')
    except Exception as exc:
        result.update(reason='isolated_trial_'+type(exc).__name__,stopped_at=result['phase'],phase='failed_review')
        result['error_location']=[{'file':Path(f.filename).name,'function':f.name,'line':f.lineno}
                                  for f in traceback.extract_tb(exc.__traceback__)[-8:]]
    finally:
        if not result['gateway_imported'] and isolation_started:
            mixed=work/'cpa-auth/candidate.json'
            has_grant=(result['siwc_grant_acquired'] or (work/'pure.json').exists()
                       or (work/'import-intent.json').exists())
            if not has_grant and safe_to_restore(candidate,mixed):
                try:
                    restore(pilot,before)
                    result.update(original_switches_restored=True,phase='blocked_restored')
                    mixed.unlink(missing_ok=True)
                except Exception as exc:
                    result.update(phase='restore_requires_review',restore_reason=getattr(exc,'code',type(exc).__name__))
            else:
                result.update(phase='credential_owner_requires_review')
        result['fixed50_unchanged']=fixed_summary()==fixed_before
        result['at']=pilot.stamp()
        diagnostic=work/'authorize-diagnostic.json'
        if diagnostic.exists():
            result['authorization_diagnostic']=json.loads(diagnostic.read_text())
        password_diagnostic=work/'password-diagnostic.json'
        if password_diagnostic.exists():
            result['password_diagnostic']=json.loads(password_diagnostic.read_text())
        pilot.atomic(ROOT/'result.json',result)
        pilot.atomic(ROOT/'progress.json',result)
        print(json.dumps(result),flush=True)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('command',choices=['run','status'])
    parser.add_argument('--wait-browser',type=int,default=0)
    parser.add_argument('--password-login',action='store_true')
    args=parser.parse_args()
    if not 0<=args.wait_browser<=600:
        raise Handoff('browser_wait_out_of_range')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (ROOT/'trial.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.command=='status':
            print((ROOT/'result.json').read_text() if (ROOT/'result.json').exists() else '{"phase":"not_completed"}')
        else:
            run(args.wait_browser,args.password_login)


if __name__=='__main__':
    main()
