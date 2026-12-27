"""Temporary, explicitly configured runner around the installed SIWC adapter."""
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time

from official_bind import Handoff, validate_callback

STAGES={'navigate','username','password','totp','workspace','continue','siwc_login','email','consent','consent_response'}


def prepare_password_runtime(authorize, directory):
    script=authorize.prepare_runtime(directory)
    source=script.read_text()
    probe='await transport.prepareProxy(proxyTemplate, `${authBase}/`);'
    if source.count(probe)!=4:
        raise Handoff('unsupported_password_runtime_preflight_layout')
    # Connectivity to this exact assigned proxy and SIWC URL was already
    # checked by initial_probe. Configure it without probing an unrelated
    # auth homepage or allowing the transport to rotate a proxy session.
    source=source.replace(probe,'await transport.configure(proxyTemplate, { force: true });')
    native_headers={
        'headers.set("sec-fetch-mode", "cors");':'headers.set("sec-fetch-mode", options.navigation ? "navigate" : "cors");',
        'headers.set("sec-fetch-dest", "empty");':'headers.set("sec-fetch-dest", options.navigation ? "document" : "empty");\n      if (options.navigation) headers.set("sec-fetch-user", "?1");',
        'headers.set("priority", "u=1, i");':'headers.set("priority", options.navigation ? "u=0, i" : "u=1, i");',
    }
    for old,new in native_headers.items():
        if source.count(old)!=1:raise Handoff('unsupported_native_navigation_headers')
        source=source.replace(old,new)
    script.write_text(source)
    flow=script.parent/'openai_siwc_password_flow.mjs'
    flow.rename(flow.with_name('openai_siwc_password_flow_base.mjs'))
    shutil.copyfile(Path(__file__).with_name('password_observer.mjs'),flow)
    shutil.copyfile(Path(__file__).with_name('consent_form.py'),script.parent/'consent_form.py')
    return script


def diagnostic(raw, returncode):
    events=[]
    for line in raw.splitlines():
        if not line.startswith('[SIWC_DIAG]'):
            continue
        try:
            value=json.loads(line[len('[SIWC_DIAG]'):])
        except ValueError:
            continue
        if value.get('stage') not in STAGES or value.get('result') not in {'started','succeeded','failed'}:
            continue
        item={k:value[k] for k in ('stage','result')}
        if type(value.get('http_status')) is int and 100<=value['http_status']<=599:
            item['http_status']=value['http_status']
        if value.get('page_kind') in {'callback','other_origin','consent','email_verification','phone_verification','mfa','password','login','other'}:
            item['page_kind']=value['page_kind']
        for field in ('native_form','submit_control'):
            if type(value.get(field)) is bool:item[field]=value[field]
        if value.get('response_kind') in {'html','json','other'}:item['response_kind']=value['response_kind']
        for field in ('response_redirect','response_session_expired','response_form_invalid','response_server_error',
                      'response_body_empty','response_error_canonical','response_script_error'):
            if type(value.get(field)) is bool:item[field]=value[field]
        if value.get('response_media_type') in {'text/html','application/json','text/plain','text/x-script','text/x-component','application/octet-stream','missing','unrecognized'}:
            item['response_media_type']=value['response_media_type']
        if type(value.get('response_body_bytes')) is int and 0<=value['response_body_bytes']<=4*1024*1024:
            item['response_body_bytes']=value['response_body_bytes']
        for field in ('response_form_fields','response_action_query_keys'):
            if isinstance(value.get(field),list):
                item[field]=[k for k in value[field][:100] if isinstance(k,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',k)]
        if value.get('response_decision') in {'allow','approve','approve_registration','accept','continue','confirm','deny','reject','cancel'}:
            item['response_decision']=value['response_decision']
        events.append(item)
    code='siwc_protocol_requires_review' if returncode else 'password_flow_completed'
    for pattern,category in [
        (r'未找到可用的 Python curl_cffi|No module named .curl_cffi|TOSUB2_PYTHON','password_runtime_dependency_missing'),
        (r'SIWC_WORKSPACE_MISMATCH','workspace_mismatch'),
        (r'SIWC_AUTH_URL_INVALID|SIWC_CALLBACK_INVALID','invalid_auth_url_or_callback'),
        (r'Password was rejected','password_rejected'),
        (r'2FA key was rejected','totp_rejected'),
        (r'SIWC_MAILBOX_REQUIRED','mailbox_required'),
        (r'SIWC_EMAIL_OTP_TIMEOUT','mailbox_new_code_timeout'),
        (r'wrong_email_otp_code|SIWC_EMAIL_OTP_INVALID','email_otp_rejected'),
        (r'SIWC_CONSENT_FORM_AMBIGUOUS|SIWC_CONSENT_.*(?:UNSUPPORTED|INVALID|PARSE_FAILED|ATTRIBUTE|NESTED_FORM|EXTERNAL_CONTROL)', 'official_consent_form_requires_review'),
        (r'\b403\b|Forbidden|Cloudflare|PROXY_RISK_CONTROL','siwc_official_security_verification_required'),
        (r'\b429\b|Too Many Requests','siwc_official_rate_limited'),
        (r'SIWC_INTERACTION_REQUIRED','browser_interaction_required'),
        (r'Impersonating .* is not supported|unsupported.*chrome','transport_profile_unsupported'),
        (r'certificate verify failed|CERTIFICATE_VERIFY_FAILED','tls_certificate_verification_failed'),
        (r'Proxy connection|proxy connect|CONNECT tunnel failed','assigned_proxy_connection_failed'),
    ]:
        if returncode and re.search(pattern,raw,re.I):
            code=category
            break
    if code=='browser_interaction_required' and any(x.get('page_kind')=='consent' and x['stage']=='continue' for x in events):
        code='official_consent_required'
    if any(x.get('stage')=='consent' and 500<=x.get('http_status',0)<=599 for x in events):
        code='official_consent_upstream_error'
    value={'returncode':returncode,'reason':code,'events':events[:100]}
    consent_error=re.search(r'\bSIWC_CONSENT_[A-Z_]{1,80}\b',raw)
    if consent_error:value['consent_error']=consent_error.group()
    return value


def run_worker(args, directory, env, mailbox, atomic):
    started=time.time()
    process=subprocess.Popen(args,cwd=directory,env=env,stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
    selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
    captured=bytearray();handled=False;deadline=time.monotonic()+600
    try:
        while time.monotonic()<deadline:
            for key,_ in selector.select(timeout=.2):
                chunk=os.read(key.fileobj.fileno(),16384)
                if not chunk:selector.unregister(key.fileobj);break
                captured.extend(chunk)
                if len(captured)>2*1024*1024:raise Handoff('password_worker_output_limit')
            request=directory/'email-request.json'
            if request.exists() and not handled:
                if mailbox is None:raise Handoff('mailbox_required')
                value=json.loads(request.read_text())
                issued=value.get('issued_after')
                if (value.get('stage')!='email' or type(issued) not in (int,float)
                        or issued<started-5 or issued>time.time()+5):
                    raise Handoff('invalid_mailbox_request')
                handled=True
                try:code=mailbox.wait_code(issued,timeout=120)
                except Exception:raise Handoff('mailbox_new_code_unavailable') from None
                if not re.fullmatch(r'\d{6}',code):raise Handoff('invalid_mailbox_code')
                atomic(directory/'email-code.json',{'code':code})
                code=None
            if process.poll() is not None and not selector.get_map():break
        else:raise Handoff('password_worker_timeout')
        return process.wait(timeout=10),captured.decode('utf8','replace')
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:process.kill();process.wait()
        process.stdout.close()
        captured.clear()


def password_callback(authorize, rec, entry, proxy, auth_url, transport_python):
    root=authorize.work(rec)
    python=Path(transport_python)
    if not python.is_file():
        raise Handoff('password_runtime_python_missing')
    check=subprocess.run([str(python),'-c','import curl_cffi'],capture_output=True,timeout=15)
    if check.returncode:
        raise Handoff('password_runtime_dependency_missing')
    mailbox=None
    if entry.mail_url:
        from mailbox_api import MailboxAPI
        mailbox=MailboxAPI(entry.mail_url,entry.email)
        try:mailbox.snapshot(timeout=12)
        except Exception:
            mailbox.close()
            raise Handoff('mailbox_snapshot_failed') from None
    with tempfile.TemporaryDirectory(prefix='password-',dir=root) as directory:
        directory=Path(directory)
        script=prepare_password_runtime(authorize,directory)
        out=directory/'callback.json'
        env={k:v for k,v in os.environ.items() if k in ('PATH','LANG','LC_ALL','SSL_CERT_FILE','SSL_CERT_DIR')}
        env.update(OPENAI_SIWC_AUTH_URL=auth_url,OPENAI_SIWC_EXPECTED_WORKSPACE=rec['workspace'],
                   CHATGPT_LOGIN_PASSWORD=entry.password,CHATGPT_TOTP_SECRET=entry.mfa_secret,
                   CHATGPT_PROXY_URL=proxy,CHATGPT_PROXY_MAX_ATTEMPTS='1',
                   TOSUB2_PYTHON=str(python),NODE_EXECUTABLE=authorize.NODE,
                   OPENAI_SIWC_OTP_IPC=str(directory) if mailbox else '')
        env['OPENAI_SIWC_CONSENT_REVIEW']=str(root/'consent-review.json')
        try:
            returncode,raw=run_worker([authorize.NODE,str(script),'--email',entry.email,'--output-mode','sub2api',
                              '--sub2api-out',str(out),'--sub2api-name','siwc-isolated-trial'],
                              directory,env,mailbox,authorize.pilot.atomic)
        finally:
            env.clear()
            if mailbox:mailbox.close()
        report=diagnostic(raw,returncode)
        if not returncode and not out.exists():
            report['reason']='password_callback_file_missing'
        authorize.pilot.atomic(root/'password-diagnostic.json',report)
        if returncode or not out.exists():
            raise Handoff(report['reason'])
        callback=json.loads(out.read_text()).get('siwc_callback_url','')
        return validate_callback(auth_url,callback)
