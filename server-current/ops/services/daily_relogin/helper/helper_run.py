"""One authorized serial run. Secrets never enter stdout or argv."""
import os,sys,json,subprocess,base64,time,threading,re,hashlib,pwd,ipaddress
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
os.umask(0o077)
sys.path.insert(0,'/opt/sub2api-profile-login/current')
sys.path.append('/usr/lib/python3/dist-packages')
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import batch_login as batch
from protocol_login import login,make_session,ProtocolError
from profile_service import proxy_url,lease
from recovery import PortalRecovery,PrivateStore,Rebound,confirmed

class SharedStore(PrivateStore):
    def update(self,*args,**kwargs):
        super().update(*args,**kwargs)
        owner=pwd.getpwnam('sub2api-login');os.chown(self.path,owner.pw_uid,owner.pw_gid)

ROOT=Path(os.environ.get('SUB2API_RELOGIN_BATCH_DIR') or '/opt/sub2api-ops/current/services/daily_relogin/helper')
STATE=ROOT/'run-state.json'
STOP=threading.Event()
env=dict(v.split('=',1) for v in json.loads(subprocess.check_output(['docker','inspect','sub2api']))[0]['Config']['Env'] if '=' in v)
pg=dict(v.split('=',1) for v in json.loads(subprocess.check_output(['docker','inspect','postgres15']))[0]['Config']['Env'] if '=' in v)
def sql(q):
    return subprocess.check_output(['docker','exec','-i','postgres15','psql','-X','-v','ON_ERROR_STOP=1','-U',pg.get('POSTGRES_USER','postgres'),'-d',pg.get('POSTGRES_DB','sub2api'),'-Atq'],input=q.encode(),stderr=subprocess.PIPE).decode().strip()
def query(q):return json.loads(sql(q))
def literal(value):return "'"+json.dumps(value,ensure_ascii=True).replace("'","''")+"'::jsonb"
def private(path,value):
    p=Path(path);tmp=p.with_suffix(p.suffix+'.tmp')
    with tmp.open('w') as f:json.dump(value,f);f.flush();os.fsync(f.fileno())
    tmp.chmod(0o600);os.replace(tmp,p)
state=json.loads(STATE.read_text()) if STATE.exists() else {'started':datetime.now(timezone.utc).isoformat(),'results':[],'current':None}
def emit(event,**kw):
    row=dict(time=datetime.now(timezone.utc).isoformat(),event=event,**kw)
    with (ROOT/'progress.jsonl').open('a') as f:f.write(json.dumps(row)+'\n');f.flush()
    print(json.dumps(row),flush=True)
def save():private(STATE,state)
def dec(cipher):
    if not cipher:return ''
    if cipher.startswith('credential-v1:'):
        key=bytes.fromhex(Path('/srv/data/docker/volumes/sub2api_sub2api_data/_data/secrets/credential-operations.key').read_text().strip());cipher=cipher.split(':',1)[1]
    else:key=bytes.fromhex(env['TOTP_ENCRYPTION_KEY'])
    raw=base64.b64decode(cipher)
    return AESGCM(key).decrypt(raw[:12],raw[12:],None).decode()
def admin():
    c=batch.SafeClient('http://127.0.0.1:8080',env['ADMIN_EMAIL'],env['ADMIN_PASSWORD'],'',30,direct=True);c.login();c.password=None;return c
def account(c,aid):return c.request('GET',f'/api/v1/admin/accounts/{aid}')
def signature(a):
    value={k:a.get(k) for k in ('credentials','proxy_id','group_ids','status','extra')}
    value['group_ids']=sorted(value['group_ids'] or [])
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
def snapshot(a):
    aid=a['id'];d={}
    for table,field in [('accounts','id'),('account_groups','account_id'),('scheduled_test_plans','account_id'),('openai_oauth_reauth_configs','account_id'),('account_token_guard_v2_accounts','account_id')]:
        d[table]=query(f"SELECT COALESCE(json_agg(t),'[]'::json) FROM {table} t WHERE {field}={aid}")
    refs=query("""SELECT COALESCE(json_agg(x),'[]'::json) FROM
      (SELECT c.conrelid::regclass::text AS tbl,a.attname AS col,c.confdeltype::text AS action
       FROM pg_constraint c JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=c.conkey[1]
       WHERE c.contype='f' AND c.confrelid='scheduled_test_plans'::regclass) x""")
    ids=','.join(str(p['id']) for p in d['scheduled_test_plans']) or 'NULL'
    d['_plan_refs']=refs
    for ref in refs:
        assert re.fullmatch(r'[a-z_][a-z0-9_]*',ref['tbl']) and re.fullmatch(r'[a-z_][a-z0-9_]*',ref['col'])
        d[ref['tbl']]=query(f"SELECT COALESCE(json_agg(t),'[]'::json) FROM {ref['tbl']} t WHERE {ref['col']} IN ({ids})")
    children=query(f"SELECT COALESCE(json_agg(id),'[]'::json) FROM accounts WHERE parent_account_id={aid} AND quota_dimension='spark' AND deleted_at IS NULL")
    if children:raise ProtocolError('存在关联影子账号，未删除','linked_accounts')
    private(ROOT/f'account-{aid}-backup.json',d)
    return d
def restore(c,aid,d):
    # The deleted parent row remains in PostgreSQL. Restore it and exact bindings
    # before publishing any new token through the normal admin API.
    statements=['BEGIN;',f"UPDATE accounts SET deleted_at=NULL,updated_at=NOW() WHERE id={aid} AND deleted_at IS NOT NULL;"]
    for table in ['account_groups','scheduled_test_plans','account_token_guard_v2_accounts']+[x['tbl'] for x in d['_plan_refs']]:
        rows=d.get(table,[])
        if not rows:continue
        cols=list(rows[0]);cols_sql=','.join('"'+k+'"' for k in cols)
        # ON DELETE SET NULL children survive and must regain their FK field.
        ref=next((x for x in d['_plan_refs'] if x['tbl']==table),None)
        if ref and ref['action']=='n':
            pkcols=query(f"SELECT COALESCE(json_agg(a.attname),'[]'::json) FROM pg_constraint p JOIN pg_attribute a ON a.attrelid=p.conrelid AND a.attnum=ANY(p.conkey) WHERE p.contype='p' AND p.conrelid='{table}'::regclass")
            if not pkcols:raise RuntimeError('restore_primary_key_missing')
            on=' AND '.join(f't."{k}"=s."{k}"' for k in pkcols)
            statements.append(f'UPDATE {table} t SET "{ref["col"]}"=s."{ref["col"]}" FROM jsonb_populate_recordset(NULL::{table},{literal(rows)}) s WHERE {on};')
        else:
            statements.append(f'INSERT INTO {table} ({cols_sql}) SELECT {cols_sql} FROM jsonb_populate_recordset(NULL::{table},{literal(rows)}) ON CONFLICT DO NOTHING;')
    statements.append('COMMIT;');sql('\n'.join(statements))
    c.request('PUT',f'/api/v1/admin/accounts/{aid}',{'name':d['accounts'][0]['name']})
    restored=account(c,aid)
    if restored.get('status')!='error' or restored.get('proxy_id')!=d['accounts'][0]['proxy_id']:
        raise RuntimeError('restore_readback_failed')
    emit('record_restored',account_id=aid)

class Capacity:
    def __init__(self,c,config,store):self.c,self.config,self.store=c,config,store;self.exits={};self.routes={}
    def refresh(self):
        ps=self.c.list_proxies(100)
        pins=self.config.get('account_proxies',{})
        def probe(p):
            route=proxy_url(p);s=None
            try:s,fp=make_session(route,ipv4_only=True);return p['id'],route,fp['exit_ip'],'observed'
            except Exception:
                known={r.get('expected_exit_ip') for r in pins.values() if r.get('proxy_url')==route and r.get('expected_exit_ip')}
                # The proxy API's ip_address is a stored measurement, distinct
                # from a node's display name. It can reserve occupied capacity;
                # the selected login route still needs a fresh same-session IP.
                if not known and p.get('ip_address'):
                    try:
                        measured=ipaddress.ip_address(p['ip_address'])
                        if measured.is_global:known={str(measured)}
                    except ValueError:pass
                return p['id'],route,next(iter(known)) if len(known)==1 else None,'pinned'
            finally:
                if s:s.close()
        occupied=[p for p in ps if batch.count(p.get('account_count')) is None or p.get('account_count',0)>0]
        emit('capacity_checking',occupied_proxies=len(occupied))
        with ThreadPoolExecutor(max_workers=4) as pool:
            for pid,route,ip,source in pool.map(probe,occupied):self.exits[pid]=ip;self.routes[pid]=route
        # Exit checks are read-only GETs; transient probe failures may be
        # retried without replaying an authentication request.
        for retry in range(2):
            unknown=[p for p in occupied if self.exits.get(p['id']) is None]
            if not unknown:break
            emit('capacity_rechecking',proxy_ids=[p['id'] for p in unknown])
            with ThreadPoolExecutor(max_workers=4) as pool:
                for pid,route,ip,source in pool.map(probe,unknown):self.exits[pid]=ip;self.routes[pid]=route
        private(ROOT/'capacity.json',{'exits':self.exits,'routes':self.routes,'proxies':ps})
        emit('capacity_checked',known=sum(x is not None for x in self.exits.values()),unknown=sum(x is None for x in self.exits.values()),unknown_ids=[pid for pid,ip in self.exits.items() if not ip])
    def check(self,a,route,network=None,deleted=False):
        accounts=batch.list_accounts(self.c)
        if deleted:
            if any(x['id']==a['id'] for x in accounts):raise ProtocolError('已删除记录又出现','account_changed')
            accounts.append(a)
        else:
            current=next((x for x in accounts if x['id']==a['id']),None)
            if not current or signature(current)!=signature(a):raise ProtocolError('记录已改变','account_changed')
        proxies=self.c.list_proxies(100)
        p=next((p for p in proxies if p['id']==a['proxy_id']),None)
        if not p or not batch.active(p) or proxy_url(p)!=route:raise ProtocolError('固定代理改变','proxy_changed')
        if not network:return
        ip=network['exit_ip'];self.exits[p['id']]=ip;self.routes[p['id']]=route
        for x in proxies:
            if x.get('account_count',0)>0 and (self.exits.get(x['id']) is None or self.routes.get(x['id'])!=proxy_url(x)):
                raise ProtocolError('存在未确认出口占用','ip_capacity_unknown')
        aliases={old.lower():s['current_email'].lower() for old,s in self.store.data.items() if confirmed(s)}
        live={aliases.get(e,e) for x in accounts for e in batch.account_emails(x)}
        pending={}
        for email,r in self.config.get('account_proxies',{}).items():
            email=aliases.get(email.lower(),email.lower())
            if email not in live:
                if not r.get('expected_exit_ip'):raise ProtocolError('预留出口缺失','ip_capacity_unknown')
                pending[email]=r['expected_exit_ip']
        counts=[batch.count(x.get('account_count')) for x in proxies if self.exits.get(x['id'])==ip]
        if any(x is None for x in counts):raise ProtocolError('出口计数缺失','ip_capacity_unknown')
        used=sum(counts)+(1 if deleted else 0)
        occupancy=used+sum(v==ip for v in pending.values())
        if occupancy>5:
            authorized={x['id']:x for x in json.loads((ROOT/'initial-errors.json').read_text())}
            original=authorized.get(a['id'])
            if not original or original.get('proxy_id')!=a['proxy_id']:
                raise ProtocolError('不属于原账号原代理重登','ip_capacity_exceeded')
            if not hasattr(self,'existing_capacity'):self.existing_capacity={}
            if a['id'] not in self.existing_capacity:
                if deleted:raise ProtocolError('缺少删除前容量基线','ip_capacity_unknown')
                self.existing_capacity[a['id']]=(ip,occupancy)
            previous_ip,baseline=self.existing_capacity[a['id']]
            if previous_ip!=ip or occupancy>baseline:
                raise ProtocolError('重登期间出口占用增加','ip_capacity_exceeded')
            emit('existing_capacity_preserved',account_id=a['id'],exit_ip=ip,occupancy=occupancy,baseline=baseline)

        known={r.get('expected_exit_ip') for email,r in self.config.get('account_proxies',{}).items() if r.get('proxy_url')==route and aliases.get(email.lower(),email.lower()) in {aliases.get(e,e) for e in batch.account_emails(a)} and r.get('expected_exit_ip')}
        if known and known!={ip}:raise ProtocolError('固定出口变化','exit_ip_mismatch')

def execute():
    if state.get('finished'):emit('already_finished',results=state['results']);return
    if state.get('current'):raise RuntimeError('interrupted_account_requires_review')
    c=admin()
    with lease('/var/lib/sub2api-profile-login/route.lock',STOP):
        config=json.loads(Path('/etc/sub2api-login/relogin.json').read_text())
        store=SharedStore('/var/lib/sub2api-profile-login/recovery.json')
        cap=Capacity(c,config,store);cap.refresh()
        initial=json.loads((ROOT/'initial-errors.json').read_text())
        done={r['account_id'] for r in state['results']}
        emit('batch_started',total=len(initial),completed=len(done))
        for index,original in enumerate(initial,1):
            aid=original['id']
            if aid in done:continue
            stage='preflight';deleted=False;restored=False;portal=None;d=None
            def event(s):
                nonlocal stage
                stage=s;state['current']['stage']=s;save();emit('stage',account_id=aid,stage=s)
            state['current']={'account_id':aid,'index':index,'stage':stage};save()
            emit('account_started',account_id=aid,index=index,total=len(initial),email=next(iter(batch.account_emails(original)),''))
            try:
                c=admin();cap.c=c
                a=account(c,aid)
                if a.get('status')!='error':raise ProtocolError('账号不再错误，跳过','account_not_error')
                if a.get('platform')!='openai' or a.get('type')!='oauth':raise ProtocolError('账号类型已改变','account_changed')
                if a.get('proxy_id')!=original.get('proxy_id') or not all(a['credentials'].get(k)==original['credentials'].get(k) for k in ('chatgpt_account_id','chatgpt_user_id')):raise ProtocolError('账号身份或代理已改变','account_changed')
                ops=c.request('GET',batch.OPS+'/accounts')
                op=next((o for o in ops['accounts'] if o['account_id']==aid),{})
                task=op.get('task') or op.get('latest_task') or {}
                if task.get('status') in ('queued','running','pending','callback_processing'):raise ProtocolError('已有活动补登任务','busy')
                d=snapshot(a)
                if not d['openai_oauth_reauth_configs']:raise ProtocolError('登录配置缺失','credentials_missing')
                co=d['openai_oauth_reauth_configs'][0]
                secret=dec(co['totp_secret_ciphertext']);factor=''
                if secret.lstrip().startswith('{'):
                    binding=json.loads(secret);secret=binding['secret'];factor=binding.get('factor_id','')
                entry=batch.Entry(co['login_email'].lower(),dec(co['password_ciphertext']),secret,dec(co.get('otp_url_ciphertext')))
                if not entry.mail_url:entry.mail_url=config.get('mailboxes',{}).get(entry.email,'')
                if not entry.password or not entry.mfa_secret:raise ProtocolError('登录凭据缺失','credentials_missing')
                proxies=c.list_proxies(100);p=next((x for x in proxies if x['id']==a.get('proxy_id')),None)
                if not p:raise ProtocolError('账号未绑定有效代理','proxy_required')
                route=proxy_url(p)
                cap.check(a,route)
                s,fp=make_session(route,ipv4_only=True)
                try:cap.check(a,route,fp)
                finally:s.close()
                portal=PortalRecovery(entry,store,STOP,event)
                proof=None
                prior=store.data.get(portal.original,{})
                if confirmed(prior):
                    entry,proof=portal.result(prior)
                    event('confirmed_email_reused')
                if not entry.mail_url:
                    try:entry,url,proof=portal.lookup();entry.mail_url=url
                    except ProtocolError as exc:
                        if exc.code!='portal_credentials_invalid':raise
                # Recheck immediately before the one explicitly authorized delete.
                if signature(account(c,aid))!=signature(a):raise ProtocolError('账号变化，未删除','account_changed')
                event('deleting')
                c.request('DELETE',f'/api/v1/admin/accounts/{aid}')
                deleted=True;state['current']['deleted']=True;save()
                if not query(f'SELECT to_json(deleted_at IS NOT NULL) FROM accounts WHERE id={aid}'):raise RuntimeError('delete_not_confirmed')
                emit('account_deleted',account_id=aid)
                def network(info):
                    cap.check(a,route,info,deleted=True)
                    emit('network',account_id=aid,phase=info['phase'],exit_ip=info['exit_ip'],country=info['country_code'],timezone=info['timezone'])
                for attempt in range(2):
                    try:
                        credential=login(entry,route,timeout=600,mail_timeout=180,stop_event=STOP,on_step=event,
                            expected_exit_ip=fp['exit_ip'],on_network=network,ipv4_only=True,
                            mailbox_resolver=portal.resolver,expected_workspace=a['credentials'].get('chatgpt_account_id',''),expected_factor_id=factor)
                        break
                    except Rebound as changed:
                        if attempt:raise ProtocolError('多次邮箱变更','portal_unconfirmed')
                        entry,proof=changed.entry,changed.proof;event('email_rebound')
                batch.verify_login_identity(credential,entry.email)
                ident=batch.credential_identity(credential);old=a['credentials']
                if not old.get('chatgpt_account_id') or old['chatgpt_account_id'] not in ident['account_ids'] or not old.get('chatgpt_user_id') or old['chatgpt_user_id'] not in ident['user_ids']:
                    raise ProtocolError('上游稳定身份不匹配','identity_mismatch')
                private(ROOT/f'account-{aid}-candidate.json',credential)
                event('restoring_record');restore(c,aid,d);restored=True;deleted=False;state['current']['deleted']=False;save()
                # Keep account IDs and every operational setting. Only authenticated
                # token/identity fields are replaced; old auth tokens are discarded.
                protected={'access_token','refresh_token','id_token','expires_at','_token_version','email','chatgpt_account_id','account_id','chatgpt_user_id','user_id','client_id','plan_type','subscription_expires_at'}
                credentials={k:v for k,v in d['accounts'][0]['credentials'].items() if k not in protected}
                credentials.update({k:v for k,v in credential.items() if k not in ('type','last_refresh','expired','expires_in')})
                if signature(account(c,aid))!=signature(a):raise ProtocolError('恢复后账号发生变化','account_changed')
                event('applying_credentials')
                c.request('PUT',f'/api/v1/admin/accounts/{aid}',{'credentials':credentials})
                if entry.email!=co['login_email'].lower():
                    if not proof or proof.get('remote_outcome')!='changed':raise ProtocolError('邮箱变更未确认','portal_unconfirmed')
                    c.request('POST',batch.OPS+'/accounts',{'account_id':aid,'login_email':entry.email,'credential_mode':co['credential_mode'],'engine':co.get('engine','local'),'proxy_source':co['proxy_source'],'proxy_id':co.get('proxy_id')})
                c.request('POST',f'/api/v1/admin/accounts/{aid}/clear-error',{})
                if op.get('auto_relogin_exhausted'):
                    c.request('POST',batch.OPS+f'/accounts/{aid}/resume-relogin-budget',{'confirm':True})
                final=account(c,aid)
                raw=query(f'SELECT row_to_json(t) FROM accounts t WHERE id={aid}')
                if final.get('status')!='active' or final.get('proxy_id')!=a.get('proxy_id') or set(final.get('group_ids',[]))!=set(a.get('group_ids',[])) or raw['credentials'].get('refresh_token')!=credential['refresh_token']:
                    raise RuntimeError('final_readback_mismatch')
                result={'account_id':aid,'email':entry.email,'status':'succeeded','stage':'verified_active'}
                emit('account_succeeded',**result)
            except Exception as exc:
                raw_code=str(getattr(exc,'code','') or '').strip()
                upstream_status=getattr(exc,'upstream_status',None)
                code=raw_code or type(exc).__name__
                if not raw_code and type(exc).__name__=='ProtocolError' and upstream_status:code='upstream_http_'+str(upstream_status)
                # Preserve explicit upstream machine codes (e.g. account_deactivated) even on HTTP 403.
                if upstream_status==403 and (not raw_code or raw_code=='security_check'):code='security_check'
                elif upstream_status==429 and not raw_code:code='rate_limited'
                if not re.fullmatch(r'[A-Za-z0-9_.\-]{1,100}',code):code='protocol_error'
                safe_raw=raw_code if re.fullmatch(r'[A-Za-z0-9_.\-]{1,100}',raw_code) else ''
                safe_reason=''
                if type(exc).__name__=='ProtocolError':
                    safe_reason=re.sub(r'https?://\S+','[URL]',str(exc))[:180]
                if deleted and d:
                    try:restore(c,aid,d);deleted=False;restored=True
                    except Exception:
                        state['current']['needs_restore']=True;save();emit('restore_failed_batch_halted',account_id=aid);raise RuntimeError('restore_failed') from None
                result={'account_id':aid,'email':next(iter(batch.account_emails(original)),''),'status':'skipped' if code=='account_not_error' else 'failed','stage':stage,'code':code,'raw_code':safe_raw,'reason_zh':safe_reason,'record_restored':restored,'http_status':getattr(exc,'status',None),'upstream_status':upstream_status,'proxy_id':a.get('proxy_id') if isinstance(locals().get('a'),dict) else original.get('proxy_id')}
                emit('account_failed',**result)
                # Do not continue while an authenticated token write is uncertain.
                if stage in ('applying_credentials','restoring_record'):
                    state['current']['needs_review']=True;save();raise RuntimeError('write_requires_review') from None
            finally:
                if portal:portal.close()
            state['results'].append(result);state['current']=None;save()
        state['finished']=datetime.now(timezone.utc).isoformat();save()
        emit('batch_finished',total=len(state['results']),succeeded=sum(r['status']=='succeeded' for r in state['results']),failed=sum(r['status']=='failed' for r in state['results']),results=state['results'])

try:execute()
except Exception as exc:emit('batch_halted',error_type=type(exc).__name__);raise SystemExit(1)
