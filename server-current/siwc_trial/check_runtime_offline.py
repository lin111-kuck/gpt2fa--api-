"""Exercise the deployed SIWC adapter using synthetic HTTP responses only."""
import json,os,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import authorize
from password_worker import diagnostic,prepare_password_runtime,run_worker
rows=[]
modes=('success','consent','wrong-state','password-rejected','email','native-consent','email-consent','consent-wrong-state','consent-403')
for mode in modes:
 with tempfile.TemporaryDirectory(prefix='siwc-offline-adapter-') as td:
  td=Path(td);script=prepare_password_runtime(authorize,td)
  fake=Path('/opt/sub2api-profile-worker/current/fixtures/siwc-http-transport.mjs').read_text()
  fake=fake.replace('  async prepareProxy() {}','  async prepareProxy() { throw new Error("UNEXPECTED_HOMEPAGE_PROBE"); }\n  async configure() {}')
  fake=fake.replace("mode==='wrong-state'?", "(mode==='wrong-state'||mode==='consent-wrong-state')?")
  fake=fake.replace("    if (route==='GET /log-in'", """    if (route==='GET /consent' && mode!=='consent') return new Response('<form method="post"><input type="hidden" name="csrf" value="synthetic-csrf"><button name="intent" value="deny">Cancel</button><button type="submit" name="intent" value="approve">Continue</button></form>',{headers:{'content-type':'text/html'}});
    if (route==='POST /consent') {
      assert.equal(options.headers.get('sec-fetch-mode'),'navigate');assert.equal(options.headers.get('sec-fetch-dest'),'document');
      const form=new URLSearchParams(options.body);assert.equal(form.get('csrf'),'synthetic-csrf');assert.equal(form.get('intent'),'approve');
      if(mode==='consent-403') return new Response('Forbidden',{status:403});
      return new Response('',{status:302,headers:{location:callback}});
    }
    if (route==='GET /log-in'""")
  fake=fake.replace("    if (route==='POST /api/accounts/workspace/select') {",'''    if (route==='GET /email-verification') return new Response('<html>Email code needed</html>');
    if (route==='POST /api/accounts/email-otp/validate') {
      assert.equal(JSON.parse(options.body).code,'462917');this.emailVerified=true;
      return json({continue_url:mode==='email-consent'?'https://auth.openai.com/consent':callback});
    }
    if (route==='POST /api/accounts/workspace/select') {
      if((mode==='email'||mode==='email-consent') && !this.emailVerified) return json({continue_url:'https://auth.openai.com/email-verification'});''')
  fake=fake.replace("mode==='consent'?'https://auth.openai.com/consent'", "['consent','native-consent','consent-wrong-state','consent-403'].includes(mode)?'https://auth.openai.com/consent'")
  (script.parent/'tls-transport.mjs').write_text(fake)
  output=td/'callback.json';routes=td/'routes.txt'
  env={'PATH':'/usr/bin:/bin','OPENAI_SIWC_AUTH_URL':'https://auth.openai.com/api/accounts/authorize?state=synthetic-state&nonce=synthetic-nonce&redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fauth%2Fcallback&scope=openid%20chatgpt.tokens.use.direct',
       'OPENAI_SIWC_EXPECTED_WORKSPACE':'expected-workspace','CHATGPT_LOGIN_PASSWORD':'synthetic-password',
       'CHATGPT_TOTP_SECRET':'JBSWY3DPEHPK3PXP','SIWC_TEST_MODE':mode,'SIWC_TEST_ROUTES':str(routes),
       'OPENAI_SIWC_OTP_IPC':str(td),'TOSUB2_PYTHON':sys.executable}
  args=[authorize.NODE,str(script),'--email','test@example.test','--output-mode','sub2api','--sub2api-out',str(output)]
  if mode in ('email','email-consent'):
   class Mail:
    def wait_code(self,issued_after,timeout):return '462917'
   returncode,raw=run_worker(args,td,env,Mail(),authorize.pilot.atomic)
  else:
   p=subprocess.run(args,env=env,cwd=td,capture_output=True,text=True,timeout=25)
   returncode=p.returncode;raw=p.stdout+'\n'+p.stderr
  expected_success=mode in ('success','email','native-consent','email-consent')
  marker={'consent':'SIWC_CONSENT_FORM_AMBIGUOUS','wrong-state':'SIWC_CALLBACK_INVALID','consent-wrong-state':'SIWC_CALLBACK_INVALID','password-rejected':'Password was rejected','consent-403':'SIWC_CONSENT_HTTP_ERROR'}.get(mode)
  passed=(returncode==0 and output.exists()) if expected_success else (returncode!=0 and marker in raw and not output.exists())
  trace=routes.read_text() if routes.exists() else ''
  passed=passed and '/oauth/token' not in trace and 'chatgpt.com' not in trace
  passed=passed and all(value not in raw for value in ('synthetic-password','synthetic-code','462917','synthetic-csrf'))
  if 'consent' in mode and mode!='consent':passed=passed and trace.count('POST /consent')==1
  rows.append({'case':mode,'passed':passed,'diagnostic':diagnostic(raw,returncode)})
print(json.dumps({'offline_integration':[{'case':r['case'],'passed':r['passed'],'reason':r['diagnostic']['reason']} for r in rows]}),flush=True)
if not all(r['passed'] for r in rows):raise RuntimeError('offline_integration_failed')
