// Observes the unchanged password helper calls in a temporary SIWC runtime.
// No URLs, cookies, bodies, credentials or callback queries leave this observer.
import {loginSIWCPassword as baseLogin} from './openai_siwc_password_flow_base.mjs';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

async function privateJson(file,value) {
  const temporary=file+'.'+crypto.randomUUID()+'.tmp';
  await fs.writeFile(temporary,JSON.stringify(value),{mode:0o600,flag:'wx'});
  await fs.rename(temporary,file);
}

async function submitConsent(client, page) {
  function parse() {
    const parsed = spawnSync(process.env.TOSUB2_PYTHON,
      [fileURLToPath(new URL('./consent_form.py', import.meta.url))],
      {input:JSON.stringify({page_url:page.finalUrl,html:page?.last?.text}),
       encoding:'utf8',timeout:10000,maxBuffer:2*1024*1024});
    try { return JSON.parse(parsed.stdout); } catch { throw new Error('SIWC_CONSENT_PARSE_FAILED'); }
  }
  let form=parse();
  if (form.error && process.env.OPENAI_SIWC_CONSENT_REVIEW) {
    const runtime=path.dirname(fileURLToPath(import.meta.url));
    const signal=path.join(runtime,'consent-resume.json');
    const deadline=Date.now()+300000;
    while (form.error && Date.now()<deadline) {
      await privateJson(process.env.OPENAI_SIWC_CONSENT_REVIEW,
        {code:form.error,form_shape:form.form_shape,runtime_dir:runtime});
      let reparse=false;
      while(Date.now()<deadline && !reparse) {
        try {
          const value=JSON.parse(await fs.readFile(signal,'utf8'));await fs.unlink(signal);
          if(value.reparse===true)reparse=true;
          else throw new Error('SIWC_CONSENT_REVIEW_STOPPED');
        } catch(error) { if(error?.code!=='ENOENT')throw error; }
        if(!reparse)await new Promise(resolve=>setTimeout(resolve,300));
      }
      if(reparse)form=parse();
    }
  }
  if (form.error) throw new Error(form.error);
  const result = await client.request('POST',form.action,
    {form:form.fields,navigation:true,referer:page.finalUrl,origin:'https://auth.openai.com',accept:'text/html,application/xhtml+xml'});
  if (result.res.status >= 400) {
    const error=new Error('SIWC_CONSENT_HTTP_ERROR');error.status=result.res.status;throw error;
  }
  if ([307,308].includes(result.res.status)) throw new Error('SIWC_CONSENT_REDIRECT_UNSUPPORTED');
  if (result.location) {
    const next=new URL(result.location);
    if (next.origin !== 'https://auth.openai.com' &&
        !(next.origin === 'http://127.0.0.1:1455' && next.pathname === '/auth/callback'))
      throw new Error('SIWC_CONSENT_REDIRECT_INVALID');
    return client.follow(result.location,{referer:page.finalUrl});
  }
  return {finalUrl:form.action,last:result};
}

async function emailCode() {
  const directory = process.env.OPENAI_SIWC_OTP_IPC;
  if (!directory) throw new Error('SIWC_MAILBOX_REQUIRED');
  await privateJson(path.join(directory, 'email-request.json'),
    {stage:'email', issued_after:Date.now()/1000});
  const file = path.join(directory, 'email-code.json');
  const deadline = Date.now()+130000;
  while (Date.now()<deadline) {
    try {
      const value = JSON.parse(await fs.readFile(file,'utf8'));
      await fs.unlink(file);
      if (!/^\d{6}$/.test(value.code)) throw new Error('SIWC_EMAIL_OTP_INVALID');
      return value.code;
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    await new Promise(resolve=>setTimeout(resolve,200));
  }
  throw new Error('SIWC_EMAIL_OTP_TIMEOUT');
}

function report(stage, result, error, value) {
  const item = {stage, result};
  const status = Number(error?.status || error?.statusCode || error?.response?.status);
  if (Number.isInteger(status) && status >= 100 && status <= 599) item.http_status = status;
  if (typeof value?.finalUrl === 'string') {
    try {
      const u = new URL(value.finalUrl);
      item.page_kind = u.origin === 'http://127.0.0.1:1455' ? 'callback'
        : u.origin !== 'https://auth.openai.com' ? 'other_origin'
        : /consent/.test(u.pathname) ? 'consent'
        : /email.*verif|email-otp/.test(u.pathname) ? 'email_verification'
        : /phone/.test(u.pathname) ? 'phone_verification'
        : /mfa|two.factor/.test(u.pathname) ? 'mfa'
        : /password/.test(u.pathname) ? 'password'
        : /log-in|sign-in/.test(u.pathname) ? 'login'
        : 'other';
      const html = value?.last?.text;
      if (item.page_kind === 'consent' && typeof html === 'string') {
        item.native_form = /<form\b/i.test(html);
        item.submit_control = /type\s*=\s*["']?submit\b/i.test(html);
      }
    } catch {}
  }
  process.stderr.write('[SIWC_DIAG]' + JSON.stringify(item) + '\n');
}

function observed(stage, fn) {
  return async (...args) => {
    report(stage, 'started');
    try {
      const value = await fn(...args);
      report(stage, 'succeeded', null, value);
      return value;
    } catch (error) {
      report(stage, 'failed', error);
      throw error;
    }
  };
}

export async function loginSIWCPassword(client, options, helpers) {
  const followed = client.follow;
  let consentSubmitted=false;
  client.follow = observed('navigate', async (...args) => {
    const page=await followed.apply(client,args);
    const u=page?.finalUrl ? new URL(page.finalUrl) : null;
    if (!consentSubmitted && u?.origin === 'https://auth.openai.com' && u.pathname.endsWith('/consent')) {
      consentSubmitted=true;
      return observed('consent',submitConsent)(client,page);
    }
    return page;
  });
  const selected = {...helpers};
  for (const [key, stage] of Object.entries({
    authJsonStep: 'username', verifyPassword: 'password',
    completeTotpMfaIfNeeded: 'totp', selectChatgptLoginWorkspaceIfNeeded: 'workspace',
    continueFlow: 'continue',
  })) selected[key] = observed(stage, helpers[key]);
  selected.continueFlow = observed('continue', async (...args) => {
    let page = await helpers.continueFlow(...args);
    const u = page?.finalUrl ? new URL(page.finalUrl) : null;
    if (u?.origin === 'https://auth.openai.com' && u.pathname === '/email-verification') {
      page = await observed('email', async () => {
        const code = await emailCode();
        const deviceId = client.jar.value('oai-did',options.authBase) || crypto.randomUUID();
        const headers = await helpers.createSentinelHeaders(client,
          {authBase:options.authBase,deviceId,flow:'email_otp_validate'});
        let {data} = await helpers.authJsonStep(client,options.authBase,'POST',
          '/api/accounts/email-otp/validate',{code},{referer:page.finalUrl,headers});
        data = await helpers.completeTotpMfaIfNeeded(client,
          {authBase:options.authBase,rl:options.rl,deviceId,payload:data,
           totpSecret:options.totpSecret,referer:page.finalUrl});
        data = await helpers.selectChatgptLoginWorkspaceIfNeeded(client,
          {authBase:options.authBase,payload:data});
        return helpers.continueFlow(client,data);
      })();
    }
    return page;
  });
  try {
    return await observed('siwc_login', baseLogin)(client, options, selected);
  } finally {
    client.follow = followed;
  }
}
