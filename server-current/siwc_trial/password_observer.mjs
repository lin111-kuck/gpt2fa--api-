// Observes the unchanged password helper calls in a temporary SIWC runtime.
// No URLs, cookies, bodies, credentials or callback queries leave this observer.
import {loginSIWCPassword as baseLogin} from './openai_siwc_password_flow_base.mjs';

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
  client.follow = observed('navigate', followed.bind(client));
  const selected = {...helpers};
  for (const [key, stage] of Object.entries({
    authJsonStep: 'username', verifyPassword: 'password',
    completeTotpMfaIfNeeded: 'totp', selectChatgptLoginWorkspaceIfNeeded: 'workspace',
    continueFlow: 'continue',
  })) selected[key] = observed(stage, helpers[key]);
  try {
    return await observed('siwc_login', baseLogin)(client, options, selected);
  } finally {
    client.follow = followed;
  }
}
