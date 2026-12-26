// Observes the unchanged password helper calls in a temporary SIWC runtime.
// No URLs, cookies, bodies, credentials or callback queries leave this observer.
import {loginSIWCPassword as baseLogin} from './openai_siwc_password_flow_base.mjs';

function report(stage, result, error) {
  const item = {stage, result};
  const status = Number(error?.status || error?.statusCode || error?.response?.status);
  if (Number.isInteger(status) && status >= 100 && status <= 599) item.http_status = status;
  process.stderr.write('[SIWC_DIAG]' + JSON.stringify(item) + '\n');
}

function observed(stage, fn) {
  return async (...args) => {
    report(stage, 'started');
    try {
      const value = await fn(...args);
      report(stage, 'succeeded');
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
