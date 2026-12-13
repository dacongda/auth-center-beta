// Run against a production build. Every request, including external SDKs, is intercepted locally.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { resolve, sep } from 'node:path';
import { after, before, test } from 'node:test';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const dist = resolve(process.env.WEB_DIST || 'dist');
const origin = 'https://huipass.invalid';
let browser;

before(async () => {
  await readFile(resolve(dist, 'index.html'));
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
});
after(() => browser?.close());

async function fixture(t) {
  const app = {
    id: 1, certId: 1, clientId: 'demo-client', name: 'Demo', logoUrl: '/old.svg', groupIds: [1],
    enableAuthorizeConfirm: false, scopes: [], providerItems: [], providers: [],
    loginMethods: ['password', 'code', 'passkey'].map(name => ({ name, rule: '' })),
  };
  const groups = [{ id: 1, name: 'built-in', parentId: 0, parentChain: 'built-in', children: [
    { id: 2, parentId: 1, name: 'child', parentChain: 'built-in/child', isLeaf: true },
  ] }];
  const user = { id: 'sample', name: 'Sample', username: 'sample', realName: 'Sample', roles: ['admin'], userId: 'sample', groupId: 1 };
  const sessions = [{ loginIp: '192.0.2.1', loginType: 'login', sessionId: 'not-exported', userId: 'sample', loginMethod: 'Password' }];
  const calls = [];
  const errors = [];
  const page = await browser.newPage({ locale: 'zh-CN' });
  t.after(async () => {
    if (!t.passed) t.diagnostic(`${page.url()} [${calls.map(c => c.key)}] ${(await page.locator('body').innerText()).slice(-420)}`);
    await page.close();
    assert.deepEqual(errors, []);
  });
  page.on('pageerror', error => errors.push(error.message));
  page.setDefaultTimeout(6500);
  const list = items => ({ items, total: items.length });
  const optionalList = items => url => url.searchParams.has('page') ? list(items) : items;
  const api = {
    'group/getgroupwithapplication': url => ({ ...groups[0], name: url.searchParams.get('groupName') ?? groups[0].name, defaultApplication: app }),
    'group/getgrouptree': groups, 'user/info': user, 'user/myinfo': user, 'user/list': list([user]),
    'auditlogging/getmysessionlist': sessions, 'auditlogging/getusersessionlist': list(sessions),
    'fido2/getusercredentials': [], 'fido2/getassertionoptions': { options: { challenge: 'AQID' }, optionId: 'fixture' },
    'fido2/createassertion': { webAuthLoginId: 'fixture' }, 'auth/login': { accessToken: 'fixture' },
    'application/list': list([app]), application: app, provider: {},
    'provider/list': optionalList([{ id: 4, type: 'Auth', subType: 'OIDC', name: 'demo' }]),
    'cert/list': optionalList([{ id: 1, name: 'Demo', cryptoAlgorithm: 'RS', priviteKey: 'not-exported' }]),
  };
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) return route.abort();
    if (url.pathname.startsWith('/api/')) {
      const key = url.pathname.slice(5).toLowerCase();
      calls.push({ key, url, method: request.method(), body: request.postDataJSON() });
      const result = typeof api[key] === 'function' ? api[key](url) : api[key];
      if (!(key in api)) errors.push(`Unexpected API: ${key}`);
      return route.fulfill({ json: result === null ? { code: 1, message: 'Fixture error' } : { code: 0, data: result } });
    }
    const path = resolve(dist, request.isNavigationRequest() ? 'index.html' : `.${url.pathname}`);
    if (!path.startsWith(dist + sep)) return route.abort();
    return route.fulfill({ path }).catch(() => route.fulfill({ status: 404 }));
  });
  // Synthetic browser credential so the test covers the login form without hardware or accounts.
  await page.addInitScript(() => {
    if (window.top !== window) return;
    navigator.credentials.get = async () => {
      const bytes = new Uint8Array([1, 2, 3]).buffer;
      return { type: 'public-key', id: 'fixture', rawId: bytes, getClientExtensionResults: () => ({}),
        response: { authenticatorData: bytes, clientDataJSON: bytes, signature: bytes } };
    };
  });
  const go = path => page.goto(origin + path, { waitUntil: 'networkidle' });
  const usePasskey = async () => {
    await page.getByText('通行密钥登录', { exact: true }).click();
    await page.getByRole('button', { name: /^登\s*录$/ }).click();
  };
  const login = async (path = '/management/group') => {
    await go(path);
    await usePasskey();
    await page.waitForURL(origin + path, { waitUntil: 'networkidle' });
  };
  const button = name => page.getByRole('button', { name, exact: true });
  const capture = async (path, action) => {
    const [request] = await Promise.all([
      page.waitForRequest(r => new URL(r.url()).pathname.toLowerCase() === `/api/${path}`), action(),
    ]);
    return request.postDataJSON();
  };
  return { page, api, app, calls, go, login, usePasskey, button, capture };
}

test('Passkey device selection restores the original page, including query and hash', async t => {
  const { login, calls, go, page } = await fixture(t);
  await login('/management/user?tab=directory#list');
  assert.equal(calls.find(c => c.key === 'fido2/getassertionoptions').url.search, '');
  assert.ok(calls.find(c => c.key === 'auth/login').body.name);
  await go('/auth/login/department');
  assert.equal(new URL(page.url()).pathname, '/auth/login/department');
  assert.equal(calls.findLast(c => c.key === 'group/getgroupwithapplication').url.searchParams.get('groupName'), 'department');
});

test('OIDC discovery uses the only permitted organization instead of requesting built-in', async t => {
  const { app, api, go, page, calls, usePasskey } = await fixture(t);
  const org = { name: 'manage', displayName: 'Management' };
  api['group/getgroupwithapplication'] = { ...org, loginGroups: [org], defaultApplication: app };
  api['auth/login'] = { code: 'fixture-code' };
  await page.route(`${origin}/return**`, route => route.fulfill({ body: 'fixture' }));
  await go(`/auth/login?client_id=${app.clientId}&response_type=code&state=sample&redirect_uri=${encodeURIComponent(origin + '/return')}`);
  await page.locator('.login__tabs').waitFor();
  const lookup = calls.find(c => c.key === 'group/getgroupwithapplication');
  assert.equal(lookup.url.searchParams.get('clientId'), app.clientId);
  assert.ok(!lookup.url.searchParams.has('groupName'));
  assert.equal(await page.locator('.login__organization').count(), 0);
  await usePasskey();
  await page.waitForURL(url => url.pathname === '/return');
  assert.equal(calls.find(c => c.key === 'auth/login').body.groupName, 'manage');
  assert.equal(new URL(page.url()).searchParams.get('state'), 'sample');
});

test('Multi-organization sign-in requires a choice, resets secrets, and keeps OIDC and MFA context', async t => {
  const { app, api, go, page, calls, usePasskey, button } = await fixture(t);
  const loginGroups = [{ name: 'manage', displayName: 'Management' }, { name: 'team-a', displayName: 'Team A' }];
  api['group/getgroupwithapplication'] = url => ({ name: url.searchParams.get('groupName') ?? '', loginGroups, defaultApplication: app });
  api['auth/login'] = { requireMfa: true, mfaVerifyId: 'fixture', preferredMfa: 'TOTP', avaliableMfa: ['TOTP'] };
  await go(`/auth/login?client_id=${app.clientId}&response_type=code&state=sample&code_challenge=fixture`);
  const selector = page.locator('.login__organization .n-base-selection');
  await selector.waitFor();
  assert.equal(await page.locator('.login__form,.login__third-part,.login__links').count(), 0);
  assert.ok(!calls.some(c => c.key === 'group/getgrouptree' || c.key === 'auth/login'));
  await selector.click();
  await page.getByText('Management (manage)', { exact: true }).click();
  const password = page.locator('.login input[type=password]');
  await password.fill('fixture');
  await selector.click();
  await page.getByText('Team A (team-a)', { exact: true }).click();
  assert.equal(await password.inputValue(), '');
  assert.ok(await page.locator('.login__links a[href$="/team-a"]').count() > 0);
  await usePasskey();
  await page.waitForURL('**/auth/mfaVerify');
  const login = calls.find(c => c.key === 'auth/login');
  assert.equal(login.body.groupName, 'team-a');
  assert.equal(login.url.searchParams.get('client_id'), app.clientId);
  assert.equal(login.url.searchParams.get('code_challenge'), 'fixture');
  await button('返回登录').click();
  await page.waitForURL(url => url.pathname === '/auth/login/team-a');
  await selector.getByText('Team A (team-a)', { exact: true }).waitFor();
  assert.equal(new URL(page.url()).searchParams.get('state'), 'sample');
});

test('Explicit unauthorized organization fails without retrying another organization', async t => {
  const { app, api, page, go, calls } = await fixture(t);
  api['group/getgroupwithapplication'] = null;
  await go(`/auth/login/built-in?client_id=${app.clientId}&response_type=code`);
  await page.locator('.login').getByText('Fixture error', { exact: true }).waitFor();
  assert.deepEqual(calls.filter(c => c.key === 'group/getgroupwithapplication').map(c => c.url.searchParams.get('groupName')), ['built-in']);
  assert.equal(await page.locator('.login__form,.login__organization').count(), 0);
});

test('Explicit Passkey identifiers are not reclassified using their shape', async t => {
  const { page, go, api, calls } = await fixture(t);
  api['fido2/getassertionoptions'] = null;
  await go('/auth/login');
  await page.getByText('通行密钥登录', { exact: true }).click();
  for (const id of ['10086', '100-01', '13800000000', 'sample@example.test']) {
    await page.locator('.login input:visible').first().fill(id);
    const [response] = await Promise.all([
      page.waitForResponse(r => r.url().includes('getAssertionOptions')),
      page.getByRole('button', { name: /^登\s*录$/ }).click(),
    ]);
    const query = new URL(response.url()).searchParams;
    assert.equal(query.get('id'), id);
    assert.equal(query.get('allowAlias'), 'true');
  }
  assert.ok(!calls.some(c => c.key === 'auth/login'));
});

test('Group children appear once; only displayed, exportable fields reach the CSV', async t => {
  const { page, login, go, button } = await fixture(t);
  await login();
  await page.getByText('child', { exact: true }).first().waitFor();
  assert.equal(await page.locator('tbody tr').count(), 2);
  assert.equal(await page.locator('tbody .n-data-table-expand-trigger').count(), 0);
  await button('放大表格').click();
  await page.keyboard.press('Escape');
  await button('放大表格').waitFor();
  const names = new Set();
  for (const path of [null, '/management/user', '/auth-safe/provider', '/auth-safe/application', '/auth-safe/cert', '/auditing-logging/logging']) {
    if (path) await go(path);
    const [file] = await Promise.all([page.waitForEvent('download'), button('导出当前页 CSV').click()]);
    names.add(file.suggestedFilename().replace(/-\d+-\d+\.csv$/, ''));
    const csv = await readFile(await file.path(), 'utf8');
    assert.ok(csv.startsWith('\uFEFF') && csv.trim().split('\r\n').length >= 2);
    assert.doesNotMatch(csv, /not-exported|操作/);
    if (!path) assert.equal(csv.trim().split('\r\n').length, 3);
  }
  assert.equal(names.size, 6);
});

test('Session management does not require the group tree or profile', async t => {
  const { api, login, page, calls } = await fixture(t);
  api['group/getgrouptree'] = api['user/myinfo'] = null;
  await login('/account/editAccount/SessionManagement');
  await page.getByText(/192\.0\.2\.1/).first().waitFor();
  assert.ok(calls.some(c => c.key === 'auditlogging/getmysessionlist'));
  assert.ok(!calls.some(c => ['group/getgrouptree', 'user/myinfo'].includes(c.key)));
  assert.match(await page.locator('body').innerText(), /192\.0\.2\.1/);
});

test('Third-party binding uses the parent organization, even when a display name is missing', async t => {
  const { app, api, login, page, go, button, calls } = await fixture(t);
  app.providers = [
    { id: 8, name: 'already-linked', type: 'Auth', subType: 'OIDC' },
    { id: 9, name: 'new-link', type: 'Auth', subType: 'OAuth2' },
  ];
  api['user/info'].loginApplication = app;
  api['user/myinfo'].groupId = 2;
  api['group/getgrouptree'][0].children[0].topId = 1;
  api['user/mythirdpartbind'] = [{ providerName: 'already-linked', thirdPartName: ' ' }];
  const idp = `${origin}/idp?state=fixture&response_type=code`;
  api['oauth/getoauthrequest'] = { tempId: 'fixture-id', redirectUrl: idp };
  await page.route(`${origin}/idp**`, route => route.fulfill({ contentType: 'text/plain', body: 'fixture' }));
  await login('/account/editAccount/ThirdPartInfo');
  await page.getByText('已绑定', { exact: true }).waitFor();
  await button('绑定').click();
  await page.waitForURL(idp);
  await go('/auth/callback?code=fixture&state=fixture');
  await page.waitForURL(origin + '/account/editAccount/ThirdPartInfo');
  const bind = calls.find(c => c.key === 'auth/login' && c.body.type === 'bind');
  assert.equal(bind.body.groupName, 'built-in');
});

test('Dismissing identity verification does not open an account editor', async t => {
  const { login, page } = await fixture(t);
  await login('/account/editAccount/SafeInfo');
  const setup = page.locator('.safe-row').filter({ hasText: '密码' }).getByRole('button', { name: '设置' });
  await setup.click();
  await page.locator('.n-modal').waitFor();
  await page.keyboard.press('Escape');
  await page.locator('.n-modal').waitFor({ state: 'hidden' });
  await setup.waitFor();
  assert.equal(await page.locator('.safe-row__editor').count(), 0);
});

test('SMTP defaults are not submitted as captcha, storage or OIDC settings', async t => {
  const { login, page, go, button, capture } = await fixture(t);
  await login('/auth-safe/provider');
  for (const [category, subtype] of [['验证码', 'Default'], ['存储', 'Local'], ['认证', 'OIDC']]) {
    await go('/auth-safe/add-provider');
    await page.locator('.n-form input:visible').first().fill('fixture');
    const select = async (index, text) => {
      await page.locator('.n-form .n-select').nth(index).click();
      await page.locator('.n-base-select-option:visible').filter({ hasText: text }).first().click();
    };
    await select(0, category);
    if (subtype === 'OIDC') await select(1, subtype);
    const body = await capture('provider', () => button('提交').click());
    assert.equal(body.subType, subtype);
    assert.equal(body.port, subtype === 'Default' ? 4 : undefined);
    assert.equal(body.body || '', '');
    assert.equal(body.tokenType, subtype === 'OIDC' ? 'code' : undefined);
    await page.waitForURL(origin + '/auth-safe/provider');
  }
});

test('Cloud captcha saves without a rule; appearance survives clearing browser storage', async t => {
  const { api, app, login, button, page, capture, go, calls } = await fixture(t);
  const provider = { id: 4, name: 'cloud', type: 'Captcha', subType: 'Cloudflare' };
  api['provider/list'] = [provider];
  app.providerItems = [{ providerId: 4, type: 'Captcha', rule: [] }];
  await login('/auth-safe/edit-application/1');
  const logo = page.locator('.n-form-item').filter({ has: page.getByText('Logo图', { exact: true }) }).locator('input');
  assert.equal(await logo.inputValue(), '/old.svg');
  await logo.fill('/new.svg');
  const body = await capture('application', () => button('提交').click());
  assert.deepEqual(body.providerItems[0].rule, []);
  const appearance = JSON.parse(body.loginFormSetting.appearanceJson);
  assert.equal(appearance.version, 1);
  assert.equal(body.logoUrl, '/new.svg');
  assert.equal(appearance.brand.logoLight, body.logoUrl);
  await page.getByText('主题与个性化', { exact: true }).first().click();
  await page.locator('.lc__preview-body').waitFor();
  assert.equal(await page.locator('.lc__preview-body button[aria-label="GitHub"]').count(), 0);
  assert.ok(!calls.some(c => /getoauthrequest|sendverificationcode|getcaptcha/.test(c.key)));
  Object.assign(app, body);
  await page.evaluate(() => localStorage.clear());
  await go('/auth/login');
  await page.locator('img[src="/new.svg"]').first().waitFor();
});

test('Invalid theme colors cannot be saved; blank and legacy malformed colors do not break rendering', async t => {
  const { app, page, login, button, calls, capture, go } = await fixture(t);
  await login('/auth-safe/edit-application/1');
  await page.getByText('主题与个性化', { exact: true }).first().click();
  await page.locator('.lc__tabs').getByText('主题', { exact: true }).click();
  const color = page.locator('.lc__field').filter({ hasText: '主色' }).locator('.cfg-color .n-input input').last();
  await color.fill('hsl(215 90% 50%)extra');
  await button('提交').click();
  await page.getByText(/请检查登录页外观设置/).first().waitFor();
  assert.ok(!calls.some(c => c.method === 'PUT'));
  await color.fill('');
  const body = await capture('application', () => button('提交').click());
  Object.assign(app, body);
  const appearance = JSON.parse(body.loginFormSetting.appearanceJson);
  assert.equal(appearance.theme.primaryColor, '');
  await page.evaluate(() => localStorage.clear());
  await go('/auth/login');
  await page.getByText('通行密钥登录', { exact: true }).waitFor();
  appearance.theme.primaryColor = app.theme.primaryColor = 'bad-color';
  app.loginFormSetting.appearanceJson = JSON.stringify(appearance);
  await go('/auth/login');
  await page.getByText('通行密钥登录', { exact: true }).waitFor();
  assert.ok(await page.locator('.auth-shell').evaluate(el => getComputedStyle(el).getPropertyValue('--login-primary').startsWith('hsl(')));
});

test('A failed captcha script can retry and a delayed SDK opens on its first successful load', async t => {
  const { app, api, page, go, capture } = await fixture(t);
  app.providers = [{ id: 8, type: 'Captcha', subType: 'Aliyun', name: 'cloud', sceneId: 'mock' }];
  app.providerItems = [{ providerId: 8, type: 'Captcha', rule: [] }];
  api['auth/sendverificationcode'] = { mfaEnableId: 'fixture-id' };
  let attempts = 0;
  await page.route('**/AliyunCaptcha.js', route => {
    if (++attempts === 1) return route.abort();
    return route.fulfill({ contentType: 'application/javascript', body: `
      window.initAliyunCaptcha = options => {
        setTimeout(() => options.getInstance({ show: () => options.success('fixture-result') }), 25);
      };` });
  });
  await go('/auth/login');
  await page.getByText('验证码登录', { exact: true }).click();
  await page.locator('.login input:visible').first().fill('sample@example.test');
  const send = page.locator('button:visible').filter({ hasText: '发送验证码' });
  await send.click();
  await page.waitForFunction(() => !document.querySelector('script[src*="AliyunCaptcha.js"]') && document.querySelector('.n-message'));
  const body = await capture('auth/sendverificationcode', () => send.click());
  assert.equal(attempts, 2);
  assert.equal(body.captchaCode, 'fixture-result');
  assert.equal(body.authType, 'Email');
});

test('Switching MFA methods preserves the email cooldown and offers a way back', async t => {
  const { app, api, page, go, usePasskey, button } = await fixture(t);
  api['auth/login'] = { requireMfa: true, mfaVerifyId: 'challenge', preferredMfa: 'Email', avaliableMfa: ['Email', 'TOTP'] };
  api['auth/sendverificationcode'] = { mfaEnableId: 'fixture-id' };
  app.providers = [{ id: 8, type: 'Captcha', subType: 'Aliyun', name: 'cloud' }];
  await page.route('**/AliyunCaptcha.js', route => route.fulfill({
    contentType: 'application/javascript',
    body: `window.initAliyunCaptcha = options => options.getInstance({ show: () => options.success('fixture-result') });`,
  }));
  await go('/management/group');
  await usePasskey();
  await page.waitForURL('**/auth/mfaVerify');
  const send = page.locator('.send-code button').filter({ hasText: '发送验证码' });
  await send.click();
  await send.filter({ hasText: /\d/ }).waitFor();
  await button('使用TOTP').click();
  await button('使用邮箱').click();
  assert.equal(await send.isDisabled(), true);
  await button('返回登录').click();
  await page.waitForURL(url => url.pathname.startsWith('/auth/login'));
  assert.match(decodeURIComponent(new URL(page.url()).searchParams.get('redirect')), /management\/group/);
});

test('CAS uses the registered ID and appends the ticket without losing existing query parameters', async t => {
  const { api, app, page, go, calls, usePasskey } = await fixture(t);
  api['auth/login'] = { accessToken: 'fixture', st: 'ST-local' };
  const service = `${origin}/return?next=%2Fhome`;
  await page.route(`${origin}/return**`, route => route.fulfill({ contentType: 'text/plain', body: 'fixture' }));
  await go(`/auth/login-cas/${app.clientId}-built-in?service=${encodeURIComponent(service)}`);
  await usePasskey();
  await page.waitForURL(url => url.pathname === '/return');
  const login = calls.find(c => c.key === 'auth/login');
  assert.equal(login.url.searchParams.get('client_id'), app.clientId);
  assert.equal(login.body.groupName, 'built-in');
  const query = new URL(page.url()).searchParams;
  assert.equal(query.get('next'), '/home');
  assert.equal(query.get('ticket'), 'ST-local');
});

for (const fail of [true, false]) {
  test(fail ? 'An OAuth callback stops if application policy cannot be loaded' : 'OIDC callback restores the authorization screen and matches exact scopes', async t => {
    const { api, app, page, calls, button, go } = await fixture(t);
    app.providers = [{ id: 8, type: 'Auth', name: 'demo', subType: 'OIDC', displayName: 'Demo IdP' }];
    app.providerItems = [{ providerId: 8, type: 'Auth', rule: ['Login'] }];
    app.enableAuthorizeConfirm = true;
    api['auth/login'] = { code: 'fixture-id', accessToken: 'fixture' };
    const idp = `${origin}/idp?state=fixture&response_type=${fail ? 'code' : 'id_token'}`;
    api['oauth/getoauthrequest'] = { tempId: 'fixture-id', redirectUrl: idp };
    await page.route(`${origin}/idp**`, route => route.fulfill({ contentType: 'text/plain', body: 'fixture' }));
    await go(`/auth/login/built-in?client_id=${app.clientId}&response_type=code&scope=custom_email%20profile&redirect_uri=${encodeURIComponent(origin + '/return')}`);
    await button('Demo IdP').click();
    await page.waitForURL(idp);
    if (fail) api['group/getgroupwithapplication'] = null;
    await go(fail ? '/auth/callback?code=fixture&state=fixture' : '/auth/callback#id_token=fixture&state=fixture');
    if (fail) {
      await page.locator('.callback').getByText('Fixture error', { exact: true }).waitFor();
      assert.equal(calls.filter(c => c.key === 'group/getgroupwithapplication').length, 2);
      assert.equal(calls.filter(c => c.key === 'auth/login').length, 0);
    } else {
      await button('授权').waitFor();
      assert.equal(new URL(page.url()).pathname, '/auth/authConfirm');
      const permissions = await page.locator('.auth-confirm__scopes').innerText();
      assert.match(permissions, /基本用户信息/);
      assert.doesNotMatch(permissions, /电子邮箱地址/);
      await page.reload();
      await button('返回登录').waitFor();
      assert.equal(await button('授权').count(), 0);
    }
  });
}
