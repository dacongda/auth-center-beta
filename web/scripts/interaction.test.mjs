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
    'group/getgrouptree': groups, 'user/info': { ...user, roles: ['admin', 'platform-admin'] },
    'virtualgroup/list': list([]),
    'user/myinfo': user, 'user/list': list([user]),
    'auditlogging/getmysessionlist': sessions, 'auditlogging/getusersessionlist': list(sessions),
    'fido2/getusercredentials': [], 'fido2/getassertionoptions': { options: { challenge: 'AQID' }, optionId: 'fixture' },
    'fido2/createassertion': { webAuthLoginId: 'fixture' }, 'auth/login': { accessToken: 'fixture' },
    'application/list': list([app]), application: app, provider: {},
    'system/settings/login-organization': {
      configuredGroupId: null, effectiveGroupId: 1, effectiveGroupName: 'built-in',
      effectiveGroupDisplayName: 'Built-in Group', fallbackToBuiltIn: false,
      userChoice: false, builtInHasDefaultApplication: true,
      options: [{ id: 1, name: 'built-in', displayName: 'Built-in Group', isBuiltIn: true, hasDefaultApplication: true, eligible: true }],
    },
    'application/options': { certs: [{ id: 1, name: 'Demo', cryptoAlgorithm: 'RS' }], providers: [] },
    'provider/list': optionalList([{ id: 4, type: 'Auth', subType: 'OIDC', name: 'demo' }]),
    'cert/list': optionalList([{ id: 1, name: 'Demo', cryptoAlgorithm: 'RS', priviteKey: 'not-exported' }]),
  };
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) return route.abort();
    if (url.pathname.startsWith('/api/')) {
      const key = url.pathname.slice(5).toLowerCase();
      calls.push({ key, url, method: request.method(), body: request.postDataJSON(), headers: request.headers() });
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

function organization(api) {
  Object.assign(api['user/info'], { roles: ['admin'], managementGroupId: 7 });
  api['group/getgrouptree'] = [{
    id: 7, parentId: 0, name: 'team', parentChain: 'team', defaultRoles: [' reports ', ' ADMIN ', 'User'],
    children: [{ id: 8, parentId: 7, name: 'ops', parentChain: 'team/ops', defaultRoles: ['reports', 'audit', 'platform-admin'] }],
  }];
  Object.assign(api['user/myinfo'], { groupId: 7, isAdmin: true });
  api.application.groupIds = [7];
}

test('Organization admins see users, applications and audit logs but not platform settings', async t => {
  const { api, page, login, go, calls, button } = await fixture(t);
  organization(api);
  await login('/workspace');
  await page.locator('.wk__hero').getByText('组织管理员').waitFor();
  const sidebar = page.locator('.app-sidebar');
  await sidebar.getByText('管理', { exact: true }).click();
  await sidebar.getByText('认证安全', { exact: true }).click();
  await sidebar.getByText('应用列表', { exact: true }).waitFor();
  await sidebar.getByText('群组列表', { exact: true }).waitFor();
  assert.equal(await sidebar.getByText('虚拟群组', { exact: true }).count(), 0);
  for (const area of [sidebar, page.locator('.wk__links')]) {
    const text = await area.innerText();
    assert.match(text, /用户列表/);
    assert.match(text, /应用列表/);
    assert.match(text, /审计日志/);
    assert.doesNotMatch(text, /证书列表|提供商列表/);
  }
  await button('用户列表').click();
  const tree = page.locator('.user-page__tree');
  await tree.getByText('ops', { exact: true }).waitFor();
  assert.doesNotMatch(await tree.innerText(), /root/);
  assert.equal(await button('添加群组').count(), 0);
  await tree.getByText('team', { exact: true }).click({ button: 'right' });
  assert.equal(await page.getByText('添加子群组', { exact: true }).count(), 1);
  await page.keyboard.press('Escape');
  await button('导入用户').click();
  await page.locator('.user-import .n-select').getByText('team', { exact: true }).waitFor();
  for (const path of [
    '/auth-safe/cert', '/auth-safe/add-cert', '/auth-safe/edit-cert/1',
    '/auth-safe/provider', '/auth-safe/add-provider', '/auth-safe/edit-provider/4',
  ]) {
    await go(path);
    assert.equal(new URL(page.url()).pathname, '/403', path);
  }
  await go('/management/add-group?parentId=7');
  assert.equal(new URL(page.url()).pathname, '/management/add-group');
  assert.ok(!calls.some(c => /^(cert|provider)\/|^group$|getusersessionlist/.test(c.key)));
});

const payment = { key: 'payment', enabled: true, installed: true, ready: true, online: true, passwordReady: true, totpReady: true, canChange: true, version: 3 };

test('Payment and system administration reject organization admins even with a module hint', async t => {
  const { api, page, login, go, calls } = await fixture(t);
  organization(api);
  api['user/info'].paymentEnabled = true;
  await login('/workspace');
  assert.doesNotMatch(await page.locator('body').innerText(), /系统管理|支付中心/);
  for (const path of ['/system/features', '/payment']) {
    await go(path);
    assert.equal(new URL(page.url()).pathname, '/403', path);
  }
  assert.ok(!calls.some(c => /^(system|modules)\//.test(c.key)));
});

test('Payment discovery requires a hint and navigation rechecks readiness before loading the module', async t => {
  const { api, page, login, go, calls, button } = await fixture(t);
  await login('/workspace');
  await button('系统管理').waitFor();
  assert.equal(await page.getByText('支付中心').count(), 0);
  await go('/payment');
  await page.getByText('页面不存在', { exact: true }).waitFor();
  assert.ok(!calls.some(c => c.key === 'system/features'));

  api['user/info'].paymentEnabled = true;
  api['system/features'] = [payment];
  await go('/workspace');
  await page.locator('.app-sidebar').getByText('支付中心').waitFor();
  api['system/features'] = [{ ...payment, ready: 'true' }];
  await button('支付中心').click();
  await page.waitForURL(origin + '/403');
  assert.equal(await page.getByText('支付中心').count(), 0);
  assert.equal(calls.filter(c => c.key === 'system/features').length, 2);
  assert.ok(!(await page.evaluate(() => performance.getEntriesByType('resource').some(e => e.name.includes('/module-page-')))));
});

test('System features require installation, security setup, a reason and a six-digit TOTP before changing the versioned switch', async t => {
  const { api, page, login, button, capture, calls } = await fixture(t);
  const item = { ...payment, enabled: false, ready: false, installed: false, online: false, passwordReady: false, totpReady: false, canChange: false, version: 0 };
  api['system/features'] = [item];
  await login('/system/features');
  const toggle = page.locator('.n-switch');
  await page.getByText('未安装', { exact: true }).waitFor();
  await page.getByText('安全设置进度 0/2').waitFor();
  await button('去修改密码').waitFor();
  await button('去开启 TOTP').waitFor();
  assert.equal(calls.find(c => c.key === 'system/features').url.searchParams.get('checkOnline'), 'true');
  assert.equal(await toggle.getAttribute('aria-checked'), 'false');
  Object.assign(item, { installed: true, passwordReady: true });
  await button('刷新').click();
  await page.getByText('已安装', { exact: true }).waitFor();
  await page.getByText('安全设置进度 1/2').waitFor();
  await page.getByText('服务离线或不可用').waitFor();
  assert.equal(await button('去修改密码').count(), 0);
  Object.assign(item, { totpReady: true, canChange: true });
  await button('刷新').click();
  await page.getByText('安全设置进度 2/2').waitFor();
  await toggle.click();
  const submit = button('启用支付中心');
  const code = page.locator('input[autocomplete="one-time-code"]');
  await code.fill('012345');
  assert.ok(await submit.isDisabled());
  await page.locator('textarea').first().fill('  Enable directory  ');
  await code.fill('12345x');
  assert.ok(await submit.isDisabled());
  await code.fill('012345');
  api['system/features/payment'] = { ...item, enabled: true, version: 1 };
  assert.deepEqual(await capture('system/features/payment', () => submit.click()), {
    enabled: true, version: 0, reason: 'Enable directory', totp: '012345',
  });
  await page.getByText(/联系运维启动模块容器/).waitFor();
  assert.equal(calls.find(c => c.key === 'system/features/payment').method, 'PUT');
  const menu = page.locator('.app-sidebar').getByText('支付中心');
  assert.equal(await menu.count(), 0);
  Object.assign(item, { enabled: true, ready: true, online: true, version: 1 });
  await button('刷新').click();
  await menu.waitFor();
  await toggle.click();
  await page.locator('textarea').first().fill('Disable directory');
  await code.fill('654321');
  Object.assign(item, { enabled: false, ready: false, version: 2 });
  api['system/features/payment'] = item;
  assert.deepEqual(await capture('system/features/payment', () => button('关闭支付中心').click()), {
    enabled: false, version: 1, reason: 'Disable directory', totp: '654321',
  });
  await menu.waitFor({ state: 'hidden' });
  await page.getByText(/不会自动停止容器/).waitFor();
  await page.getByText('服务在线', { exact: true }).waitFor();
});

test('Platform admins choose the default login organization and see the built-in entry', async t => {
  const { api, page, login, calls, button, capture } = await fixture(t);
  api['system/features'] = [payment];
  const base = {
    configuredGroupId: null,
    effectiveGroupId: 1,
    effectiveGroupName: 'built-in',
    effectiveGroupDisplayName: 'Built-in Group',
    fallbackToBuiltIn: false,
    builtInHasDefaultApplication: true,
    options: [
      { id: 1, name: 'built-in', displayName: 'Built-in Group', isBuiltIn: true, hasDefaultApplication: true, eligible: true },
      { id: 7, name: 'acme', displayName: 'Acme', isBuiltIn: false, hasDefaultApplication: true, eligible: true },
      { id: 8, name: 'draft', displayName: 'Draft', isBuiltIn: false, hasDefaultApplication: false, eligible: false },
    ],
  };
  api['system/settings/login-organization'] = base;
  await login('/system/features');
  const select = page.locator('.default-login__select');
  await select.waitFor();
  await page.getByText('当前生效：Built-in Group (built-in)', { exact: true }).waitFor();
  assert.equal(await page.locator('.default-login__url').count(), 0);
  await select.click();
  const draft = page.locator('.n-base-select-option').filter({ hasText: 'Draft (draft)' });
  assert.match(await draft.innerText(), /未配置可用的默认应用/);
  await page.getByText('Acme (acme)', { exact: true }).click();
  await page.locator('.default-login__url').waitFor();
  assert.match(await page.locator('.default-login__url').innerText(), /\/auth\/login\/built-in$/);
  const selected = {
    ...base, configuredGroupId: 7, effectiveGroupId: 7,
    effectiveGroupName: 'acme', effectiveGroupDisplayName: 'Acme',
  };
  api['system/settings/login-organization'] = selected;
  assert.deepEqual(await capture('system/settings/login-organization', () => button('保存').click()), { groupId: 7 });
  await page.getByText('当前生效：Acme (acme)', { exact: true }).waitFor();
  assert.equal(calls.findLast(c => c.key === 'system/settings/login-organization').method, 'PUT');
  api['system/settings/login-organization'] = base;
  assert.deepEqual(await capture('system/settings/login-organization', () => button('恢复默认').click()), { groupId: null });
  await page.getByText('当前生效：Built-in Group (built-in)', { exact: true }).waitFor();
});

test('Default login organization card warns on fallback and disables when only built-in exists', async t => {
  const { api, page, login, button, capture } = await fixture(t);
  api['system/features'] = [payment];
  const builtIn = { id: 1, name: 'built-in', displayName: 'Built-in Group', isBuiltIn: true, hasDefaultApplication: true, eligible: true };
  const draft = { id: 8, name: 'draft', displayName: 'Draft', isBuiltIn: false, hasDefaultApplication: false, eligible: false };
  const fallback = {
    configuredGroupId: 8, effectiveGroupId: 1, effectiveGroupName: 'built-in',
    effectiveGroupDisplayName: 'Built-in Group', fallbackToBuiltIn: true,
    builtInHasDefaultApplication: true, options: [builtIn, draft],
  };
  api['system/settings/login-organization'] = fallback;
  await login('/system/features');
  await page.getByText(/原配置的默认登录组织已失效/).waitFor();
  assert.equal(await button('保存').isDisabled(), true);
  api['system/settings/login-organization'] = { ...fallback, configuredGroupId: null, fallbackToBuiltIn: false };
  assert.deepEqual(await capture('system/settings/login-organization', () => button('恢复默认').click()), { groupId: null });
  await page.getByText(/原配置的默认登录组织已失效/).waitFor({ state: 'hidden' });

  api['system/settings/login-organization'] = {
    configuredGroupId: null, effectiveGroupId: 1, effectiveGroupName: 'built-in',
    effectiveGroupDisplayName: 'Built-in Group', fallbackToBuiltIn: false,
    builtInHasDefaultApplication: true, options: [builtIn],
  };
  await button('刷新').click();
  await page.getByText(/当前只有 built-in 一个顶级组织/).waitFor();
  await page.locator('.default-login__select').click();
  assert.equal(await page.locator('.n-base-select-option').count(), 0);
});

test('Platform admins can leave the default organization unset so users choose', async t => {
  const { api, page, login, button, capture } = await fixture(t);
  api['system/features'] = [payment];
  const base = {
    configuredGroupId: null, effectiveGroupId: 1, effectiveGroupName: 'built-in',
    effectiveGroupDisplayName: 'Built-in Group', fallbackToBuiltIn: false, userChoice: false,
    builtInHasDefaultApplication: true,
    options: [
      { id: 1, name: 'built-in', displayName: 'Built-in Group', isBuiltIn: true, hasDefaultApplication: true, eligible: true },
      { id: 7, name: 'acme', displayName: 'Acme', isBuiltIn: false, hasDefaultApplication: true, eligible: true },
      { id: 8, name: 'beta', displayName: 'Beta', isBuiltIn: false, hasDefaultApplication: true, eligible: true },
    ],
  };
  api['system/settings/login-organization'] = base;
  await login('/system/features');
  const select = page.locator('.default-login__select');
  await select.waitFor();
  await select.click();
  await page.getByText('由用户选择（无默认组织）', { exact: true }).click();
  await page.locator('.default-login__url').waitFor();
  const chosen = {
    ...base, effectiveGroupId: null, effectiveGroupName: null,
    effectiveGroupDisplayName: null, userChoice: true,
  };
  api['system/settings/login-organization'] = chosen;
  assert.deepEqual(await capture('system/settings/login-organization', () => button('保存').click()), {
    groupId: null, userChoice: true,
  });
  await page.getByText('当前生效：由用户选择（无默认组织）', { exact: true }).waitFor();
  api['system/settings/login-organization'] = base;
  assert.deepEqual(await capture('system/settings/login-organization', () => button('恢复默认').click()), { groupId: null });
  await page.getByText('当前生效：Built-in Group (built-in)', { exact: true }).waitFor();
});

test('User-choice login lists eligible organizations and navigates to the selected organization login page', async t => {
  const { api, app, page, go, calls, usePasskey } = await fixture(t);
  const orgApp = (name, displayName) => ({ ...app, name, displayName, logoUrl: '/AuthCenterLogo.svg' });
  const titles = { acme: 'Acme 门户', beta: 'Beta 门户' };
  const names = { acme: 'Acme 公司', beta: 'Beta 公司' };
  api['group/getgroupwithapplication'] = url => {
    const requested = url.searchParams.get('groupName');
    if (!requested) {
      return {
        name: '', displayName: '',
        loginGroups: [{ name: 'acme', displayName: 'Acme 公司' }, { name: 'beta', displayName: 'Beta 公司' }],
        defaultApplication: orgApp('platform', 'AuthCenter'),
      };
    }
    return { name: requested, displayName: names[requested], defaultApplication: orgApp(`${requested}-portal`, titles[requested]) };
  };
  api['auth/logout'] = {};
  await go('/auth/login');
  const selector = page.locator('.login__organization .n-base-selection');
  await selector.waitFor();
  assert.equal(await page.locator('.login__form').count(), 0);
  assert.ok(!calls.find(c => c.key === 'group/getgroupwithapplication').url.searchParams.has('groupName'));
  await selector.click();
  await page.getByText('Beta 公司 (beta)', { exact: true }).click();
  await page.waitForURL(origin + '/auth/login/beta');
  await page.getByText('Beta 门户', { exact: true }).waitFor();
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(calls.filter(c => c.key === 'group/getgroupwithapplication').at(-1).url.searchParams.get('groupName'), 'beta');
  await go('/auth/login');
  await selector.waitFor();
  await selector.click();
  await page.getByText('Acme 公司 (acme)', { exact: true }).click();
  await page.waitForURL(origin + '/auth/login/acme');
  await page.getByText('Acme 门户', { exact: true }).waitFor();
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(calls.filter(c => c.key === 'group/getgroupwithapplication').at(-1).url.searchParams.get('groupName'), 'acme');
  await usePasskey();
  await page.waitForURL(origin + '/workspace');
  assert.equal(calls.find(c => c.key === 'auth/login').body.groupName, 'acme');
  await go('/auth/logout');
  await page.waitForURL(origin + '/auth/login/acme');
  await page.getByText('Acme 门户', { exact: true }).waitFor();
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(calls.findLast(c => c.key === 'group/getgroupwithapplication').url.searchParams.get('groupName'), 'acme');
});

function paymentData(api) {
  api['user/info'].paymentEnabled = true;
  api['system/features'] = [payment];
  const unbound = { displayName: '', merchant: '', configured: false, callbackUrl: '' };
  api['modules/payment/providers'] = { version: 3, items: [
    { id: 7, name: 'shop', displayName: 'Online', channel: 'Stripe', merchant: 'shop-1', configured: true, applicationId: 1, applicationName: 'Demo', callbackUrl: `${origin}/callbacks/stripe` },
    { ...unbound, id: 8, name: 'ali', channel: 'Alipay' }, { ...unbound, id: 9, name: 'wx-1', channel: 'WeChatPay' }, { ...unbound, id: 10, name: 'wx-2', channel: 'WeChatPay' },
  ] };
  api['modules/payment/events'] = { version: 3, items: [{
    id: 1, providerName: 'shop', channel: 'Stripe', applicationName: 'Demo', eventId: 'evt_1', eventType: '<b>payment.succeeded</b>',
    transactionId: 'txn_1', receivedAt: '2026-12-19T08:30:00Z',
  }] };
  api['modules/payment/apps'] = [{ id: 1, name: 'demo', displayName: 'Demo', clientId: 'demo-client' }];
  api['modules/payment/products'] = { version: 3, items: [{
    id: 1, publicId: 'prod_demo', applicationId: 1, applicationName: 'Demo', name: 'Monthly',
    description: 'Monthly plan', amountMinor: 1234, currency: 'CNY', providerIds: [7], enabled: true,
    defaultReturnMode: 'CENTER_RESULT', defaultReturnUrl: '', notifyUrl: 'https://demo.invalid/notify',
  }] };
  api['modules/payment/orders'] = { version: 3, total: 0, items: [] };
  api['modules/payment/products/1'] = {};
}

test('Payment providers have a separate editor but are selectable in applications', async t => {
  const { api, page, login, button, capture, go, app } = await fixture(t);
  paymentData(api);
  await login('/auth-safe/provider');
  assert.equal(await button('添加支付提供商').count(), 0);
  await go('/payment/providers');
  await button('新增支付提供商').click();
  const inputs = page.locator('.n-modal .n-input input');
  await inputs.nth(0).fill('shop-2');
  await inputs.nth(2).fill('acct_demo');
  await inputs.nth(3).fill('whsec_test');
  await inputs.nth(4).fill('sk_test_demo');
  const created = await capture('modules/payment/providers', () => button('保存').click());
  assert.equal(created.channel, 'Stripe');
  assert.equal(created.settings.AccountId, 'acct_demo');
  api['application/options'].providers = [{ name: 'shop-2', type: 'Payment', subType: 'Stripe', id: 7 }, { name: 'captcha', id: 4, type: 'Captcha', subType: 'HCaptcha' }];
  app.providerItems = [{ providerId: 4, type: 'Captcha', rule: [] }];
  await go('/auth-safe/edit-application/1');
  await page.getByText('提供商与表单', { exact: true }).click();
  await page.locator('.n-dynamic-input:visible').last().locator('.n-select').first().click();
  await page.locator('.n-base-select-option:visible').filter({ hasText: 'shop' }).click();
  const saved = await capture('application', () => button('提交').click());
  assert.equal(saved.paymentVersion, 3);
  assert.deepEqual(saved.providerItems, [{ providerId: 7, type: 'Payment', rule: [] }]);
});

test('Payment providers link to the bound application or application list and copy only generated callbacks', async t => {
  const { api, page, login, go, button } = await fixture(t);
  paymentData(api);
  await login('/payment');
  const rows = page.locator('.app-table tbody tr');
  const stripe = rows.filter({ hasText: 'Stripe' });
  assert.match(await stripe.innerText(), /shop-1.*已配置.*Demo/s);
  await stripe.getByText(`${origin}/callbacks/stripe`).waitFor();
  assert.equal(await button('复制').count(), 1);
  await page.evaluate(() => { navigator.clipboard.writeText = async value => { window.copied = value; }; });
  await button('复制').click();
  assert.equal(await page.evaluate(() => window.copied), `${origin}/callbacks/stripe`);
  await stripe.getByRole('button', { name: '编辑应用' }).click();
  await page.waitForURL(origin + '/auth-safe/edit-application/1');
  await go('/payment');
  const alipay = rows.filter({ hasText: '支付宝' });
  assert.match(await alipay.innerText(), /待配置商户.*未绑定/s);
  await alipay.getByRole('button', { name: '应用列表' }).click();
  await page.waitForURL(origin + '/auth-safe/application');
});

test('Payment deep links restore native localized tables, fetch callbacks on demand and recheck access on visibility change', async t => {
  const { api, page, login, calls, button } = await fixture(t);
  paymentData(api);
  await login('/payment?tab=directory#list');
  const table = page.locator('.app-table');
  await table.getByText('微信支付').first().waitFor();
  assert.equal(await page.locator('iframe').count(), 0);
  assert.ok(!calls.some(c => c.key === 'modules/payment/events'));
  await page.locator('.app-header__right .n-button').nth(1).click();
  await page.getByText('English', { exact: true }).click();
  await table.getByText('WeChat Pay').first().waitFor();
  await table.getByText('Callback URL').waitFor();
  await page.getByText('Callback history', { exact: true }).click();
  await table.getByText('<b>payment.succeeded</b>', { exact: true }).waitFor();
  await table.getByText('txn_1').waitFor();
  api['modules/payment/events'].items[0].eventId = 'evt_2';
  await button('Refresh').click();
  await table.getByText('evt_2').waitFor();
  const visibility = state => page.evaluate(value => {
    Object.defineProperty(document, 'visibilityState', { value, configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
  await visibility('hidden');
  await table.waitFor({ state: 'detached' });
  await visibility('visible');
  await table.getByText('evt_2').waitFor();
  await visibility('hidden');
  await table.waitFor({ state: 'detached' });
  api['system/features'] = [{ ...payment, enabled: false, version: 4 }];
  await visibility('visible');
  await page.waitForURL(origin + '/403');
  await page.getByText('Payment center').waitFor({ state: 'detached' });
  assert.deepEqual(calls.filter(c => c.key.startsWith('modules/payment/')).map(c => c.key), [
    'modules/payment/providers', 'modules/payment/events', 'modules/payment/events', 'modules/payment/events',
  ]);
});

test('Payment rejects stale provider and callback versions', async t => {
  const { api, page, login, go } = await fixture(t);
  paymentData(api);
  api['modules/payment/providers'].version = 2;
  await login('/workspace');
  await go('/payment');
  await page.waitForURL(origin + '/403');
  await page.getByText('支付中心').waitFor({ state: 'detached' });
  api['modules/payment/providers'].version = 3;
  api['modules/payment/events'].version = 2;
  await go('/payment');
  await page.getByText('回调记录', { exact: true }).click();
  await page.waitForURL(origin + '/403');
  await page.getByText('支付中心').waitFor({ state: 'detached' });
});

test('Payment products support creating, editing and deleting with configured provider filtering', async t => {
  const { api, page, login, button, capture, go } = await fixture(t);
  paymentData(api);
  await login('/workspace');
  await go('/payment/products');
  const table = page.locator('.app-table');
  await table.locator('tbody tr').filter({ hasText: 'Monthly' }).waitFor();
  await table.getByText('¥12.34').waitFor();
  await button('新增商品').click();
  const modal = page.locator('.n-modal');
  await modal.locator('.n-select').nth(0).click();
  await page.locator('.n-base-select-option:visible').filter({ hasText: 'Demo' }).click();
  await modal.locator('.n-select').nth(2).click();
  const providerOptions = page.locator('.n-base-select-option:visible');
  await providerOptions.filter({ hasText: 'Online' }).waitFor();
  assert.equal(await providerOptions.filter({ hasText: 'ali' }).count(), 0);
  await providerOptions.filter({ hasText: 'Online' }).click();
  await modal.getByLabel('名称').fill('Annual');
  await modal.getByLabel('描述').fill('Annual plan');
  await modal.getByLabel('金额（最小货币单位）').fill('2025');
  await modal.getByLabel('金额（最小货币单位）').press('Tab');
  await modal.getByLabel('默认回调地址').fill('https://demo.invalid/return');
  const created = await capture('modules/payment/products', () => modal.getByRole('button', { name: '保存' }).click());
  assert.deepEqual(created, {
    applicationId: 1,
    name: 'Annual',
    description: 'Annual plan',
    amountMinor: 2025,
    currency: 'CNY',
    providerIds: [7],
    enabled: true,
    defaultReturnMode: 'APP_TICKET',
    defaultReturnUrl: 'https://demo.invalid/return',
    notifyUrl: '',
  });
  await page.locator('.n-modal').waitFor({ state: 'hidden' });
  const row = table.locator('tbody tr').filter({ hasText: 'Monthly' });
  await row.getByRole('button', { name: '编辑', exact: true }).click();
  const editModal = page.locator('.n-modal');
  await editModal.getByLabel('名称').fill('Monthly Plus');
  const updated = await capture('modules/payment/products/1', () => editModal.getByRole('button', { name: '保存' }).click());
  assert.equal(updated.name, 'Monthly Plus');
  assert.equal(updated.amountMinor, 1234);
  assert.deepEqual(updated.providerIds, [7]);
  assert.equal(updated.defaultReturnMode, 'CENTER_RESULT');
  await page.locator('.n-modal').waitFor({ state: 'hidden' });
  await row.getByRole('button', { name: '删除', exact: true }).click();
  const [deleted] = await Promise.all([
    page.waitForRequest(r => new URL(r.url()).pathname === '/api/modules/payment/products/1' && r.method() === 'DELETE'),
    page.getByRole('button', { name: '确认', exact: true }).click(),
  ]);
  assert.equal(deleted.method(), 'DELETE');
});

test('Public payment pages work without an admin session', async t => {
  const { api, page, go, calls, capture } = await fixture(t);
  const provider = { id: 7, name: 'shop', displayName: 'Online', channel: 'Stripe' };
  const product = {
    publicId: 'prod_demo', name: 'Monthly', description: 'Monthly plan', amountMinor: 1234,
    currency: 'CNY', defaultReturnMode: 'CENTER_RESULT', providers: [provider],
  };
  api['pay/products'] = [product];
  api['pay/products/prod_demo'] = product;
  api['pay/products/prod_demo/orders'] = {
    orderNo: 'ORD-1', checkoutUrl: `${origin}/pay/checkout?token=tok_1`, expiresAt: '2026-12-19T09:00:00Z',
  };
  api['pay/checkout/tok_1'] = {
    orderNo: 'ORD-1', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PENDING', providerId: null, providerName: null, providers: [provider],
    redirectUrl: null, qrCode: null, returnMode: 'CENTER_RESULT', state: '',
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  api['pay/checkout/tok_1/result'] = {
    status: 'PENDING', paid: false, redirectUrl: '', returnMode: 'CENTER_RESULT', paidAt: null, notificationPending: false,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await go('/pay/products');
  await page.getByText('Monthly', { exact: true }).waitFor();
  await page.getByText('¥12.34').waitFor();
  assert.equal(await page.locator('.app-sidebar').count(), 0);
  await page.getByRole('button', { name: '去支付' }).click();
  await page.waitForURL(origin + '/pay/product/prod_demo');
  await page.locator('.n-radio').filter({ hasText: 'Online' }).click();
  const order = await capture('pay/products/prod_demo/orders', () => page.getByRole('button', { name: '立即支付' }).click());
  assert.deepEqual(order, { providerId: 7 });
  await page.waitForURL(origin + '/pay/checkout?token=tok_1');
  await page.getByText('ORD-1', { exact: true }).waitFor();
  await page.locator('.n-radio').filter({ hasText: 'Online' }).click();
  api['pay/checkout/tok_1/pay'] = {
    status: 'PAYING', redirectUrl: null, qrCode: 'https://qr.example.invalid/pay', reference: 'ref_1',
  };
  const attempt = await capture('pay/checkout/tok_1/pay', () => page.getByRole('button', { name: '立即支付' }).click());
  assert.deepEqual(attempt, { providerId: 7 });
  await page.getByText('请扫描二维码完成支付').waitFor();
  await page.getByText('https://qr.example.invalid/pay').waitFor();
  const qrImage = page.locator('.pay-qr__image');
  await qrImage.waitFor();
  assert.match(await qrImage.getAttribute('src'), /^data:image\/png;base64,/);
  api['pay/checkout/tok_1/result'] = {
    status: 'PAID', paid: true, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: true,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await page.waitForURL(origin + '/pay/result?token=tok_1', { timeout: 8000 });
  await page.getByText('支付成功，等待应用确认').waitFor();
  assert.ok(calls.some(c => c.key === 'pay/checkout/tok_1/result'));
  assert.ok(!calls.some(c => c.key === 'user/info' || c.key === 'system/features'));
});

test('Payment tables tolerate missing application and provider display names', async t => {
  const { api, page, login, go } = await fixture(t);
  paymentData(api);
  api['modules/payment/apps'] = [
    { id: 1, name: 'demo', clientId: 'demo-client' },
    { id: 2, name: 'legacy', displayName: null, clientId: 'legacy-client' },
  ];
  delete api['modules/payment/providers'].items[0].displayName;
  api['modules/payment/providers'].items[1].displayName = null;
  await login('/workspace');
  await go('/payment/products');
  await page.locator('.app-table tbody tr').filter({ hasText: 'Monthly' }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/payment/products');
  assert.equal(await page.locator('.app-sidebar').getByText('支付中心').count(), 1);
  await page.getByRole('button', { name: '新增商品', exact: true }).click();
  const modal = page.locator('.n-modal');
  await modal.locator('.n-select').nth(0).click();
  await page.locator('.n-base-select-option:visible').filter({ hasText: 'legacy' }).waitFor();
  await page.keyboard.press('Escape');
  await go('/payment/providers');
  const shop = page.locator('.app-table tbody tr').filter({ hasText: 'shop' });
  await shop.waitFor();
  assert.match(await shop.innerText(), /—/);
  const alipay = page.locator('.app-table tbody tr').filter({ hasText: '支付宝' });
  await alipay.waitFor();
  assert.match(await alipay.innerText(), /—/);
});

test('Payment data failures stay on the module with an inline retry instead of redirecting to 403', async t => {
  const { api, page, login, go, calls } = await fixture(t);
  paymentData(api);
  await login('/workspace');
  let fail = true;
  await page.route('**/api/modules/payment/products', route => {
    if (!fail) return route.fallback();
    return route.fulfill({
      status: 500, contentType: 'application/json',
      body: JSON.stringify({ code: 500, message: 'fixture failure' }),
    });
  });
  await go('/payment/products');
  await page.getByText('加载支付中心数据失败', { exact: true }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/payment/products');
  assert.equal(await page.locator('.app-sidebar').getByText('支付中心').count(), 1);
  assert.ok(!calls.some(c => c.key === 'modules/payment/products'));
  fail = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.locator('.app-table tbody tr').filter({ hasText: 'Monthly' }).waitFor();
  assert.ok(calls.some(c => c.key === 'modules/payment/products'));
});

test('Payment tabs replace routes without duplicate history entries or data loads', async t => {
  const { api, page, login, go, calls } = await fixture(t);
  paymentData(api);
  await login('/workspace');
  await go('/payment');
  await page.locator('.app-table tbody tr').filter({ hasText: 'shop' }).waitFor();
  const historyLength = await page.evaluate(() => history.length);
  const tab = text => page.locator('.n-tabs-tab').filter({ hasText: text });
  await tab('商品').click();
  await page.waitForURL(origin + '/payment/products');
  await page.locator('.app-table tbody tr').filter({ hasText: 'Monthly' }).waitFor();
  await tab('订单').click();
  await page.waitForURL(origin + '/payment/orders');
  await page.getByPlaceholder(/搜索订单号/).waitFor();
  await tab('回调记录').click();
  await page.waitForURL(origin + '/payment/events');
  await page.locator('.app-table tbody tr').filter({ hasText: 'evt_1' }).waitFor();
  assert.equal(await page.evaluate(() => history.length), historyLength);
  assert.equal(calls.filter(c => c.key === 'modules/payment/products').length, 1);
  assert.equal(calls.filter(c => c.key === 'modules/payment/orders').length, 1);
  assert.equal(calls.filter(c => c.key === 'modules/payment/events').length, 1);
});

test('Payment orders display optional buyer and transaction IDs and search both with the common filter', async t => {
  const { api, page, login, button } = await fixture(t);
  paymentData(api);
  const order = {
    orderNo: 'ORD-1', appOrderNo: 'SHOP-1', applicationId: 1, applicationName: 'Demo', mode: 'APP',
    subject: 'Monthly', amountMinor: 1234, currency: 'CNY', status: 'PAID',
    createdAt: '2026-12-19T09:00:00Z', updatedAt: '2026-12-19T09:05:00Z',
  };
  const buyerId = 'buyer+alice', transactionId = 'txn_123';
  api['modules/payment/orders'] = { version: 3, total: 3, items: [
    { ...order, buyerId, transactionId }, { ...order, orderNo: 'ORD-2', buyerId: null, transactionId: null },
    { ...order, orderNo: 'ORD-3', mode: 'CENTER' },
  ] };
  await login('/payment/orders');
  const table = page.locator('.app-table');
  await table.getByText(buyerId, { exact: true }).waitFor();
  const headers = await table.locator('thead th').allInnerTexts();
  assert.ok(headers.includes('订单状态') && !headers.includes('接入状态'));
  for (const [name, value] of [['应用侧购买者标识', buyerId], ['交易号', transactionId]]) {
    const index = headers.indexOf(name);
    assert.notEqual(index, -1);
    assert.deepEqual(await table.locator(`tbody tr td:nth-child(${index + 1})`).allInnerTexts(), [value, '—', '—']);
  }
  const input = page.getByPlaceholder(/购买者标识.*交易号/);
  for (const term of [buyerId, transactionId]) {
    await input.fill(`  ${term}  `);
    const [request] = await Promise.all([
      page.waitForRequest(r => new URL(r.url()).pathname === '/api/modules/payment/orders'),
      term === buyerId ? input.press('Enter') : button('查询').click(),
    ]);
    assert.deepEqual(Object.fromEntries(new URL(request.url()).searchParams), { page: '1', pageSize: '20', search: term });
  }
});

test('Pay result waits for app confirmation, returns manually on timeout and automatically on success', async t => {
  const { api, page, go, button } = await fixture(t);
  const redirectUrl = 'https://shop.example.invalid/done?payment_order=ORD-1&state=test';
  await page.route('https://shop.example.invalid/**', route => route.fulfill({ body: 'Shop' }));
  const pending = { status: 'PAID', paid: true, mode: 'APP', notificationPending: true, returnUrl: 'https://shop.example.invalid/done' };
  const key = 'pay/checkout/tok_notify/result';
  api[key] = pending;
  await go('/pay/result?token=tok_notify');
  await page.getByText('支付成功，等待应用确认').waitFor();
  assert.equal(await button('返回应用').count(), 0);
  api[key] = { ...pending, notificationPending: false, notificationTimedOut: true, redirectUrl };
  await page.getByText('支付成功，应用尚未确认').waitFor();
  assert.equal(await button('返回商品列表').count(), 0);
  await button('返回应用').click();
  await page.waitForURL(redirectUrl);

  api[key] = pending;
  await go('/pay/result?token=tok_notify');
  await page.getByText('支付成功，等待应用确认').waitFor();
  api[key] = { ...pending, notificationPending: false, notificationTimedOut: false, redirectUrl };
  await page.waitForURL(redirectUrl);
});

test('Pay result stops polling on terminal states and settled payments', async t => {
  const { api, page, go, calls } = await fixture(t);
  const result = overrides => ({
    status: 'PENDING', paid: false, redirectUrl: '', returnMode: 'CENTER_RESULT', paidAt: null,
    notificationPending: false, mode: 'CENTER', returnUrl: '', hasReturnUrl: false, ...overrides,
  });
  api['pay/checkout/tok_paid/result'] = result({ status: 'PAID', paid: true, paidAt: '2026-12-19T09:00:00Z' });
  api['pay/checkout/tok_failed/result'] = result({ status: 'FAILED' });
  api['pay/checkout/tok_pending/result'] = result({ status: 'PENDING' });
  await go('/pay/result?token=tok_paid');
  await page.getByText('支付成功', { exact: true }).waitFor();
  await page.waitForTimeout(2400);
  assert.equal(calls.filter(c => c.key === 'pay/checkout/tok_paid/result').length, 1);
  await go('/pay/result?token=tok_failed');
  await page.getByText('支付失败', { exact: true }).waitFor();
  await page.waitForTimeout(2400);
  assert.equal(calls.filter(c => c.key === 'pay/checkout/tok_failed/result').length, 1);
  await go('/pay/result?token=tok_pending');
  await page.getByText('待支付', { exact: true }).waitFor();
  await page.waitForTimeout(2400);
  assert.ok(calls.filter(c => c.key === 'pay/checkout/tok_pending/result').length >= 2);
});

test('Pay result stops polling on missing sessions and blocks unsafe redirects', async t => {
  const { api, page, go, calls } = await fixture(t);
  let missing = 0;
  await page.route('**/api/pay/checkout/tok_missing/result', route => {
    missing += 1;
    return route.fulfill({
      status: 404, contentType: 'application/json',
      body: JSON.stringify({ code: 404, message: 'not found' }),
    });
  });
  await go('/pay/result?token=tok_missing');
  await page.getByText('支付会话无效或已过期', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '返回商品列表' }).count(), 0);
  await page.waitForTimeout(2400);
  assert.equal(missing, 1);
  api['pay/checkout/tok_unsafe/result'] = {
    status: 'PAID', paid: true, redirectUrl: 'javascript:window.__pwned=1', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: false,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await go('/pay/result?token=tok_unsafe');
  await page.getByText('支付跳转地址无效，已阻止跳转。', { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.__pwned), undefined);
  assert.equal(new URL(page.url()).pathname, '/pay/result');
  await page.waitForTimeout(2400);
  assert.equal(calls.filter(c => c.key === 'pay/checkout/tok_unsafe/result').length, 1);
  api['pay/checkout/tok_unsafe/result'].notificationTimedOut = true;
  delete api['pay/checkout/tok_unsafe/result'].mode;
  await go('/pay/result?token=tok_unsafe');
  await page.getByText('支付跳转地址无效，已阻止跳转。', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: /返回应用|返回商品列表/ }).count(), 0);
  assert.equal(await page.evaluate(() => window.__pwned), undefined);
});

test('Checkout requires an explicit redirect, validates protocols and supports cancelled re-pay', async t => {
  const { api, page, go, capture } = await fixture(t);
  const base = {
    orderNo: 'ORD-1', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PAYING', providerId: 7, providerName: 'Online', providers: [], redirectUrl: null, qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  api['pay/checkout/tok_redirect'] = { ...base, orderNo: 'ORD-R', redirectUrl: `${origin}/channel` };
  await go('/pay/checkout?token=tok_redirect');
  await page.getByText('ORD-R', { exact: true }).waitFor();
  await page.getByRole('button', { name: '继续前往支付', exact: true }).waitFor();
  await page.waitForTimeout(300);
  assert.equal(new URL(page.url()).pathname, '/pay/checkout');
  assert.equal(new URL(page.url()).searchParams.get('token'), 'tok_redirect');

  api['pay/checkout/tok_unsafe'] = { ...base, orderNo: 'ORD-U', redirectUrl: 'javascript:window.__pwned=1' };
  await go('/pay/checkout?token=tok_unsafe');
  await page.getByText('ORD-U', { exact: true }).waitFor();
  await page.getByText('支付跳转地址无效，已阻止跳转。', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '继续前往支付', exact: true }).count(), 0);
  assert.equal(await page.evaluate(() => window.__pwned), undefined);
  assert.equal(new URL(page.url()).pathname, '/pay/checkout');

  api['pay/checkout/tok_cancel'] = {
    ...base, orderNo: 'ORD-C', redirectUrl: 'https://pay.example.invalid/session/1',
  };
  api['pay/checkout/tok_cancel/pay'] = {
    status: 'PAYING', redirectUrl: 'https://pay.example.invalid/session/1', qrCode: null, reference: 'ref_1',
  };
  await go('/pay/checkout?token=tok_cancel&cancelled=1');
  await page.getByText('本次支付已取消，可重新选择支付方式继续支付。', { exact: true }).waitFor();
  await page.locator('.pay-summary').getByText('订单已取消', { exact: true }).waitFor();
  const repay = page.getByRole('button', { name: '重新支付', exact: true });
  await repay.waitFor();
  await page.getByRole('button', { name: '继续前往支付', exact: true }).waitFor();
  const attempt = await capture('pay/checkout/tok_cancel/pay', () => repay.click());
  assert.deepEqual(attempt, { providerId: 7 });
  await page.waitForURL(origin + '/pay/checkout?token=tok_cancel');
  await page.getByText('本次支付已取消，可重新选择支付方式继续支付。', { exact: true }).waitFor({ state: 'detached' });
  await page.getByRole('button', { name: '继续前往支付', exact: true }).waitFor();
});

test('Checkout hides product navigation for app-defined orders without a return URL', async t => {
  const { api, page, go } = await fixture(t);
  const base = {
    orderNo: 'ORD-A', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PENDING', providerId: 7, providerName: 'Online', providers: [], redirectUrl: null, qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'APP', returnUrl: '', hasReturnUrl: false,
  };
  api['pay/checkout/tok_app'] = { ...base };
  api['pay/checkout/tok_app/pay'] = {
    status: 'PAYING', redirectUrl: 'https://pay.example.invalid/app', qrCode: null, reference: 'ref_app',
  };
  await go('/pay/checkout?token=tok_app');
  await page.getByText('ORD-A', { exact: true }).waitFor();
  await page.getByRole('button', { name: '继续前往支付', exact: true }).waitFor();
  assert.equal(await page.locator('.pay-page__head').getByRole('button', { name: '返回商品列表', exact: true }).count(), 0);
  assert.equal(await page.locator('a.pay-layout__brand').count(), 0);

  api['pay/checkout/tok_center'] = {
    ...base, orderNo: 'ORD-M', status: 'PAYING', mode: 'CENTER',
    returnUrl: 'https://app.example.invalid/return', hasReturnUrl: true,
    redirectUrl: 'https://pay.example.invalid/center',
  };
  await go('/pay/checkout?token=tok_center');
  await page.getByText('ORD-M', { exact: true }).waitFor();
  assert.equal(await page.locator('.pay-page__head').getByRole('button', { name: '返回商品列表', exact: true }).count(), 1);

  api['pay/checkout/tok_app_result/result'] = {
    status: 'PAID', paid: true, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: false,
    mode: 'APP', returnUrl: '', hasReturnUrl: false,
  };
  await go('/pay/result?token=tok_app_result');
  await page.getByText('支付成功', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '返回商品列表', exact: true }).count(), 0);
  assert.equal(await page.locator('a.pay-layout__brand').count(), 0);
});

test('Checkout hides paying on terminal states while app-defined return URLs keep product navigation hidden', async t => {
  const { api, page, go } = await fixture(t);
  const base = {
    orderNo: 'ORD-1', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PENDING', providerId: 7, providerName: 'Online', providers: [], redirectUrl: null, qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  for (const status of ['FAILED', 'EXPIRED', 'CANCELLED']) {
    const token = `tok_${status.toLowerCase()}`;
    api[`pay/checkout/${token}`] = { ...base, orderNo: `ORD-${status}`, status };
    await go(`/pay/checkout?token=${token}`);
    await page.getByText(`ORD-${status}`, { exact: true }).waitFor();
    await page.getByText('订单已结束，无法继续支付，请重新下单。', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: '立即支付', exact: true }).count(), 0);
    assert.equal(await page.getByRole('button', { name: '重新支付', exact: true }).count(), 0);
  }
  api['pay/checkout/tok_cancel_pay'] = { ...base, orderNo: 'ORD-CP', status: 'PAYING' };
  await go('/pay/checkout?token=tok_cancel_pay&cancelled=1');
  await page.getByText('ORD-CP', { exact: true }).waitFor();
  await page.getByText('本次支付已取消，可重新选择支付方式继续支付。', { exact: true }).waitFor();
  await page.getByRole('button', { name: '重新支付', exact: true }).waitFor();
  assert.equal(await page.getByText('订单已结束，无法继续支付，请重新下单。', { exact: true }).count(), 0);

  api['pay/checkout/tok_app_return'] = {
    ...base, orderNo: 'ORD-AR', status: 'PAYING', mode: 'APP',
    returnUrl: 'https://app.example.invalid/done', hasReturnUrl: true,
    redirectUrl: 'https://pay.example.invalid/app',
  };
  await go('/pay/checkout?token=tok_app_return');
  await page.getByText('ORD-AR', { exact: true }).waitFor();
  await page.getByRole('button', { name: '继续前往支付', exact: true }).waitFor();
  assert.equal(await page.locator('.pay-page__head').getByRole('button', { name: '返回商品列表', exact: true }).count(), 0);
  assert.equal(await page.locator('a.pay-layout__brand').count(), 0);

  const resultFor = overrides => ({
    status: 'PAID', paid: true, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: false,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false, ...overrides,
  });
  api['pay/checkout/tok_app_return/result'] = resultFor({
    mode: 'APP', returnUrl: 'https://app.example.invalid/done', hasReturnUrl: true,
  });
  await go('/pay/result?token=tok_app_return');
  await page.getByText('支付成功', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '返回商品列表', exact: true }).count(), 0);
  assert.equal(await page.locator('a.pay-layout__brand').count(), 0);

  api['pay/checkout/tok_center_result/result'] = resultFor();
  await go('/pay/result?token=tok_center_result');
  await page.getByText('支付成功', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '返回商品列表', exact: true }).count(), 1);
});

test('Public payment pages surface invalid checkout URLs and backend errors', async t => {
  const { api, page, go } = await fixture(t);
  const provider = { id: 7, name: 'shop', displayName: 'Online', channel: 'Stripe' };
  const product = {
    publicId: 'prod_demo', name: 'Monthly', description: 'Monthly plan', amountMinor: 1234,
    currency: 'CNY', defaultReturnMode: 'CENTER_RESULT', providers: [provider],
  };
  api['pay/products'] = [product];
  api['pay/products/prod_demo'] = product;
  api['pay/products/prod_demo/orders'] = {
    orderNo: 'ORD-1', checkoutUrl: '/pay/checkout?token=tok_1', expiresAt: '2026-12-19T09:00:00Z',
  };
  await go('/pay/products');
  await page.getByText('Monthly', { exact: true }).waitFor();
  await page.getByRole('button', { name: '去支付' }).click();
  await page.waitForURL(origin + '/pay/product/prod_demo');
  await page.locator('.n-radio').filter({ hasText: 'Online' }).click();
  await page.getByRole('button', { name: '立即支付', exact: true }).click();
  await page.locator('.pay-alert').getByText('支付链接无效或缺失，请联系商户或稍后重试。', { exact: true }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/pay/product/prod_demo');

  api['pay/products/prod_demo/orders'] = { orderNo: 'ORD-2', checkoutUrl: '', expiresAt: '2026-12-19T09:00:00Z' };
  await page.getByRole('button', { name: '立即支付', exact: true }).click();
  await page.locator('.pay-alert').getByText('支付链接无效或缺失，请联系商户或稍后重试。', { exact: true }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/pay/product/prod_demo');

  let failOrder = true;
  await page.route('**/api/pay/products/prod_demo/orders', route => {
    if (!failOrder) return route.fallback();
    return route.fulfill({
      status: 503, contentType: 'application/json',
      body: JSON.stringify({ code: 503, message: 'fixture order failure' }),
    });
  });
  await page.getByRole('button', { name: '立即支付', exact: true }).click();
  await page.locator('.pay-alert').getByText('fixture order failure', { exact: true }).waitFor();
  assert.equal(new URL(page.url()).pathname, '/pay/product/prod_demo');

  let failProducts = true;
  await page.route('**/api/pay/products', route => {
    if (!failProducts) return route.fallback();
    return route.fulfill({
      status: 503, contentType: 'application/json',
      body: JSON.stringify({ code: 503, message: 'fixture catalog failure' }),
    });
  });
  await go('/pay/products');
  await page.getByText('支付服务暂不可用', { exact: true }).waitFor();
  await page.locator('.n-result').getByText('fixture catalog failure', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '重试', exact: true }).count(), 1);
  failProducts = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.getByText('Monthly', { exact: true }).waitFor();

  let failDetail = true;
  await page.route('**/api/pay/products/prod_demo', route => {
    if (!failDetail) return route.fallback();
    return route.fulfill({
      status: 503, contentType: 'application/json',
      body: JSON.stringify({ code: 503, message: 'fixture detail failure' }),
    });
  });
  await go('/pay/product/prod_demo');
  await page.locator('.n-result').getByText('fixture detail failure', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '重试', exact: true }).count(), 1);
  failDetail = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.getByText('Monthly', { exact: true }).waitFor();
  await page.locator('.n-radio').filter({ hasText: 'Online' }).click();
  failOrder = false;
  api['pay/products/prod_demo/orders'] = {
    orderNo: 'ORD-3', checkoutUrl: `${origin}/pay/checkout?token=tok_3`, expiresAt: '2026-12-19T09:00:00Z',
  };
  api['pay/checkout/tok_3'] = {
    orderNo: 'ORD-3', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PAYING', providerId: 7, providerName: 'Online', providers: [],
    redirectUrl: 'https://pay.example.invalid/session/3', qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await page.getByRole('button', { name: '立即支付', exact: true }).click();
  await page.waitForURL(origin + '/pay/checkout?token=tok_3');
  await page.getByText('ORD-3', { exact: true }).waitFor();
});

test('Checkout and result pages show errors with retry when requests and polling fail', async t => {
  const { api, page, go } = await fixture(t);
  const base = {
    orderNo: 'ORD-1', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PENDING', providerId: 7, providerName: 'Online', providers: [], redirectUrl: null, qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  let failLoad = true;
  await page.route('**/api/pay/checkout/tok_load', route => {
    if (!failLoad) return route.fallback();
    return route.fulfill({
      status: 503, contentType: 'application/json',
      body: JSON.stringify({ code: 503, message: 'fixture checkout failure' }),
    });
  });
  api['pay/checkout/tok_load'] = {
    ...base, orderNo: 'ORD-LOAD', status: 'PAYING', redirectUrl: 'https://pay.example.invalid/load',
  };
  await go('/pay/checkout?token=tok_load');
  assert.equal(await page.getByRole('button', { name: '返回商品列表' }).count(), 0);
  await page.getByText('支付会话无效或已过期', { exact: true }).waitFor();
  await page.locator('.n-result').getByText('fixture checkout failure', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '重试', exact: true }).count(), 1);
  failLoad = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.getByText('ORD-LOAD', { exact: true }).waitFor();

  api['pay/checkout/tok_payfail'] = { ...base, orderNo: 'ORD-PF', status: 'PENDING' };
  await page.route('**/api/pay/checkout/tok_payfail/pay', route => route.fulfill({
    status: 503, contentType: 'application/json',
    body: JSON.stringify({ code: 503, message: 'fixture pay failure' }),
  }));
  await go('/pay/checkout?token=tok_payfail');
  await page.getByText('ORD-PF', { exact: true }).waitFor();
  await page.locator('.pay-alert').getByText('fixture pay failure', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '重试', exact: true }).count(), 1);

  let gone = true;
  let pollHits = 0;
  api['pay/checkout/tok_poll'] = {
    ...base, orderNo: 'ORD-POLL', status: 'PAYING', qrCode: 'https://qr.example.invalid/poll',
  };
  api['pay/checkout/tok_poll/result'] = {
    status: 'PAID', paid: true, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: false,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await page.route('**/api/pay/checkout/tok_poll/result', route => {
    pollHits += 1;
    if (gone) {
      return route.fulfill({
        status: 410, contentType: 'application/json',
        body: JSON.stringify({ code: 410, message: 'fixture session gone' }),
      });
    }
    return route.fallback();
  });
  await go('/pay/checkout?token=tok_poll');
  await page.getByText('ORD-POLL', { exact: true }).waitFor();
  await page.locator('.pay-alert').getByText('fixture session gone', { exact: true }).waitFor();
  const stoppedAt = pollHits;
  await page.waitForTimeout(2400);
  assert.equal(pollHits, stoppedAt);
  gone = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.waitForURL(origin + '/pay/result?token=tok_poll', { timeout: 9000 });
  await page.getByText('支付成功', { exact: true }).waitFor();

  let resultFail = true;
  let resultHits = 0;
  api['pay/checkout/tok_result/result'] = {
    status: 'PENDING', paid: false, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: null, notificationPending: false, mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  await page.route('**/api/pay/checkout/tok_result/result', route => {
    resultHits += 1;
    if (resultFail && resultHits >= 2) {
      return route.fulfill({
        status: 503, contentType: 'application/json',
        body: JSON.stringify({ code: 503, message: 'fixture result failure' }),
      });
    }
    return route.fallback();
  });
  await go('/pay/result?token=tok_result');
  await page.getByText('待支付', { exact: true }).waitFor();
  await page.locator('.pay-alert').getByText('fixture result failure', { exact: true }).waitFor();
  const resultStopped = resultHits;
  await page.waitForTimeout(2400);
  assert.equal(resultHits, resultStopped);
  api['pay/checkout/tok_result/result'] = {
    status: 'PAID', paid: true, redirectUrl: '', returnMode: 'CENTER_RESULT',
    paidAt: '2026-12-19T09:00:00Z', notificationPending: false,
    mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  resultFail = false;
  await page.getByRole('button', { name: '重试', exact: true }).click();
  await page.getByText('支付成功', { exact: true }).waitFor();

  let goneHits = 0;
  await page.route('**/api/pay/checkout/tok_gone/result', route => {
    goneHits += 1;
    return route.fulfill({
      status: 410, contentType: 'application/json',
      body: JSON.stringify({ code: 410, message: 'fixture result gone' }),
    });
  });
  await go('/pay/result?token=tok_gone');
  await page.getByText('支付会话无效或已过期', { exact: true }).waitFor();
  await page.locator('.n-result').getByText('fixture result gone', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: '重试', exact: true }).count(), 1);
  await page.waitForTimeout(2400);
  assert.equal(goneHits, 1);
});

test('Offline payment keeps readable provider names in checkout and application editing', async t => {
  const { api, page, login, go, app } = await fixture(t);
  const base = {
    orderNo: 'ORD-1', subject: 'Monthly', description: 'Monthly plan', amountMinor: 1234, currency: 'CNY',
    status: 'PAYING', providerId: 7, providerName: '', providers: [],
    redirectUrl: 'https://pay.example.invalid/session', qrCode: null,
    returnMode: 'CENTER_RESULT', state: '', mode: 'CENTER', returnUrl: '', hasReturnUrl: false,
  };
  api['pay/checkout/tok_noname'] = { ...base, orderNo: 'ORD-N' };
  await go('/pay/checkout?token=tok_noname');
  await page.getByText('ORD-N', { exact: true }).waitFor();
  const providerRow = page.locator('.pay-summary__row').filter({ hasText: '支付方式' });
  await providerRow.waitFor();
  assert.match(await providerRow.innerText(), /支付方式\s+支付方式/);

  api['pay/checkout/tok_blank_provider'] = {
    ...base, orderNo: 'ORD-PB', providerId: null, providerName: null,
    providers: [{ id: 8, name: '', displayName: '', channel: 'Stripe' }], redirectUrl: null,
  };
  await go('/pay/checkout?token=tok_blank_provider');
  await page.getByText('ORD-PB', { exact: true }).waitFor();
  await page.locator('.pay-provider__name').filter({ hasText: 'Stripe' }).waitFor();

  api['user/info'].paymentEnabled = true;
  api['system/features'] = [{ ...payment, online: false, ready: false }];
  api['application/options'].providers = [
    { id: 7, name: 'shop-offline', displayName: 'Offline Shop', type: 'Payment', subType: 'Stripe', boundApplicationId: 1 },
    { id: 4, name: 'captcha', type: 'Captcha', subType: 'HCaptcha' },
  ];
  app.providerItems = [{ providerId: 7, type: 'Payment', rule: [] }];
  app.providers = [{ id: 7, name: 'shop-offline', displayName: 'Offline Shop', type: 'Payment', subType: 'Stripe' }];
  await login('/workspace');
  await go('/auth-safe/edit-application/1');
  await page.getByText('提供商与表单', { exact: true }).click();
  const providerSelect = page.locator('.n-dynamic-input:visible').last().locator('.n-select').first();
  await providerSelect.getByText('shop-offline', { exact: false }).waitFor();
  assert.doesNotMatch(await providerSelect.innerText(), /^\s*7\s*$/);
  await page.getByText('支付中心当前不可用，已绑定的支付提供商仅作只读展示，请刷新页面或稍后重试。', { exact: true }).waitFor();

  api['application/options'].providers = [{ id: 4, name: 'captcha', type: 'Captcha', subType: 'HCaptcha' }];
  app.providers = [];
  await go('/auth-safe/edit-application/1');
  await page.getByText('提供商与表单', { exact: true }).click();
  const fallbackSelect = page.locator('.n-dynamic-input:visible').last().locator('.n-select').first();
  await fallbackSelect.getByText('支付方式 #7（支付服务不可用，请刷新后重试）', { exact: true }).waitFor();
  await page.getByText('支付中心当前不可用，已绑定的支付提供商仅作只读展示，请刷新页面或稍后重试。', { exact: true }).waitFor();
});

test('Public payment requests omit the admin Authorization header', async t => {
  const { api, page, login, go, calls } = await fixture(t);
  await login('/workspace');
  assert.ok(calls.some(c => !c.key.startsWith('pay/') && c.headers.authorization === 'fixture'));
  api['pay/products'] = [];
  await go('/pay/products');
  await page.getByText('暂无可购买商品', { exact: true }).waitFor();
  const publicCalls = calls.filter(c => c.key.startsWith('pay/'));
  assert.ok(publicCalls.length > 0);
  for (const call of publicCalls) {
    assert.equal(call.headers.authorization, undefined, `${call.method} ${call.key}`);
  }
});

test('Organization admins manage physical subgroups inside their own organization', async t => {
  const { api, login, page } = await fixture(t);
  organization(api);
  await login('/management/group');
  const rows = page.locator('tbody tr');
  await rows.first().waitFor();
  assert.match(await rows.nth(0).innerText(), /team/);
  assert.equal(await rows.nth(0).getByRole('button', { name: '编辑', exact: true }).count(), 0);
  assert.equal(await rows.nth(0).getByRole('button', { name: '增加下属', exact: true }).count(), 1);
  await page.getByRole('button', { name: '展开 team 的子群组', exact: true }).click();
  await rows.nth(1).waitFor();
  assert.equal(await rows.nth(1).getByRole('button', { name: '编辑', exact: true }).count(), 1);
  assert.equal(await rows.nth(1).getByRole('button', { name: '增加下属', exact: true }).count(), 1);
  await rows.nth(1).getByRole('button', { name: '增加下属', exact: true }).click();
  await page.waitForURL(origin + '/management/add-group?parentId=8');
});

test('Organization admins manage virtual groups across subgroups without changing users or roles', async t => {
  const { api, login, page, calls, button, capture } = await fixture(t);
  organization(api);
  api['group/getgrouptree'][0].children.push({ id: 9, parentId: 7, name: 'finance' });
  const members = [
    { id: '001', name: 'Alice', groupName: 'ops' },
    { id: '002', name: 'Bob', groupName: 'finance' },
  ];
  const row = { id: 17, name: 'Review', rootGroupId: 7, rootGroupName: 'team', virtualParentChain: 'team/Review' };
  api['virtualgroup/list'] = { items: [row], total: 1 };
  api['virtualgroup/candidates'] = url => [members[url.searchParams.get('search') === 'Bob' ? 1 : 0]];
  api.virtualgroup = { ...row, members, allowBulkSshKeys: true };
  await login('/management/group');
  await button('展开 team 的子群组').click();
  await page.locator('.app-table').getByText('team/Review', { exact: true }).waitFor();
  assert.deepEqual(await page.locator('tbody .group-name .n-tag').allTextContents(), ['普通', '普通', '普通', '虚拟']);
  assert.equal(await button('添加群组').count(), 0);
  assert.equal(await button('刷新群组链').count(), 0);
  const virtualRow = page.locator('tbody tr').filter({ hasText: '虚拟' });
  assert.equal(await virtualRow.count(), 1);
  assert.equal(await virtualRow.getByRole('button', { name: '增加下属' }).count(), 0);
  assert.equal(calls.find(c => c.key === 'virtualgroup/list').url.searchParams.get('rootGroupId'), '7');
  await button('添加虚拟群组').click();
  const modal = page.locator('.n-modal');
  const name = modal.locator('.n-input input');
  const picker = modal.locator('.n-select').last();
  const bulk = modal.getByRole('switch', { name: '批量读取 SSH 公钥' });
  await modal.getByText('team', { exact: true }).waitFor();
  assert.equal(await bulk.getAttribute('aria-checked'), 'false');
  await button('保存').click();
  await page.locator('.n-message').getByText('请输入虚拟群组名称').waitFor();
  await name.fill('  Project  ');
  await picker.click();
  await page.locator('.n-base-select-option').filter({ hasText: 'Alice (001) · ops' }).click();
  await picker.locator('input').fill('Bob');
  await page.locator('.n-base-select-option').filter({ hasText: 'Bob (002) · finance' }).click();
  await picker.getByText('Alice (001) · ops', { exact: true }).waitFor();
  await name.click();
  await bulk.click();
  const created = await capture('virtualgroup', () => button('保存').click());
  assert.deepEqual(created, { id: 0, name: 'Project', rootGroupId: 7, memberIds: ['001', '002'], allowBulkSshKeys: true });
  await modal.waitFor({ state: 'hidden' });
  await virtualRow.getByRole('button', { name: '编辑' }).click();
  // Bob isn't in the first page of candidates; the saved label must still be available.
  await picker.getByText('Bob (002) · finance', { exact: true }).waitFor();
  assert.equal(await bulk.getAttribute('aria-checked'), 'true');
  await bulk.click();
  await picker.locator('.n-tag').filter({ hasText: 'Alice' }).locator('.n-tag__close').click();
  await name.fill('Renamed');
  api['virtualgroup/list'] = { items: [{ ...row, name: 'Renamed', virtualParentChain: 'team/Renamed' }], total: 1 };
  const edited = await capture('virtualgroup', () => button('保存').click());
  assert.deepEqual(edited, { id: 17, name: 'Renamed', rootGroupId: 7, memberIds: ['002'], allowBulkSshKeys: false });
  await modal.waitFor({ state: 'hidden' });
  await page.locator('tbody').getByText('team/Renamed', { exact: true }).waitFor();
  api['virtualgroup/list'] = { items: [], total: 0 };
  await virtualRow.getByRole('button', { name: '删除' }).click();
  await Promise.all([
    page.waitForResponse(r => r.request().method() === 'DELETE' && new URL(r.url()).pathname === '/api/virtualGroup'),
    button('确认').click(),
  ]);
  await page.locator('tbody').getByText('team/Renamed', { exact: true }).waitFor({ state: 'hidden' });
  assert.equal(calls.filter(c => c.key === 'virtualgroup/list').length, 4);
  const actions = calls.filter(c => c.key === 'virtualgroup');
  assert.deepEqual(actions.map(c => c.method), ['POST', 'GET', 'PUT', 'DELETE']);
  assert.equal(actions[1].url.searchParams.get('id'), '17');
  assert.equal(actions[3].url.searchParams.get('id'), '17');
  assert.ok(calls.filter(c => c.key === 'virtualgroup/candidates').every(c => c.url.searchParams.get('rootGroupId') === '7'));
  assert.ok(!calls.some(c => ['group', 'user', 'user/list'].includes(c.key)));
});

test('Platform admins can switch organizations only on creation, clearing earlier member choices', async t => {
  const { api, login, page, button, capture } = await fixture(t);
  api['group/getgrouptree'].push({ id: 7, parentId: 0, name: 'team' });
  const row = { id: 17, name: 'Review', rootGroupId: 7, rootGroupName: 'team', virtualParentChain: 'team/Review' };
  api['virtualgroup/list'] = { items: [row], total: 1 };
  api.virtualgroup = { ...row, members: [] };
  api['virtualgroup/candidates'] = url => url.searchParams.get('rootGroupId') === '1'
    ? [{ id: 'first', name: 'First', groupName: 'child' }] : [{ id: 'next', name: 'Next', groupName: 'team' }];
  await login('/management/group');
  await button('展开 team 的子群组').click();
  const virtual = page.getByRole('row').filter({ hasText: 'Review' });
  await virtual.getByText('虚拟', { exact: true }).waitFor();
  assert.equal(await virtual.getByText('增加下属', { exact: true }).count(), 0);
  await virtual.getByRole('button', { name: '编辑' }).click();
  const modal = page.locator('.n-modal');
  const root = modal.locator('.n-select').first();
  await root.locator('.n-base-selection--disabled').getByText('team', { exact: true }).waitFor();
  await button('取消').click();
  await modal.waitFor({ state: 'hidden' });
  await button('添加虚拟群组').click();
  await modal.locator('.n-input input').fill('New');
  const choose = async (index, text) => {
    await modal.locator('.n-select').nth(index).click();
    await page.locator('.n-base-select-option:visible').filter({ hasText: text }).click();
  };
  await choose(0, 'built-in');
  await choose(1, 'First');
  await modal.getByRole('switch', { name: '批量读取 SSH 公钥' }).click();
  await choose(0, 'team');
  await choose(1, 'Next');
  await modal.locator('.n-input input').click();
  const body = await capture('virtualgroup', () => button('保存').click());
  assert.deepEqual(body.memberIds, ['next']);
  assert.equal(body.rootGroupId, 7);
  assert.equal(body.allowBulkSshKeys, false);
});

test('Organization audits are read-only; admins can still revoke their own sessions in account settings', async t => {
  const { api, login, page, go, button, capture, calls } = await fixture(t);
  organization(api);
  const row = { id: 'audit-row', userId: 'member', loginIp: '192.0.2.7', loginType: 'login', loginMethod: 'Password' };
  api['auditlogging/getusersessionlist'] = { items: [row], total: 1 };
  await login('/workspace');
  await button('审计日志').click();
  await page.waitForURL(origin + '/auditing-logging/logging');
  const table = page.locator('.app-table');
  await table.getByText('member', { exact: true }).waitFor();
  assert.match(await table.innerText(), /192\.0\.2\.7/);
  assert.equal(await table.getByText('Id', { exact: true }).count(), 0);
  assert.equal(await button('撤销').count(), 0);
  // Even an unexpected server field must not enable a privileged column or action.
  Object.assign(row, { userId: 'refreshed', sessionId: 'sensitive', loginToken: 'sensitive' });
  await button('刷新当前页').click();
  await table.getByText('refreshed', { exact: true }).waitFor();
  assert.doesNotMatch(await table.innerText(), /操作|撤销|audit-row|sensitive/);
  const [file] = await Promise.all([page.waitForEvent('download'), button('导出当前页 CSV').click()]);
  assert.doesNotMatch(await readFile(await file.path(), 'utf8'), /audit-row|sensitive/);
  assert.ok(!calls.some(c => c.key === 'auth/revoketoken'));
  await go('/account/editAccount/SessionManagement');
  api['auth/revoketoken'] = {};
  await button('撤销').click();
  const body = await capture('auth/revoketoken', () => button('确认').click());
  assert.equal(body.sessionId, api['auditlogging/getmysessionlist'][0].sessionId);
});

test('Operation logs show business outcomes, filter by account, and export only known columns', async t => {
  const { api, login, page, calls, button } = await fixture(t);
  organization(api);
  const key = 'auditlogging/getoperationloglist';
  const row = { id: '1', occurredAt: '2026-12-29T01:02:03Z', userId: 'member', operation: 'User.Delete',
    targetId: 'target-account', method: 'DELETE', ipAddress: '192.0.2.8', outcome: 'failure', statusCode: 200,
    traceId: 'trace-1', loginToken: 'not-exported' };
  api[key] = url => url.searchParams.get('userId') === 'member' ? { items: [row], total: 1 } : {
    items: [row, { ...row, id: '2', operation: 'Auth.Login', outcome: 'mfaRequired', targetId: null, userId: 'other' }], total: 2,
  };
  await login('/workspace');
  const sidebar = page.locator('.app-sidebar');
  await sidebar.getByText('审计日志', { exact: true }).click();
  await sidebar.getByText('操作日志', { exact: true }).click();
  const table = page.locator('.app-table');
  await table.getByText('待二次验证', { exact: true }).waitFor();
  await table.getByText('删除用户', { exact: true }).waitFor();
  await table.getByText('失败', { exact: true }).waitFor();
  await page.getByPlaceholder('按账号 ID 精确查询').fill('member');
  await page.getByPlaceholder('按账号 ID 精确查询').press('Enter');
  await table.getByText('other', { exact: true }).waitFor({ state: 'detached' });
  const params = calls.filter(c => c.key === key).at(-1).url.searchParams;
  assert.equal(params.get('userId'), 'member');
  assert.equal(params.get('page'), '1');
  const [file] = await Promise.all([page.waitForEvent('download'), button('导出当前页 CSV').click()]);
  const csv = await readFile(await file.path(), 'utf8');
  assert.match(csv, /target-account/);
  assert.doesNotMatch(csv, /not-exported|other/);
});

test('Platform admins can revoke another user’s session from the audit table', async t => {
  const { api, login, page, button, capture } = await fixture(t);
  const row = { userId: 'member', sessionId: 'platform-target', loginIp: '192.0.2.7' };
  api['auditlogging/getusersessionlist'] = { items: [row], total: 1 };
  api['auth/revoketoken'] = {};
  await login('/auditing-logging/logging');
  await page.locator('.app-table').getByText(row.sessionId, { exact: true }).waitFor();
  await button('撤销').click();
  const body = await capture('auth/revoketoken', () => button('确认').click());
  assert.equal(body.sessionId, row.sessionId);
});

test('Organization user forms default to the real root and save only personal business roles', async t => {
  const { api, login, page, go, button, capture, calls } = await fixture(t);
  organization(api);
  api['group/getgrouptree'].push({ id: 9, parentId: 0, name: 'other-organization' });
  api.user = { id: 'member', name: 'Member', groupId: 8, roles: ['admin', ' platform-ADMIN ', 'personal'] };
  await login('/management/add-user');
  const picker = page.locator('.n-tree-select');
  await picker.getByText('team', { exact: true }).waitFor();
  await picker.click();
  assert.doesNotMatch(await page.locator('.n-tree-select-menu').innerText(), /root|other-organization/);
  await go('/management/edit-user/member');
  await picker.getByText('ops', { exact: true }).waitFor();
  const inherited = page.locator('.n-form-item').filter({ hasText: '继承角色' });
  assert.deepEqual(await inherited.locator('.n-tag__content').allTextContents(), ['reports', 'audit']);
  await page.getByText(/仅直属顶级群组/).waitFor();
  await page.locator('.n-form .n-switch').first().click();
  const body = await capture('user', () => button('提交').click());
  assert.equal(body.groupId, 8);
  assert.equal(body.isAdmin, true);
  assert.deepEqual(body.roles, ['personal']);
  await page.waitForURL(origin + '/management/user');
  api.user.groupId = null;
  await go('/management/edit-user/member');
  await button('提交').click();
  await page.getByText('请选择本组织内的群组').waitFor();
  assert.equal(calls.filter(c => c.method === 'PUT').length, 1);
});

test('Organization application forms use safe options and require at least one local group', async t => {
  const { api, login, page, go, button, capture, calls } = await fixture(t);
  organization(api);
  await login('/auth-safe/application');
  await button('添加应用').click();
  const picker = page.locator('.n-tree-select');
  await picker.getByText('team', { exact: true }).waitFor();
  await page.locator('.n-form input:visible').first().fill('Demo');
  await picker.click();
  const menu = page.locator('.n-tree-select-menu');
  await menu.getByText('team', { exact: true }).click();
  await button('提交').click();
  await page.getByText(/请至少选择一个群组/).waitFor();
  assert.ok(!calls.some(c => c.key === 'application' && c.method === 'POST'));
  await picker.click();
  await menu.getByText('ops', { exact: true }).click();
  await page.getByText(/仅选择子群组不会授予登录权限/).waitFor();
  const body = await capture('application', () => button('提交').click());
  assert.deepEqual(body.groupIds, [8]);
  assert.deepEqual(body.groupRoleRules, []);
  assert.equal(body.certId, 1);
  await page.waitForURL(origin + '/auth-safe/application');
  api.application.groupIds = [7, 99]; // stale detail includes a group no longer in this organization
  api.application.groupRoleRules = [{ groupId: 99, roles: ['foreign-role'] }];
  api['group/getgrouptree'].push({ id: 99, name: 'other-organization', parentId: 0 });
  await go('/auth-safe/edit-application/1');
  await picker.getByText('team', { exact: true }).waitFor();
  assert.doesNotMatch(await page.locator('.n-form').innerText(), /other-organization|foreign-role/);
  await button('提交').click();
  await page.getByText(/请至少选择一个群组/).waitFor();
  assert.ok(!calls.some(c => c.key === 'application' && c.method === 'PUT'));
  assert.equal(calls.filter(c => c.key === 'application/options').length, 2);
  assert.ok(!calls.some(c => /^(cert|provider)\//.test(c.key)));
});

test('Virtual-only application access uses the root login link and stays separate from group rules', async t => {
  const { api, app, login, page, go, button, capture } = await fixture(t);
  organization(api);
  api['application/options'].virtualGroups = [
    { id: 17, name: 'Review', rootGroupId: 7, rootGroupName: 'team' },
    { id: 18, name: 'VIP', rootGroupId: 7, rootGroupName: 'team' },
    { id: 19, name: 'Other', rootGroupId: 99, rootGroupName: 'foreign' },
  ];
  await login('/auth-safe/add-application');
  await page.locator('.n-form input:visible').first().fill('Scoped');
  const picker = page.locator('.n-form-item').filter({ hasText: '可用虚拟群组' }).locator('.n-select');
  await picker.click();
  const choices = page.locator('.n-base-select-option:visible');
  await choices.filter({ hasText: 'team / Review' }).click();
  assert.equal(await choices.filter({ hasText: 'foreign' }).count(), 0);
  await choices.filter({ hasText: 'team / VIP' }).click();
  await page.keyboard.press('Escape');
  await page.getByText('认证链接', { exact: true }).click();
  await page.locator('.n-form-item').filter({ hasText: '登录群组' }).locator('.n-select').getByText('team', { exact: true }).waitFor();
  assert.equal(await page.locator('.n-form-item').filter({ hasText: 'OAuth 登录链接' }).locator('input').inputValue(), `${origin}/auth/login/team`);
  const created = await capture('application', () => button('提交').click());
  assert.deepEqual(created.groupIds, []);
  assert.deepEqual(created.groupRoleRules, []);
  assert.deepEqual(created.virtualGroupIds, [17, 18]);
  await page.waitForURL(origin + '/auth-safe/application');
  app.virtualGroupIds = [17];
  app.groupRoleRules = [{ groupId: 7, roles: ['reports'] }];
  await go('/auth-safe/edit-application/1');
  await picker.getByText('team / Review', { exact: true }).waitFor();
  const mixed = await capture('application', () => button('提交').click());
  assert.deepEqual(mixed.virtualGroupIds, [17]);
  assert.deepEqual(mixed.groupRoleRules, app.groupRoleRules);
  await page.getByText('保存成功', { exact: true }).waitFor();
  await picker.locator('.n-tag__close').click();
  const cleared = await capture('application', () => button('提交').click());
  assert.deepEqual(cleared.virtualGroupIds, []);
  assert.deepEqual(cleared.groupIds, [7]);
  assert.deepEqual(cleared.groupRoleRules, app.groupRoleRules);
});

test('Application creation lists each group’s own member roles and inherited defaults separately', async t => {
  const { api, login, page, button, capture, calls } = await fixture(t);
  organization(api);
  api['group/getgrouptree'][0].children.push({ id: 9, parentId: 7, name: 'finance', defaultRoles: ['payroll'] });
  api['application/options'].groupMemberRoles = { 7: ['team-only', 'reports'], 8: ['Personal'], 9: ['finance-only'] };
  await login('/auth-safe/add-application');
  await page.locator('.n-form input:visible').first().fill('Scoped');
  const team = page.getByRole('group', { name: 'team', exact: true });
  const ops = page.getByRole('group', { name: 'team / ops', exact: true });
  await team.getByText('不限角色').waitFor();
  await page.locator('.n-tree-select').click();
  await page.locator('.n-tree-select-menu').getByText('ops', { exact: true }).click();
  await page.keyboard.press('Escape');
  const choices = async group => (await group.getByRole('checkbox').allTextContents()).map(label => label.trim());
  assert.deepEqual(await choices(team), ['reports', 'team-only', 'admin', 'user']);
  assert.deepEqual(await choices(ops), ['reports', 'audit', 'Personal', 'user']);
  await team.getByRole('checkbox', { name: 'admin' }).click();
  await ops.getByText('继承「team」的规则').waitFor();
  await ops.getByRole('checkbox', { name: 'audit' }).click();
  await ops.getByRole('checkbox', { name: 'Personal' }).click();
  const body = await capture('application', () => button('提交').click());
  assert.deepEqual(body.groupIds, [7, 8]);
  assert.deepEqual(body.groupRoleRules, [
    { groupId: 7, roles: ['admin'] }, { groupId: 8, roles: ['audit', 'Personal'] },
  ]);
  assert.ok(!calls.some(c => c.key === 'user/list'));
});

test('Application role filters reset to the last save, drop deselected groups and clear explicitly', async t => {
  const { app, login, page, button, capture } = await fixture(t);
  app.groupIds = [1, 2];
  app.groupRoleRules = [{ groupId: 1, roles: ['user'] }, { groupId: 2, roles: ['Editor'] }];
  await login('/auth-safe/edit-application/1');
  const root = page.getByRole('group', { name: 'built-in', exact: true });
  const child = page.getByRole('group', { name: 'built-in / child', exact: true });
  await root.getByRole('checkbox', { name: 'user', checked: true }).waitFor();
  await child.getByRole('checkbox', { name: 'Editor', checked: true }).waitFor();
  await child.getByRole('switch').click();
  await child.getByText('继承「built-in」的规则').waitFor();
  await button('重置').click();
  await child.getByRole('checkbox', { name: 'Editor', checked: true }).waitFor();
  await page.locator('.n-tree-select').click();
  await page.locator('.n-tree-select-menu').getByText('child', { exact: true }).click();
  await page.keyboard.press('Escape');
  await child.waitFor({ state: 'hidden' });
  const saved = await capture('application', () => button('提交').click());
  assert.deepEqual(saved.groupIds, [1]);
  assert.deepEqual(saved.groupRoleRules, [app.groupRoleRules[0]]);
  await page.getByText('保存成功', { exact: true }).waitFor();
  await root.getByRole('switch').click();
  await button('重置').click();
  await root.getByRole('checkbox', { name: 'user', checked: true }).waitFor();
  assert.equal(await child.count(), 0);
  await root.getByRole('switch').click();
  const cleared = await capture('application', () => button('提交').click());
  assert.deepEqual(cleared.groupRoleRules, []);
});

test('Same-named roles in different groups are independent; clearing the last check denies that group', async t => {
  const { app, api, login, page, button, capture } = await fixture(t);
  app.groupIds = [1, 3];
  api['group/getgrouptree'].push({ id: 3, name: 'other', parentId: 0 });
  api['application/options'].groupMemberRoles = { 1: ['editor'], 3: ['editor', 'auditor'] };
  await login('/auth-safe/edit-application/1');
  const row = page.getByRole('group', { name: 'built-in', exact: true });
  const other = page.getByRole('group', { name: 'other', exact: true });
  await row.getByText('不限角色').waitFor();
  await row.getByRole('checkbox', { name: 'editor' }).click();
  await other.getByRole('checkbox', { name: 'editor', checked: false }).waitFor();
  await other.getByRole('checkbox', { name: 'auditor' }).click();
  const saved = await capture('application', () => button('提交').click());
  assert.deepEqual(saved.groupRoleRules, [{ groupId: 1, roles: ['editor'] }, { groupId: 3, roles: ['auditor'] }]);
  await page.getByText('保存成功', { exact: true }).waitFor();
  await other.getByRole('checkbox', { name: 'auditor' }).click();
  await other.getByText('未勾选角色，禁止登录').waitFor();
  await row.getByRole('checkbox', { name: 'editor', checked: true }).waitFor();
  const blocked = await capture('application', () => button('提交').click());
  assert.deepEqual(blocked.groupRoleRules, [{ groupId: 1, roles: ['editor'] }, { groupId: 3, roles: [] }]);
});

test('Non-root users cannot gain management access via profile flags or business roles', async t => {
  const { api, login, page, go, calls } = await fixture(t);
  api['user/info'].roles = ['user'];
  Object.assign(api['user/myinfo'], { groupId: 2, isAdmin: true, personalRoles: ['personal'], roles: ['admin', 'personal', 'reports'] });
  const [root] = api['group/getgrouptree'];
  root.defaultRoles = ['reports', 'user'];
  root.children[0].parentChain = 'stale/child';
  api['group/getgrouptree'].push({ id: 3, name: 'child', defaultRoles: ['other-organization'] });
  await login('/account/editAccount/BasicInfo');
  assert.equal(await page.locator('.n-form .n-switch').getAttribute('aria-checked'), 'false');
  assert.deepEqual(await page.locator('.n-form .n-tag__content').allTextContents(), ['personal', 'reports']);
  await go('/workspace');
  assert.doesNotMatch(await page.locator('.wk__links').innerText(), /用户列表|应用列表|审计日志/);
  for (const path of ['/management/user', '/management/group', '/auth-safe/add-application', '/auditing-logging/logging', '/auditing-logging/operations']) {
    await go(path);
    assert.equal(new URL(page.url()).pathname, '/403');
  }
  api['user/info'].roles = ['admin']; // without a valid scope, fail closed
  await go('/management/user');
  assert.equal(new URL(page.url()).pathname, '/403');
  assert.ok(!calls.some(c => ['user/list', 'application/options', 'auditlogging/getusersessionlist', 'auditlogging/getoperationloglist'].includes(c.key)));
});

test('Platform admins cannot enter reserved names as personal or default business roles', async t => {
  const { login, page, go, button, calls } = await fixture(t);
  for (const [open, path, name] of [[login, '/management/add-group', ' Platform-ADMIN '], [go, '/management/add-user', 'AdMiN']]) {
    await open(path);
    await page.locator('.n-form-item').filter({ hasText: '业务角色不授予' }).locator('.n-select').click();
    await page.keyboard.type(name);
    await page.keyboard.press('Enter');
    await page.keyboard.press('Escape');
    await button('提交').click();
    await page.getByText(/角色名不能为空/).waitFor();
  }
  assert.ok(!calls.some(c => ['user', 'group'].includes(c.key)));
});

test('Passkey device selection restores the original page, including query and hash', async t => {
  const { login, calls, go, page } = await fixture(t);
  await login('/management/user?tab=directory#list');
  assert.equal(calls.find(c => c.key === 'fido2/getassertionoptions').url.search, '');
  assert.ok(calls.find(c => c.key === 'auth/login').body.name);
  await go('/auth/login/department');
  assert.equal(new URL(page.url()).pathname, '/auth/login/department');
  assert.equal(calls.findLast(c => c.key === 'group/getgroupwithapplication').url.searchParams.get('groupName'), 'department');
});

test('The root URL serves the login page directly and still redirects signed-in users home', async t => {
  const { go, page, usePasskey } = await fixture(t);
  await go('/');
  await page.locator('.login__tabs').waitFor();
  assert.equal(new URL(page.url()).pathname, '/');

  await usePasskey();
  await page.waitForURL(origin + '/workspace', { waitUntil: 'networkidle' });

  await go('/');
  await page.waitForURL(origin + '/workspace', { waitUntil: 'networkidle' });
});

test('Menu sign-out after a reload returns a subgroup member to the original organization', async t => {
  const { api, calls, go, page, usePasskey } = await fixture(t);
  api['auth/logout'] = {};
  Object.assign(api['user/info'], { roles: ['user'], groupId: 2 });
  api['user/myinfo'].groupId = 2;
  await go('/auth/login/ai-school?redirect=%2Fworkspace');
  await usePasskey();
  await page.waitForURL(origin + '/workspace');
  await page.reload({ waitUntil: 'networkidle' });
  await page.locator('.app-user').click();
  await page.getByText('退出登录', { exact: true }).click();
  await page.locator('.login__tabs').waitFor();
  assert.equal(page.url(), origin + '/auth/login/ai-school');
  assert.equal(calls.findLast(c => c.key === 'group/getgroupwithapplication').url.searchParams.get('groupName'), 'ai-school');
  assert.deepEqual(calls.filter(c => c.key === 'auth/logout').map(c => c.method), ['POST']);
  // A later anonymous logout must not reuse the previous session's organization.
  await go('/auth/logout');
  assert.equal(page.url(), origin + '/auth/login');
  assert.equal(calls.filter(c => c.key === 'auth/logout').length, 1);
});

test('Failed sign-out keeps the signed-in organization, not the last login page visited', async t => {
  const { api, button, go, page, usePasskey } = await fixture(t);
  api['auth/logout'] = null;
  const loginPath = '/auth/login/' + encodeURIComponent('研发 团队');
  await go(loginPath);
  await usePasskey();
  await page.waitForURL(origin + '/workspace');
  await go('/auth/login/other');
  await go('/auth/logout');
  await page.getByText('退出登录失败', { exact: true }).waitFor();
  await button('返回登录').click();
  await page.locator('.login__tabs').waitFor();
  assert.equal(page.url(), origin + loginPath);
});

test('Local sign-out after a security change returns to the organization without logging out twice', async t => {
  const { api, button, calls, go, page, usePasskey } = await fixture(t);
  api.user = { ...api['user/myinfo'], requireReLogin: true };
  await go('/auth/login/ai-school?redirect=' + encodeURIComponent('/management/edit-user/sample'));
  await usePasskey();
  await page.waitForURL(origin + '/management/edit-user/sample', { waitUntil: 'networkidle' });
  await button('提交').click();
  await page.locator('.login__tabs').waitFor();
  assert.equal(page.url(), origin + '/auth/login/ai-school');
  assert.ok(!calls.some(c => c.key === 'auth/logout'));
});

test('Sign-out respects the default entry and an explicit organization without accepting external redirects', async t => {
  const { api, go, login, page } = await fixture(t);
  api['auth/logout'] = {};
  await login('/workspace');
  await go('/auth/logout');
  assert.equal(page.url(), origin + '/auth/login');
  await go('/auth/logout?groupName=ai-school&redirect=' + encodeURIComponent('https://elsewhere.invalid'));
  assert.equal(new URL(page.url()).pathname, '/auth/login/ai-school');
  assert.equal(new URL(page.url()).searchParams.get('redirect'), '/workspace');
  await go('/auth/logout?groupName=..');
  assert.equal(page.url(), origin + '/auth/login');
});

test('Bare login resolves the configured default organization and keeps the default entry on sign-out', async t => {
  const { api, app, page, go, calls, usePasskey } = await fixture(t);
  const acme = { name: 'acme', displayName: 'Acme', defaultApplication: { ...app, name: 'Acme' } };
  api['group/getgroupwithapplication'] = url => url.searchParams.get('groupName')
    ? { ...acme, name: url.searchParams.get('groupName') }
    : acme;
  api['auth/logout'] = {};
  await go('/auth/login');
  await page.locator('.login__tabs').waitFor();
  const lookup = calls.find(c => c.key === 'group/getgroupwithapplication');
  assert.ok(!lookup.url.searchParams.has('groupName'));
  await usePasskey();
  await page.waitForURL(origin + '/workspace');
  assert.equal(calls.find(c => c.key === 'auth/login').body.groupName, 'acme');
  await go('/auth/logout');
  await page.locator('.login__tabs').waitFor();
  assert.equal(page.url(), origin + '/auth/login');
  assert.ok(!calls.findLast(c => c.key === 'group/getgroupwithapplication').url.searchParams.has('groupName'));
});

test('Explicit built-in login keeps its organization on sign-out even when another default is configured', async t => {
  const { api, app, page, go, calls, usePasskey } = await fixture(t);
  api['group/getgroupwithapplication'] = url => {
    const name = url.searchParams.get('groupName') ?? 'acme';
    return { name, displayName: name, defaultApplication: app };
  };
  api['auth/logout'] = {};
  await go('/auth/login/built-in');
  await page.locator('.login__tabs').waitFor();
  assert.equal(calls.find(c => c.key === 'group/getgroupwithapplication').url.searchParams.get('groupName'), 'built-in');
  await usePasskey();
  await page.waitForURL(origin + '/workspace');
  assert.equal(calls.find(c => c.key === 'auth/login').body.groupName, 'built-in');
  await go('/auth/logout');
  await page.locator('.login__tabs').waitFor();
  assert.equal(page.url(), origin + '/auth/login/built-in');
});

test('Bare registration and password recovery follow the default organization', async t => {
  const { api, app, page, go, calls } = await fixture(t);
  api['group/getgroupwithapplication'] = () => ({ name: 'acme', displayName: 'Acme', defaultApplication: app });
  await go('/auth/register');
  await page.locator('.register__form').waitFor();
  assert.ok(!calls.find(c => c.key === 'group/getgroupwithapplication').url.searchParams.has('groupName'));
  assert.equal(await page.locator('.register__links a').getAttribute('href'), '/auth/login/acme');
  await go('/auth/forget-password');
  await page.locator('.forget__form').waitFor();
  assert.equal(await page.locator('.forget__links a').getAttribute('href'), '/auth/login/acme');
});

test('An expired session on reload keeps the organization and original protected destination', async t => {
  const { go, page, usePasskey } = await fixture(t);
  const destination = '/management/user?tab=directory#list';
  await go('/auth/login/ai-school?redirect=' + encodeURIComponent(destination));
  await usePasskey();
  await page.waitForURL(origin + destination, { waitUntil: 'networkidle' });
  await page.route(/\/api\/user\/info$/i, route => route.fulfill({ status: 401, json: {} }));
  await page.reload({ waitUntil: 'networkidle' });
  const current = new URL(page.url());
  assert.equal(current.pathname, '/auth/login/ai-school');
  assert.equal(decodeURIComponent(current.searchParams.get('redirect')), destination);
});

test('A 401 while using the console returns to the current organization', async t => {
  const { button, go, page, usePasskey } = await fixture(t);
  await go('/auth/login/ai-school?redirect=%2Fmanagement%2Fuser');
  await usePasskey();
  // Let the first query render; only the manual refresh should report an expired session.
  await page.locator('.app-table tbody').getByText('Sample', { exact: true }).waitFor();
  await page.route(/\/api\/user\/list\?/i, route => route.fulfill({ status: 401, json: {} }));
  await button('刷新当前页').click();
  await page.locator('.login__tabs').waitFor();
  const current = new URL(page.url());
  assert.equal(current.pathname, '/auth/login/ai-school');
  assert.equal(decodeURIComponent(current.searchParams.get('redirect')), '/management/user');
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
  await page.waitForURL(url => url.pathname === '/auth/login/manage');
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(new URL(page.url()).searchParams.get('client_id'), app.clientId);
  assert.equal(new URL(page.url()).searchParams.get('state'), 'sample');
  const password = page.locator('.login input[type=password]');
  await password.fill('fixture');
  // 切换组织：回到选择入口重新选择。
  await go(`/auth/login?client_id=${app.clientId}&response_type=code&state=sample&code_challenge=fixture`);
  await selector.waitFor();
  await selector.click();
  await page.getByText('Team A (team-a)', { exact: true }).click();
  await page.waitForURL(url => url.pathname === '/auth/login/team-a');
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(await page.locator('.login input[type=password]').inputValue(), '');
  assert.ok(await page.locator('.login__links a[href$="/team-a"]').count() > 0);
  await usePasskey();
  await page.waitForURL('**/auth/mfaVerify');
  const login = calls.find(c => c.key === 'auth/login');
  assert.equal(login.body.groupName, 'team-a');
  assert.equal(login.url.searchParams.get('client_id'), app.clientId);
  assert.equal(login.url.searchParams.get('code_challenge'), 'fixture');
  await button('返回登录').click();
  await page.waitForURL(url => url.pathname === '/auth/login/team-a');
  assert.equal(await page.locator('.login__organization').count(), 0);
  assert.equal(new URL(page.url()).searchParams.get('state'), 'sample');
});

test('OIDC sign-out uses the organization selected before MFA without replaying the protocol request', async t => {
  const { app, api, button, go, page, usePasskey } = await fixture(t);
  const loginGroups = [{ name: 'team-a' }, { name: 'team-b' }];
  api['group/getgroupwithapplication'] = url => ({ name: url.searchParams.get('groupName') ?? '', loginGroups, defaultApplication: app });
  api['auth/login'] = { requireMfa: true, mfaVerifyId: 'fixture', preferredMfa: 'RecoveryCode', avaliableMfa: ['RecoveryCode'] };
  api['auth/logout'] = {};
  await page.route(`${origin}/return**`, route => route.fulfill({ body: 'fixture' }));
  await go(`/auth/login?client_id=${app.clientId}&response_type=code&state=sample&redirect_uri=${encodeURIComponent(origin + '/return')}`);
  await page.locator('.login__organization .n-base-selection').click();
  await page.getByText('team-b', { exact: true }).click();
  await usePasskey();
  await page.waitForURL('**/auth/mfaVerify');
  api['auth/login'] = { accessToken: 'fixture', code: 'fixture-code' };
  await page.locator('.mfa__form input').fill('fixture');
  await button('验证').click();
  await page.waitForURL(url => url.pathname === '/return');
  await go('/auth/logout');
  assert.equal(page.url(), origin + '/auth/login/team-b');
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

test('Group paging reuses one scoped snapshot, while refresh reloads both sources', async t => {
  const { api, login, page, calls, button } = await fixture(t);
  const items = Array.from({ length: 210 }, (_, i) => ({
    id: 100 + i, rootGroupId: 1, name: `V${i}`, virtualParentChain: `built-in/V${i}`,
  }));
  api['virtualgroup/list'] = { items, total: items.length };
  await login();
  const loads = () => ['group/getgrouptree', 'virtualgroup/list'].map(key => calls.filter(c => c.key === key).length);
  const row = name => page.locator('.group-name').getByText(name, { exact: true });
  await row('built-in').waitFor();
  assert.equal(await row('V0').count(), 0);
  await button('展开 built-in 的子群组').click();
  await row('V0').waitFor();
  assert.equal(calls.find(c => c.key === 'virtualgroup/list').url.searchParams.get('all'), 'true');
  assert.deepEqual(loads(), [1, 1]);
  await page.locator('.n-pagination-item').filter({ hasText: /^2$/ }).click();
  await row('V18').waitFor();
  assert.deepEqual(loads(), [1, 1]);
  items[18].name = 'Changed';
  await button('刷新当前页').click();
  await row('Changed').waitFor();
  assert.deepEqual(loads(), [2, 2]);
  await button('刷新并返回第一页').click();
  await row('V0').waitFor();
  assert.deepEqual(loads(), [3, 3]);
});

test('User tree keeps expanded branches when switching filters, refreshing and paging users', async t => {
  const { api, login, page, calls, button } = await fixture(t);
  const org = api['group/getgrouptree'][0];
  org.children[0].children = [{ id: 3, name: 'leaf', parentId: 2, parentChain: 'built-in/child/leaf' }];
  org.children[0].isLeaf = false;
  api['virtualgroup/list'] = { items: [{ id: 17, name: 'Review', rootGroupId: 1, virtualParentChain: 'built-in/Review' }], total: 1 };
  api['user/list'] = ({ searchParams }) => {
    const virtual = searchParams.get('virtualGroupId');
    const selected = virtual || searchParams.get('parentChain') || 'unfiltered';
    return { items: [{ id: 'test', name: `${selected} page ${searchParams.get('page')}`, groupName: 'leaf', virtualGroupNames: ['Review'] }], total: 24 };
  };
  await login('/management/user');
  const tree = page.locator('.user-page__tree');
  const node = label => tree.getByText(label, { exact: true });
  const row = label => tree.locator('.n-tree-node').filter({ has: page.getByText(label, { exact: true }) });
  const table = page.locator('.app-table');
  const users = () => calls.filter(c => c.key === 'user/list');
  const loaded = name => table.getByText(name, { exact: true }).waitFor();
  await row('built-in').locator('.n-tree-node-switcher').click();
  // Naive UI ignores switcher clicks during a parent node's expand animation.
  await node('child').waitFor();
  await tree.locator('.n-tree-motion-wrapper').waitFor({ state: 'detached' });
  await row('child').locator('.n-tree-node-switcher').click();
  await node('leaf').waitFor();
  assert.equal(users().length, 1);
  await node('leaf').click();
  await loaded('built-in/child/leaf page 1');
  assert.equal(await tree.locator('.n-tree-node-switcher--expanded').count(), 3);
  await node('child').click();
  await loaded('built-in/child page 1');
  await node('leaf').waitFor();
  await row('Review').getByText('虚拟', { exact: true }).waitFor();
  await node('Review').click();
  await loaded('17 page 1');
  assert.equal(users().at(-1).url.searchParams.has('parentChain'), false);
  await node('Review').click();
  await page.locator('.n-pagination-item').filter({ hasText: /^2$/ }).click();
  await loaded('17 page 2');
  assert.equal(users().length, 5);
  await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname === '/api/user/list'),
    button('刷新当前页').click(),
  ]);
  await tree.locator('.n-tree-node--selected').getByText('Review', { exact: true }).waitFor();
  await node('leaf').waitFor();
  await node('root').click();
  await loaded('unfiltered page 1');
  await node('leaf').waitFor();
  assert.equal(calls.filter(c => c.key === 'group/getgrouptree').length, 1);
  assert.equal(calls.filter(c => c.key === 'virtualgroup/list').length, 1);
});

test('User tree shows virtual-only children without offering them as physical import targets', async t => {
  const { api, login, page, calls, button } = await fixture(t);
  api['group/getgrouptree'].push({ id: 7, name: 'VGDemo', parentId: 0, parentChain: 'VGDemo', isLeaf: true });
  api['virtualgroup/list'] = { items: [
    { id: 17, name: 'Project A', rootGroupId: 7, virtualParentChain: 'VGDemo/Project A' },
    { id: 18, name: 'Project B', rootGroupId: 7, virtualParentChain: 'VGDemo/Project B' },
  ], total: 2 };
  await login('/management/user');
  const tree = page.locator('.user-page__tree');
  await tree.getByText('VGDemo', { exact: true }).click();
  await tree.getByText('Project B', { exact: true }).waitFor();
  const project = tree.getByText('Project A', { exact: true });
  await project.click();
  await project.click({ button: 'right' });
  assert.equal(await page.getByText('添加子群组', { exact: true }).count(), 0);
  assert.equal(calls.filter(c => c.key === 'user/list').at(-1).url.searchParams.get('virtualGroupId'), '17');
  await button('导入用户').click();
  await page.locator('.user-import .n-select').click();
  await page.locator('.n-base-select-option').filter({ hasText: 'VGDemo' }).first().waitFor();
  assert.equal(await page.locator('.n-base-select-option').filter({ hasText: 'Project' }).count(), 0);
});

test('User rows show virtual groups separately and export all names without reading individual memberships', async t => {
  const { api, login, page, calls, button } = await fixture(t);
  organization(api);
  api['group/getgrouptree'][0].children[0].displayName = '运维部';
  api['virtualgroup/list'] = { items: [{ id: 17, name: 'Review', rootGroupId: 7, virtualParentChain: 'team/Review' }], total: 1 };
  api['user/list'] = { total: 2, items: [
    { id: '001', name: 'Alice', groupId: 8, groupName: 'ops', virtualGroupNames: ['Review', 'QA', 'Accounting'], virtualGroupIds: ['not-exported'] },
    { id: '002', name: 'Bob', groupId: 7, groupName: 'team', virtualGroupNames: [] },
  ] };
  await login('/management/user');
  const table = page.locator('.app-table');
  await page.locator('.user-page__tree').getByText('Review', { exact: true }).waitFor();
  await page.locator('.user-page__tree').getByText('运维部', { exact: true }).waitFor();
  assert.equal(calls.find(c => c.key === 'virtualgroup/list').url.searchParams.get('rootGroupId'), '7');
  await table.getByText('虚拟群组', { exact: true }).waitFor();
  const alice = table.getByRole('row').filter({ hasText: 'Alice' });
  await alice.getByText('运维部', { exact: true }).waitFor();
  await alice.getByText('Review', { exact: true }).waitFor();
  await alice.getByText('QA', { exact: true }).waitFor();
  await table.getByRole('row').filter({ hasText: 'Bob' }).getByText('—', { exact: true }).waitFor();
  await table.getByRole('row').filter({ hasText: 'Bob' }).getByText('team', { exact: true }).waitFor();
  await alice.getByRole('button', { name: '+1' }).click();
  await page.getByText('Accounting', { exact: true }).waitFor();
  const [file] = await Promise.all([page.waitForEvent('download'), button('导出当前页 CSV').click()]);
  const csv = await readFile(await file.path(), 'utf8');
  assert.match(csv, /"运维部"/);
  assert.match(csv, /"虚拟群组"/);
  assert.match(csv, /"Review; QA; Accounting"/);
  assert.doesNotMatch(csv, /not-exported/);
  assert.ok(!calls.some(c => c.key === 'virtualgroup' || c.key === 'virtualgroup/candidates'));
});

test('Group branches start collapsed, expand independently, and only visible rows reach the CSV', async t => {
  const { api, page, login, go, button } = await fixture(t);
  api['group/getgrouptree'][0].children[0].children = [{ id: 3, parentId: 2, name: 'leaf', parentChain: 'built-in/child/leaf' }];
  await login();
  const rows = page.locator('tbody .group-name > span:last-child');
  const rootToggle = button('展开 built-in 的子群组');
  await rootToggle.waitFor();
  assert.equal(await rootToggle.getAttribute('aria-expanded'), 'false');
  assert.deepEqual(await rows.allTextContents(), ['built-in']);
  await rootToggle.press('Enter');
  const childToggle = button('展开 child 的子群组');
  await childToggle.waitFor();
  assert.deepEqual(await rows.allTextContents(), ['built-in', 'child']);
  await childToggle.click();
  await rows.getByText('leaf', { exact: true }).waitFor();
  assert.deepEqual(await rows.allTextContents(), ['built-in', 'child', 'leaf']);
  await button('折叠 built-in 的子群组').click();
  await rows.getByText('child', { exact: true }).waitFor({ state: 'hidden' });
  assert.deepEqual(await rows.allTextContents(), ['built-in']);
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
    if (!path) {
      assert.equal(csv.trim().split('\r\n').length, 2);
      assert.doesNotMatch(csv, /child|leaf/);
    }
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

test('Provider template generates controls, validates input and submits only configuration', async t => {
  const { page, login, go, button, capture, calls } = await fixture(t);
  await login('/auth-safe/provider');
  await go('/auth-safe/add-provider');
  await page.locator('.n-form input:visible').first().fill('fixture');
  const example = JSON.parse(await readFile(resolve(dist, 'provider-template.json'), 'utf8'));
  example.fields.push({ name: 'domain', label: 'Tenant', placeholder: 'Tenant domain', required: true });
  example.fields.push({ name: 'regionId', label: 'Region', default: 'west' });
  const upload = template => page.locator('input[type=file]').setInputFiles({
    name: 'custom.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(template)),
  });
  await upload({ ...example, fixed: { id: 29 } });
  await page.getByText(/无法导入/).waitFor();
  delete example.fixed.tokenType;
  example.fields.push({ name: 'tokenType', options: ['Bearer', 'token'] });
  await upload(example);
  const dialog = page.getByRole('dialog');
  await dialog.getByPlaceholder('OAuth App ID').fill('discard');
  assert.equal(await dialog.locator('textarea').count(), 0);
  await button('取消').click();
  await dialog.waitFor({ state: 'hidden' });
  await page.getByText('SMTP', { exact: true }).first().waitFor();
  await upload(example);
  assert.equal(await dialog.getByPlaceholder('OAuth App ID').inputValue(), '');
  await dialog.getByPlaceholder('OAuth App ID').fill('demo');
  await dialog.locator('input[type=password]').fill('secret');
  await button('确认填入').click();
  await page.getByText(/Tenant: 此项为必填项/).waitFor();
  await dialog.getByPlaceholder('Tenant domain').fill('acme.example');
  await dialog.locator('.n-select').click();
  await page.locator('.n-base-select-option:visible').getByText('token', { exact: true }).click();
  await button('确认填入').click();
  await dialog.waitFor({ state: 'hidden' });
  assert.ok(!calls.some(c => c.key === 'provider'));
  await page.getByText('客户端 ID', { exact: true }).waitFor();
  assert.equal(await page.locator('input[type=password]').inputValue(), 'secret');
  const body = await capture('provider', () => button('提交').click());
  assert.equal(body.name, 'fixture');
  assert.equal(body.subType, 'OAuth2');
  assert.equal(body.domain, 'acme.example');
  assert.equal(body.regionId, 'west');
  assert.equal(body.clientId, 'demo');
  assert.equal(body.clientSecret, 'secret');
  assert.equal(body.tokenType, 'token');
  assert.equal(body.scopes, 'profile email');
  assert.deepEqual(body.userInfoMap, example.fixed.userInfoMap);
  assert.equal(body.tokenEndpoint, 'https://example.org/oauth/token');
  assert.ok(!('fields' in body || 'port' in body || 'id' in body));
});

test('Provider templates preserve saved values and secret on edit and reset', async t => {
  const { api, page, login, button, capture } = await fixture(t);
  api.provider = { id: 4, name: 'demo', type: 'Auth', subType: 'OAuth2', hasClientSecret: true,
    clientId: 'saved', authEndpoint: 'https://saved.example/authorize', tokenEndpoint: 'https://example.org/oauth/token' };
  await login('/auth-safe/edit-provider/4');
  const upload = () => page.locator('input[type=file]').setInputFiles(resolve(dist, 'provider-template.json'));
  await upload();
  await page.getByPlaceholder('OAuth App ID').fill('temp');
  await button('确认填入').click();
  await button('重置').click();
  assert.equal(await page.getByPlaceholder('OAuth App ID').count(), 0);
  await upload();
  assert.equal(await page.getByPlaceholder('OAuth App ID').inputValue(), 'saved');
  await button('确认填入').click();
  const body = await capture('provider', () => button('提交').click());
  assert.equal(body.id, 4);
  assert.equal(body.clientId, 'saved');
  assert.equal(body.authEndpoint, 'https://example.org/oauth/authorize');
  assert.equal(body.tokenEndpoint, 'https://example.org/oauth/token');
  assert.ok(!('clientSecret' in body));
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

test('SMTP defaults to port 465 with implicit TLS', async t => {
  const { login, page, go, button, capture } = await fixture(t);
  await login('/auth-safe/provider');
  await go('/auth-safe/add-provider');
  await page.locator('.n-form input:visible').first().fill('smtp-fixture');
  await page.locator('.n-form .n-select').first().click();
  await page.locator('.n-base-select-option:visible').filter({ hasText: '邮件' }).first().click();
  const body = await capture('provider', () => button('提交').click());
  assert.equal(body.subType, 'SMTP');
  assert.equal(body.port, 465);
  assert.equal(body.enableSSL, false);
});

test('The application editor displays the saved signing certificate before opening the selector', async t => {
  const { api, app, login, page } = await fixture(t);
  app.certId = 2;
  api['application/options'].certs.push({ id: 2, name: 'zdlab-cert', cryptoAlgorithm: 'RS' });
  await login('/auth-safe/edit-application/1');
  await page.getByText('认证信息', { exact: true }).click();
  await page.locator('.n-select .cert-option').filter({ hasText: 'zdlab-cert' }).waitFor();
});

test('Exact callback text and root wildcards survive saving; empty rows are dropped', async t => {
  const { app, login, page, button, capture } = await fixture(t);
  const callbacks = [
    'https://App.example.test:443/callback?next=%2Ffiles&name=a%20b', 'http://example.com/*',
    'https://app.example.test:8443/*', 'http://[::1]:3000/callback', 'https://例子.test/callback',
  ];
  const mapping = { issuer: 'urn:fixture', redirectUrl: 'https://sso.example.test/acs?app=demo' };
  app.redirectUrls = ['', ...callbacks, '  '];
  app.samlRedirects = [{ issuer: ' ', redirectUrl: '' }, mapping];
  await login('/auth-safe/edit-application/1');
  await page.getByText('认证信息', { exact: true }).click();
  await page.getByText(/精确.*跨域.*无需通配符.*信任整站/).waitFor();
  const body = await capture('application', () => button('提交').click());
  assert.deepEqual(body.redirectUrls, callbacks);
  assert.deepEqual(body.samlRedirects, [mapping]);
});

test('Reject unsafe callbacks, non-root wildcards and wildcard SAML mappings before saving', async t => {
  const { app, login, page, button, calls } = await fixture(t);
  const invalid = [
    '/relative', 'ftp://app.test/cb', 'https:///app.test/*', 'https://*.app.test/*', 'https://user:pass@app.test/cb',
    'https://@app.test/*', 'https://%61pp.test/*', 'https://[fe80::1%25eth0]/*', 'https://app.test:/*',
    'https://app.test:0/*', 'https://app.test:65536/*', 'https://app.test/cb#', 'https://app.test\\cb',
    ' https://app.test/cb', 'https://app.test/c\u0001b', 'https://app.test/path/../*', 'https://app.test/login/*',
    'https://app.test/*?', 'https://app.test/*?x=1', 'https://app.test/**', 'https://app.test/cb?x=*',
  ];
  app.redirectUrls = invalid;
  app.samlRedirects = [{ issuer: 'urn:fixture', redirectUrl: 'https://app.test/*' }];
  await login('/auth-safe/edit-application/1');
  await page.getByText('认证信息', { exact: true }).click();
  const fields = page.locator('.n-form-item').filter({ has: page.getByText('重定向地址', { exact: true }) }).locator('input');
  for (const index of invalid.keys()) {
    await button('提交').press('Enter');
    await page.getByText(new RegExp(`第 ${index + 1} 行重定向地址无效`)).waitFor();
    await fields.nth(index).fill('');
  }
  await button('提交').press('Enter');
  await page.getByText(/第 1 行 SAML 重定向目标无效/).waitFor();
  assert.ok(!calls.some(c => c.key === 'application' && c.method === 'PUT'));
});

test('Cloud captcha saves without a rule; appearance survives clearing browser storage', async t => {
  const { api, app, login, button, page, capture, go, calls } = await fixture(t);
  const provider = { id: 4, name: 'cloud', type: 'Captcha', subType: 'Cloudflare' };
  api['application/options'].providers = [provider];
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

test('External CAPTCHA checks the unsaved draft and requires server confirmation', async t => {
  const { api, login, button, page, capture, calls } = await fixture(t);
  api.provider = { id: 4, name: 'cloud', type: 'Captcha', subType: 'Cloudflare', clientId: 'old-site', hasClientSecret: true };
  api['provider/testcaptcha'] = null;
  await page.addInitScript(() => {
    window.turnstile = { render: (_, options) => options.callback(`token-${options.sitekey}`) };
  });
  await login('/auth-safe/edit-provider/4');
  const secret = page.getByPlaceholder('已配置，留空保留原密钥');
  assert.equal(await secret.inputValue(), '');
  await page.locator('input').evaluateAll(inputs => {
    const site = inputs.find(input => input.value === 'old-site');
    site.value = 'new-site';
    site.dispatchEvent(new Event('input', { bubbles: true }));
  });
  const check = () => button('测试验证码').click();
  const body = await capture('provider/testcaptcha', check);
  assert.equal(body.provider.clientId, 'new-site');
  assert.ok(!('clientSecret' in body.provider));
  assert.equal(body.code, 'token-new-site');
  await page.getByText('Fixture error').first().waitFor();
  assert.equal(await page.getByText('验证码测试通过').count(), 0);
  api['provider/testcaptcha'] = {};
  await check();
  await page.getByText('验证码测试通过').waitFor();
  assert.ok(!calls.some(c => c.key === 'provider' && c.method !== 'GET'));
  const save = () => capture('provider', () => button('提交').click());
  assert.ok(!('clientSecret' in await save()));
  await secret.fill('replacement-fixture');
  assert.equal((await save()).clientSecret, 'replacement-fixture');
  await page.waitForFunction(() => document.querySelector('input[type=password]')?.value === '');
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

test('Initial password change validates strength live without persisting credentials', async t => {
  const { api, button, calls, capture, go, page } = await fixture(t);
  api['auth/login'] = { requirePasswordChange: true, passwordChangeId: 'one-time-challenge', passwordMinLength: 8 };
  api['auth/changeinitialpassword'] = null;
  const loginPath = '/auth/login/team?redirect=%2Fworkspace';
  await go(loginPath);
  await page.locator('.login input:visible').first().fill('alice');
  await page.locator('.login input[type=password]').fill('initial-password-fixture');
  await page.getByRole('button', { name: /^登\s*录$/ }).click();
  await page.getByRole('heading', { name: '更换初始密码' }).waitFor();
  const input = page.getByLabel('新密码', { exact: true });
  const requirements = page.locator('#initial-password-requirements');
  assert.equal(await requirements.isVisible(), false);
  await input.focus();
  await requirements.waitFor();
  const hints = await requirements.locator('li').allTextContents();
  assert.deepEqual(hints, [
    '密码至少包含 8 个字符。',
    '至少一个大写英文字母（A–Z）',
    '至少一个小写英文字母（a–z）',
    '至少一个数字（0–9）',
    '至少一个特殊符号（如 !、#、$）',
  ]);
  assert.equal(await requirements.getByRole('img', { name: '未满足' }).count(), 5);
  assert.equal(page.url(), `${origin}/auth/change-initial-password`);
  assert.ok(!calls.some(c => c.key === 'user/info'));
  const fill = async password => {
    await page.getByLabel('新密码', { exact: true }).fill(password);
    await page.getByLabel('确认密码', { exact: true }).fill(password);
  };
  const feedback = page.locator('.initial-password .n-form-item-feedback--error');
  await input.fill('Aa1' + '😀'.repeat(4));
  await feedback.getByText('密码至少包含 8 个字符。', { exact: true }).waitFor();
  assert.equal(await requirements.getByRole('img', { name: '已满足' }).count(), 4);
  assert.equal(await requirements.locator('li').first().getByRole('img', { name: '未满足' }).count(), 1);
  await input.fill('Aa1中文中文中');
  await feedback.getByText('至少一个特殊符号（如 !、#、$）', { exact: true }).waitFor();
  await input.fill('Aa1' + '😀'.repeat(18));
  await feedback.getByText('密码过长，请缩短后重试。', { exact: true }).waitFor();
  assert.equal(await input.evaluate(el => document.activeElement === el), true);
  assert.ok(!calls.some(c => c.key === 'auth/changeinitialpassword'));

  const newPassword = 'Aa1' + '😀'.repeat(5);
  await input.fill(newPassword);
  assert.equal(await requirements.getByRole('img', { name: '已满足' }).count(), 5);
  await fill(newPassword);
  await requirements.waitFor({ state: 'hidden' });
  await feedback.waitFor({ state: 'hidden' });
  await button('更换密码').click();
  await page.getByRole('alert').filter({ hasText: 'Fixture error' }).waitFor();
  api['auth/changeinitialpassword'] = {};
  const body = await capture('auth/changeinitialpassword', () => button('更换密码').click());
  assert.deepEqual(body, { passwordChangeId: 'one-time-challenge', newPassword });
  await page.waitForURL(url => url.pathname === '/auth/login/team');
  assert.equal(new URL(page.url()).searchParams.get('redirect'), '/workspace');
  assert.equal(await page.locator('.login input[type=password]').inputValue(), '');
  const stored = await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]));
  assert.doesNotMatch(stored, /one-time-challenge|initial-password-fixture|access-token|😀/);
  await go('/auth/change-initial-password');
  await page.getByText('改密请求已失效', { exact: true }).waitFor();
  assert.equal(await button('更换密码').count(), 0);
});

test('Initial password change follows MFA and preserves OIDC organization and parameters', async t => {
  const { api, app, button, calls, capture, go, page, usePasskey } = await fixture(t);
  api['group/getgroupwithapplication'] = url => ({
    name: url.searchParams.get('groupName') ?? '',
    loginGroups: [{ name: 'team' }, { name: 'other' }], defaultApplication: app,
  });
  api['auth/login'] = { requireMfa: true, mfaVerifyId: 'mfa-fixture', preferredMfa: 'TOTP', avaliableMfa: ['TOTP'] };
  const query = `client_id=${app.clientId}&response_type=code&state=original-state&code_challenge=original-challenge`;
  await go(`/auth/login?${query}`);
  await page.locator('.login__organization .n-base-selection').click();
  await page.getByText('team', { exact: true }).click();
  await usePasskey();
  await page.waitForURL('**/auth/mfaVerify');
  api['auth/login'] = {
    requirePasswordChange: true, passwordChangeId: 'change-after-mfa', passwordMinLength: 12,
    passwordRequiredCharacters: ['digit'],
  };
  for (const [index, digit] of Array.from('123456').entries()) {
    await page.locator('.mfa__form input').nth(index).fill(digit);
  }
  await button('验证').click();
  await page.getByRole('heading', { name: '更换初始密码' }).waitFor();
  assert.equal(calls.filter(c => c.key === 'auth/login')[1].body.isMfaVerify, true);
  api['auth/changeinitialpassword'] = {};
  const input = page.getByLabel('新密码', { exact: true });
  await input.fill('abcdefghijkl');
  const requirements = page.locator('#initial-password-requirements');
  await requirements.waitFor();
  assert.deepEqual(await requirements.locator('li').allTextContents(), [
    '密码至少包含 12 个字符。', '至少一个数字（0–9）',
  ]);
  await page.locator('.n-form-item-feedback--error').getByText('至少一个数字（0–9）', { exact: true }).waitFor();
  await input.fill('abcdefghijk1');
  await page.getByPlaceholder('确认密码', { exact: true }).fill('abcdefghijk1');
  const body = await capture('auth/changeinitialpassword', () => button('更换密码').click());
  assert.equal(body.newPassword, 'abcdefghijk1');
  await page.waitForURL(url => url.pathname === '/auth/login/team');
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), Object.fromEntries(new URLSearchParams(query)));
  assert.ok(!calls.some(c => c.key === 'user/info'));
});

test('Third-party callback clears its credentials and returns to the original CAS request after initial password change', async t => {
  const { api, app, button, calls, go, page } = await fixture(t);
  app.providers = [{ id: 8, type: 'Auth', name: 'demo', subType: 'OIDC', displayName: 'Demo IdP' }];
  app.providerItems = [{ providerId: 8, type: 'Auth', rule: ['Login'] }];
  const idp = `${origin}/idp?state=fixture&response_type=code`;
  api['oauth/getoauthrequest'] = { tempId: 'fixture-id', redirectUrl: idp };
  await page.route(`${origin}/idp**`, route => route.fulfill({ contentType: 'text/plain', body: 'fixture' }));
  const loginPath = `/auth/login-cas/${app.clientId}-built-in?service=${encodeURIComponent(origin + '/return?next=%2Fhome')}`;
  await go(loginPath);
  await button('Demo IdP').click();
  await page.waitForURL(idp);
  api['auth/login'] = { requirePasswordChange: true, passwordChangeId: 'cas-change', passwordMinLength: 12 };
  await go('/auth/callback?code=idp-sensitive-code&state=fixture');
  await page.getByRole('heading', { name: '更换初始密码' }).waitFor();
  assert.equal(page.url(), `${origin}/auth/change-initial-password`);
  const request = calls.find(c => c.key === 'auth/login');
  assert.equal(request.body.loginMethod, 'ThirdPart');
  assert.equal(request.body.type, 'cas');
  assert.equal(request.body.password, 'idp-sensitive-code');
  api['auth/changeinitialpassword'] = {};
  await page.getByPlaceholder('新密码', { exact: true }).fill('NewPassword123!');
  await page.getByPlaceholder('确认密码', { exact: true }).fill('NewPassword123!');
  await button('更换密码').click();
  await page.waitForURL(url => url.pathname === `/auth/login-cas/${app.clientId}-built-in`);
  assert.equal(new URL(page.url()).searchParams.get('service'), `${origin}/return?next=%2Fhome`);
  const stored = await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]));
  assert.doesNotMatch(stored, /cas-change|idp-sensitive-code|fixture-id|access-token/);
});

test('Only top-level group forms send password policy settings', async t => {
  const { api, button, capture, go, login, page } = await fixture(t);
  api.group = url => ({
    id: Number(url.searchParams.get('id')), name: 'Team', displayName: 'Team',
    parentId: url.searchParams.get('id') === '2' ? 1 : 0,
    requireInitialPasswordChange: false, passwordMinLength: 18,
    passwordRequiredCharacters: [],
  });
  api['application/getapplicationsbygroupid'] = [];
  await login('/management/add-group');
  const toggle = page.getByRole('switch', { name: '首次登录必须更换初始密码' });
  const length = page.getByRole('textbox', { name: '密码最少字符数' });
  const lengthRule = page.getByRole('checkbox', { name: '密码最少字符数' });
  const characterRules = page.getByRole('checkbox', { name: /^至少一个/ });
  assert.equal(await toggle.getAttribute('aria-checked'), 'true');
  assert.equal(await length.inputValue(), '8');
  assert.equal(await lengthRule.getAttribute('aria-checked'), 'true');
  assert.equal(await lengthRule.isDisabled(), true);
  assert.equal(await page.getByRole('checkbox', { name: /^至少一个/, checked: true }).count(), 4);
  await page.getByPlaceholder('请输入群组名').fill('team');
  await page.getByPlaceholder('请输入群组显示名').fill('Team');
  await toggle.click();
  await page.getByRole('checkbox', { name: /大写英文字母/ }).click();
  await page.getByRole('checkbox', { name: /特殊符号/ }).click();
  await length.fill('20');
  const top = await capture('group', () => button('提交').click());
  assert.equal(top.requireInitialPasswordChange, false);
  assert.equal(top.passwordMinLength, 20);
  assert.deepEqual(top.passwordRequiredCharacters, ['lowercase', 'digit']);
  await page.waitForURL('**/management/group');
  await go('/management/edit-group/1');
  assert.equal(await toggle.getAttribute('aria-checked'), 'false');
  assert.equal(await length.inputValue(), '18');
  assert.equal(await page.getByRole('checkbox', { name: /^至少一个/, checked: false }).count(), 4);
  const edited = await capture('group', () => button('提交').click());
  assert.deepEqual(edited.passwordRequiredCharacters, []);
  await page.waitForURL('**/management/group');
  await go('/management/edit-group/2');
  await page.getByText('子群组继承顶级群组的密码策略。', { exact: true }).waitFor();
  assert.equal(await toggle.count(), 0);
  assert.equal(await length.count(), 0);
  assert.equal(await characterRules.count(), 0);
  const child = await capture('group', () => button('提交').click());
  assert.equal(child.id, 2);
  assert.equal(child.parentId, 1);
  assert.ok(!('requireInitialPasswordChange' in child || 'passwordMinLength' in child || 'passwordRequiredCharacters' in child));
});
