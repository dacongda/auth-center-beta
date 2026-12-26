import type { LoginParams, LoginResult } from '@/api/auth';
import type { LoginContext } from '@/api/group';
import type { ApplicationDetail, PasswordPolicySettings } from '@/types/models';
import type { UserInfo } from '@/types/user';
import type { RouteLocationRaw } from 'vue-router';

import { ref, watch } from 'vue';

import { defineStore } from 'pinia';

import {
  getGroupWithApplicationApi,
  getOAuthRequestApi,
  getSamlRequestApi,
  getUserInfoApi,
  loginApi,
} from '@/api';
import { t } from '@/locales';
import { isPaymentPath } from '@/router/routes';
import { createPostFormAndSubmit } from '@/utils/form-post';
import { getRouter } from '@/utils/router';
import { getStorage, setStorage } from '@/utils/storage';
import { updateAppTheme } from '@/utils/theme';
import { toast } from '@/utils/toast';

import { useAccessStore } from './access';
import { usePreferencesStore } from './preferences';
import { useUserStore } from './user';

type Params = Record<string, any>;

interface LoginOptions {
  onSuccess?: () => Promise<void> | void;
  protocolRouteClientId?: string;
  defaultLoginRoute?: boolean;
  /** 登出/401 时回到的组织页；默认入口不传，回跳仍走 /auth/login。 */
  sessionGroup?: string;
}

interface InitialPasswordChange extends PasswordPolicySettings {
  id: string;
  loginLocation: RouteLocationRaw;
}

/** 第三方登录回跳后需要恢复的上下文 */
export type CallbackState = Record<string, any>;

function stopSignIn(message: string): never {
  toast.error(message);
  throw new Error(message);
}

/** 清理会话前确定登录入口。协议注销可显式指定组织；默认入口回到普通登录页。 */
export function resolveLoginLocation(explicitGroup?: unknown) {
  const sessionGroup = useAccessStore().loginGroupName;
  for (const value of [explicitGroup, sessionGroup]) {
    const groupName = typeof value === 'string' ? value.trim() : '';
    if (groupName && groupName !== '.' && groupName !== '..' && !/[\\/\u0000-\u001f\u007f]/.test(groupName)) {
      return { name: 'LoginGroup', params: { groupName } };
    }
  }
  return { name: 'Login' };
}

/** 只恢复主布局下的业务页。兼容守卫编码过的 fullPath 和已解码的站内路径。 */
export function resolveLoginRedirect(raw: unknown): string {
  const home = usePreferencesStore().state.app.defaultHomePath;
  if (typeof raw !== 'string' || !raw) return home;

  try {
    const target = raw.startsWith('/') ? raw : decodeURIComponent(raw);
    const path = target.split(/[?#]/, 1)[0];
    if (!path.startsWith('/') || path.startsWith('//') || /%2f/i.test(path)) return home;
    if (/[\\\u0000-\u001f\u007f]/.test(decodeURIComponent(target))) return home;
    if (decodeURIComponent(path).split('/').some((part) => part === '.' || part === '..')) return home;

    const route = getRouter().resolve(target);
    // 尚未动态注册的固定站内入口仍须经过守卫，不接受任意未知路径。
    if (route.name === 'NotFound' && isPaymentPath(route.path)) return route.fullPath;
    if (route.matched[0]?.name !== 'Root' || route.name === 'Root'
      || route.name === 'Forbidden' || route.meta.ignoreAccess) return home;
    return route.fullPath;
  } catch {
    return home;
  }
}

/** 回到选定的组织和原协议请求，不重新使用登录表单、MFA 或第三方回调凭据。 */
function resolveLoginRetryLocation(params: LoginParams, oAuthParams: Params, options: LoginOptions): RouteLocationRaw {
  const { groupName = 'built-in', type } = params;
  const query = { ...oAuthParams };
  if ((type === 'saml' || type === 'cas') && typeof query.client_id === 'string' && query.client_id) {
    const clientId = options.protocolRouteClientId || `${query.client_id}-${groupName}`;
    delete query.client_id;
    return { name: type === 'saml' ? 'SamlLogin' : 'CasLogin', params: { clientId }, query };
  }
  if (options.defaultLoginRoute) return { name: 'Login', query };
  return { name: 'LoginGroup', params: { groupName }, query };
}

/**
 * 认证核心 store：登录（密码/验证码/通行密钥/第三方）、MFA 二次验证、
 * OAuth2/SAML/CAS 重定向、退出登录、拉取当前用户。
 */
export const useAuthStore = defineStore('auth', () => {
  const loginLoading = ref(false);
  /** 当前登录页展示的应用（决定品牌与登录方式） */
  const loginApplication = ref<ApplicationDetail | null>(null);
  let applicationRequest = 0;
  const loginUserInfo = ref<null | UserInfo>(null);
  /** MFA 挑战上下文 */
  const mfaVerifyRequest = ref<LoginResult | null>(null);
  /** MFA 二次提交时复用的登录参数 */
  const paramsCache = ref<LoginParams | null>(null);
  const oAuthParmsCache = ref<Params | null>(null);
  const mfaLoginLocation = ref<RouteLocationRaw | null>(null);
  /** MFA 二次提交仍需沿用的登录选项（含登出组织记录规则） */
  const mfaLoginOptions = ref<LoginOptions | null>(null);
  /** 只在内存中保存，不写入 callbackState、浏览器存储或路由。 */
  const initialPasswordChange = ref<InitialPasswordChange | null>(null);
  /** 授权确认页的「同意 / 拒绝」回调 */
  const confirmCallback = ref<((success: boolean) => void) | null>(null);

  /** 第三方登录跳转前写入，回跳后读取（需要跨页面、跨域跳转存活） */
  const callbackState = ref<CallbackState>(getStorage<CallbackState>('callback-state', {}));
  watch(
    callbackState,
    (value) => {
      setStorage('callback-state', value);
    },
    { flush: 'sync' },
  );

  /** 读取群组 + 默认应用，并应用登录页品牌（登录 / 注册 / 找回密码共用） */
  async function loadGroupApplication(
    groupName?: string,
    clientId?: null | string,
  ): Promise<LoginContext | null> {
    const current = ++applicationRequest;
    loginApplication.value = null;
    const group = await getGroupWithApplicationApi({
      clientId: clientId ?? undefined,
      groupName,
    });
    if (current !== applicationRequest) return null;
    if (group?.defaultApplication) {
      loginApplication.value = group.defaultApplication;
      updateAppTheme(group.defaultApplication);
    }
    return group ?? null;
  }

  /** 协议回跳地址可能已经带业务参数，不能再拼接第二个问号。 */
  function redirectWithParams(destination: string, params: URLSearchParams, fragment = false) {
    const url = new URL(destination, window.location.origin);
    if (fragment) url.hash = params.toString();
    else params.forEach((value, key) => url.searchParams.set(key, value));
    window.location.href = url.href;
  }

  function redirectByResponseMode(params: URLSearchParams, oAuthParams: Params) {
    const redirectUri: string = oAuthParams.redirect_uri || '';
    if (oAuthParams.response_mode === 'form_post') {
      createPostFormAndSubmit(params, redirectUri);
      return;
    }
    redirectWithParams(redirectUri, params, oAuthParams.response_mode === 'fragment');
  }

  async function handleOAuthLogin(result: LoginResult, oAuthParams: Params, requireConsent: boolean) {
    const params = new URLSearchParams();
    if (result.code) params.set('code', result.code);
    if (result.id_token) params.set('id_token', result.id_token);
    if (result.token) params.set('access_token', result.token);
    if (oAuthParams.nonce) params.set('nonce', oAuthParams.nonce);
    if (oAuthParams.state) params.set('state', oAuthParams.state);

    // 应用开启了授权确认：先跳确认页，用户选择后再回跳
    if (requireConsent) {
      confirmCallback.value = (success: boolean) => {
        confirmCallback.value = null;
        if (success) {
          redirectByResponseMode(params, oAuthParams);
          return;
        }
        const denied = new URLSearchParams();
        if (oAuthParams.state) denied.set('state', oAuthParams.state);
        denied.set('error', 'access_denied');
        redirectByResponseMode(denied, oAuthParams);
      };
      await getRouter().push({
        name: 'AuthConfirm',
        query: { scopes: String(oAuthParams.scope ?? '') },
      });
      return;
    }

    redirectByResponseMode(params, oAuthParams);
  }

  function handleSamlLogin(result: LoginResult, oAuthParams: Params) {
    const params = new URLSearchParams();
    params.set('SAMLResponse', result.samlResponse ?? '');
    if (oAuthParams.RelayState) params.set('RelayState', oAuthParams.RelayState);
    else if (result.relayState) params.set('RelayState', result.relayState);

    const location = result.redirectUrl || oAuthParams.redirectUrl || '';
    if (result.samlBindingType === 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST') {
      createPostFormAndSubmit(params, location);
      return;
    }
    redirectWithParams(location, params);
  }

  function handleCasLogin(result: LoginResult, oAuthParams: Params) {
    redirectWithParams(oAuthParams.service, new URLSearchParams({ ticket: result.st ?? '' }));
  }

  function clearMfa() {
    paramsCache.value = null;
    oAuthParmsCache.value = null;
    mfaVerifyRequest.value = null;
    mfaLoginLocation.value = null;
    mfaLoginOptions.value = null;
  }

  /**
   * 登录主流程。
   * @param params 登录参数（type: login | bind | oauth | saml | cas）
   * @param oAuthParams 第三方/授权场景的 query 参数
   * @param options 登录成功回调和原协议入口信息
   */
  async function authLogin(
    params: LoginParams,
    oAuthParams: Params = {},
    options: LoginOptions = {},
  ): Promise<LoginResult | null> {
    const accessStore = useAccessStore();
    const application = loginApplication.value;

    // 必须先取得请求应用的真实授权策略，不能把缺失配置当成「无需确认」。
    if (params.type === 'oauth' && (
      typeof application?.enableAuthorizeConfirm !== 'boolean'
      || !oAuthParams.client_id
      || application.clientId !== oAuthParams.client_id
    )) {
      stopSignIn(t('auth.callbackPage.applicationUnavailable'));
    }

    loginLoading.value = true;
    confirmCallback.value = null;
    loginUserInfo.value = null;
    try {
      // 普通登录的 redirect 只用于本地导航，不随请求发到后端。MFA 仍缓存原始回跳信息。
      const result = await loginApi(params, params.type === 'login' ? {} : oAuthParams);
      callbackState.value = {};

      // 第三方账号绑定：直接进入绑定管理页
      if (params.type === 'bind') {
        await getRouter().push('/account/editAccount/ThirdPartInfo');
        return result;
      }

      // 不能仅凭外层 code=0 就展示登录成功或发送一个没有凭证的协议回跳。
      if (!result || (result.requireMfa && !result.mfaVerifyId)) {
        stopSignIn(t('auth.callbackPage.signInFailed'));
      }
      if (result.requireMfa) {
        mfaLoginLocation.value ??= resolveLoginRetryLocation(params, oAuthParams, options);
        mfaLoginOptions.value ??= options;
        oAuthParmsCache.value = oAuthParams;
        params.isMfaVerify = true;
        params.captchaId = result.mfaVerifyId;
        paramsCache.value = params;
        mfaVerifyRequest.value = result;
        return result;
      }

      if (result.requirePasswordChange) {
        if (typeof result.passwordChangeId !== 'string' || !result.passwordChangeId.trim()) {
          stopSignIn(t('auth.callbackPage.signInFailed'));
        }
        initialPasswordChange.value = {
          id: result.passwordChangeId,
          passwordMinLength: result.passwordMinLength,
          passwordRequiredCharacters: result.passwordRequiredCharacters,
          loginLocation: (params.isMfaVerify ? mfaLoginLocation.value : null)
            ?? resolveLoginRetryLocation(params, oAuthParams, options),
        };
        await getRouter().replace({ name: 'ChangeInitialPassword' });
        clearMfa();
        return result;
      }

      if ((params.type === 'login' && !result.accessToken)
        || (params.type === 'oauth' && (!oAuthParams.redirect_uri || !(result.code || result.id_token || result.token)))
        || (params.type === 'cas' && (!result.st || !oAuthParams.service))
        || (params.type === 'saml' && (!result.samlResponse || !(result.redirectUrl || oAuthParams.redirectUrl)))) {
        stopSignIn(t('auth.callbackPage.signInFailed'));
      }

      if (result.accessToken) {
        accessStore.setAccessToken(result.accessToken, options.sessionGroup);

        const userInfo = await fetchUserInfo(params.type === 'oauth' ? application : undefined);
        loginUserInfo.value = userInfo;
        accessStore.setAccessCodes([]);

        if (params.type === 'login') {
          if (options.onSuccess) {
            await options.onSuccess();
          } else {
            await getRouter().replace(resolveLoginRedirect(oAuthParams.redirect));
          }
          if (userInfo?.realName) {
            toast.success(t('auth.loginSuccessUser', { name: userInfo.realName ?? '' }));
          }
        }
      }

      switch (params.type) {
        case 'cas': {
          handleCasLogin(result, oAuthParams);
          break;
        }
        case 'oauth': {
          await handleOAuthLogin(result, oAuthParams, application?.enableAuthorizeConfirm === true);
          break;
        }
        case 'saml': {
          handleSamlLogin(result, oAuthParams);
          break;
        }
      }

      // 等用户信息加载和站内导航完成后再清理，避免验证页提前显示「已失效」。
      clearMfa();
      return result;
    } finally {
      loginLoading.value = false;
    }
  }

  /** 已有会话可能属于其他应用，授权确认期间应保留发起应用的品牌。 */
  async function fetchUserInfo(branding?: ApplicationDetail | null): Promise<UserInfo> {
    const userStore = useUserStore();
    const userInfo = await getUserInfoApi();
    userStore.setUserInfo(userInfo);
    usePreferencesStore().setLayout(userStore.isAdmin ? 'sidebar-nav' : 'header-nav');
    updateAppTheme(branding ?? userInfo.loginApplication);
    return userInfo;
  }

  function logoutQuery(redirect: boolean) {
    const current = getRouter().currentRoute.value;
    return redirect && !current.meta.ignoreAccess ? { redirect: encodeURIComponent(current.fullPath) } : {};
  }

  /** 菜单与协议入口复用同一注销页，失败时保留明确的服务端注销结果。 */
  async function logout(redirect = true): Promise<void> {
    await getRouter().replace({ name: 'Logout', query: logoutQuery(redirect) });
  }

  /**
   * 仅本地登出，不调 `/auth/logout`。
   *
   * 用于后端**已经主动吊销会话**的场景（改密/改邮箱/改手机/启停 MFA/解绑第三方），
   * 此时再调 logout 接口只会拿到「注销失败」并弹一个误导性的红色提示。
   */
  async function logoutLocal(redirect = false): Promise<void> {
    const login = resolveLoginLocation();
    useAccessStore().reset();
    useUserStore().reset();
    reset();
    await getRouter().replace({ ...login, query: logoutQuery(redirect) });
  }

  /** 第三方登录：跳转到外部 IdP */
  async function thirdPartRedirect(
    provider: Record<string, any>,
    providerItem: Record<string, any> | undefined,
    state: CallbackState,
  ): Promise<void> {
    if (['OAuth2', 'OIDC', 'WeChat'].includes(String(provider.subType))) {
      const { redirectUrl, tempId } = await getOAuthRequestApi({
        id: provider.id,
        type: state.type,
      });
      if (!redirectUrl || !tempId) stopSignIn(t('auth.callbackPage.signInFailed'));
      const request = new URL(redirectUrl, window.location.origin).searchParams;
      callbackState.value = {
        ...state,
        expectedState: request.get('state'),
        responseType: request.get('response_type'),
        tempId,
      };
      window.location.href = redirectUrl;
      return;
    }

    if (provider.subType === 'SAML') {
      const { binding, location, replayState, request } = await getSamlRequestApi({
        id: provider.id,
        isCompressed: providerItem?.rule?.includes('Compressed'),
      });
      if (!request || !location) stopSignIn(t('auth.callbackPage.signInFailed'));
      callbackState.value = state;

      const params = new URLSearchParams();
      params.set('SAMLRequest', request);
      params.set('RelayState', replayState ?? '');

      if (binding === 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST') {
        createPostFormAndSubmit(params, location);
        return;
      }
      redirectWithParams(location, params);
      return;
    }
    stopSignIn(t('auth.callbackPage.signInFailed'));
  }

  function reset() {
    loginLoading.value = false;
    applicationRequest++;
    loginApplication.value = null;
    loginUserInfo.value = null;
    clearMfa();
    initialPasswordChange.value = null;
    confirmCallback.value = null;
    callbackState.value = {};
  }

  return {
    authLogin,
    callbackState,
    clearMfa,
    confirmCallback,
    fetchUserInfo,
    initialPasswordChange,
    loadGroupApplication,
    loginApplication,
    loginLoading,
    loginUserInfo,
    logout,
    logoutLocal,
    mfaLoginLocation,
    mfaLoginOptions,
    mfaVerifyRequest,
    oAuthParmsCache,
    paramsCache,
    reset,
    thirdPartRedirect,
  };
});
