import type { PasswordPolicySettings } from '@/types/models';

import { http } from './client';

/** 登录/注册通用入参 */
export interface LoginParams {
  password?: string;
  username?: string;
  name?: string;
  loginMethod?: string;
  groupName?: string;
  type?: string;
  captchaId?: string;
  /** 图形/行为验证码的答案；后端用 captchaId + code 校验 */
  code?: string;
  verifyId?: string;
  isMfaVerify?: boolean;
  rememberMe?: boolean;
  /** 第三方登录绑定场景 */
  [key: string]: unknown;
}

/** 登录返回：登录凭证、MFA 挑战，或通过认证后的首次改密挑战。 */
export interface LoginResult extends PasswordPolicySettings {
  accessToken?: string;
  requireMfa?: boolean;
  preferredMfa?: string;
  avaliableMfa?: string[];
  mfaVerifyId?: string;
  requirePasswordChange?: boolean;
  passwordChangeId?: string;
  /** OAuth2 授权码 */
  code?: string;
  /** OIDC id_token */
  id_token?: string;
  /** OAuth2 access_token */
  token?: string;
  /** CAS service ticket */
  st?: string;
  /** SAML 断言 */
  samlResponse?: string;
  samlBindingType?: string;
  relayState?: string;
  redirectUrl?: string;
  [key: string]: unknown;
}

export interface RefreshTokenResult {
  accessToken?: string;
  data?: string;
}

function post<T>(url: string, data?: unknown, config?: { params?: unknown }) {
  return http.post<T>(url, data, config);
}

/** 登录 */
export function loginApi(data: LoginParams, params: Record<string, unknown> = {}) {
  return post<LoginResult>('/auth/login', data, { params });
}

/** 完成首次改密，不创建登录会话。 */
export function changeInitialPasswordApi(data: { passwordChangeId: string; newPassword: string }) {
  return post<void>('/auth/changeInitialPassword', data);
}

/** 注册 */
export function registerApi(data: LoginParams, params: Record<string, unknown> = {}) {
  return post<LoginResult>('/auth/register', data, { params });
}

/** 退出登录 */
export function logoutApi() {
  return post<void>('/auth/logout');
}

/** 校验用户身份（敏感操作前二次验证） */
export function verifyUserApi(data: LoginParams) {
  return post<{ verifyId?: string }>('/auth/verifyUser', data);
}

/** 发送验证码（邮件/短信） */
export function sendVerificationCodeApi(data: Record<string, unknown>) {
  return post<{ mfaEnableId?: string }>('/auth/sendVerificationCode', data);
}

/** 撤销指定会话令牌 */
export function revokeTokenApi(data: { sessionId?: string } & Record<string, unknown>) {
  return post<void>('/auth/revokeToken', data);
}

/** 发送找回密码邮件 */
export function sendForgetPasswordLinkApi(data: Record<string, unknown>) {
  return post<void>('/auth/sendForgetPasswordLink', data);
}

/** 重置密码 */
export function resetPasswordApi(data: Record<string, unknown>) {
  return post<void>('/auth/resetPassword', data);
}

/** 获取 OAuth2 / OIDC 第三方登录跳转地址 */
export function getOAuthRequestApi(params: Record<string, unknown>) {
  return http.get<{ redirectUrl: string; tempId?: string }>('/oauth/getOAuthRequest', { params });
}

/** 获取 SAML 第三方登录请求 */
export function getSamlRequestApi(params: Record<string, unknown>) {
  return http.get<{
    binding?: string;
    location?: string;
    replayState?: string;
    request?: string;
  }>('/saml/getSamlRequest', { params });
}
