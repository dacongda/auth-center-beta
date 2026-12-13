import { http } from './client';

/** 初始化 MFA 绑定：TOTP 会返回 otpauth uri 与密钥，邮件/短信只返回挑战 id */
export interface MfaSetupResult {
  /** TOTP 的 otpauth:// 链接（前端用 NQrCode 渲染二维码） */
  totpUri?: string;
  /** TOTP 密钥 */
  secret?: string;
  /** 启用的挑战 id，提交校验时回传 */
  mfaEnableId?: string;
}

export interface MfaEnableResult {
  /** 一次性恢复码，仅启用成功时返回一次 */
  recoveryCode?: string;
  /** 后端统一要求：修改安全信息后重新登录 */
  requireReLogin?: boolean;
}

/** 初始化 MFA 绑定 */
export function enableMfaSetupApi(data: Record<string, unknown>) {
  return http.post<MfaSetupResult>('/mfa/enableMfaSetup', data);
}

/** 校验并启用 MFA */
export function enableMfaApi(data: Record<string, unknown>) {
  return http.post<MfaEnableResult>('/mfa/enableMfaVerify', data);
}

/** 关闭 MFA（返回 requireReLogin，会话已被吊销） */
export function disableMfaApi(data: Record<string, unknown>) {
  return http.post<{ requireReLogin?: boolean }>('/mfa/disableMfaVerify', data);
}

/** 设置首选 MFA 方式（后端无返回体） */
export function setPreferredMfaApi(data: Record<string, unknown>) {
  return http.post<void>('/mfa/SetPreferredMfa', data);
}
