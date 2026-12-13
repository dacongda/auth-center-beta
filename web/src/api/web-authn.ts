import type { WebAuthnCredential } from '@/types/models';

import { http } from './client';

/** 当前用户的通行密钥列表 */
export function getUserCredentialsApi() {
  return http.get<WebAuthnCredential[]>('/fido2/getUserCredentials');
}

/** 注册通行密钥的创建选项 */
export function createOptionsApi() {
  return http.get<{ optionId?: string; options: PublicKeyCredentialCreationOptionsJSON }>(
    '/fido2/createOptions',
  );
}

/** 提交通行密钥注册结果（后端返回已保存的凭证对象） */
export function createCredentialApi(data: Record<string, unknown>) {
  return http.post<WebAuthnCredential>('/fido2/createCredential', data);
}

/** 省略 id 时由设备选择账号；只有公开登录页允许把输入作为账号别名解析。 */
export function getAssertionOptionsApi(params: { id?: string; allowAlias?: boolean }) {
  return http.get<{
    optionId: string;
    options: PublicKeyCredentialRequestOptionsJSON;
  }>('/fido2/getAssertionOptions', { params });
}

/** 提交断言结果，返回可用于登录的一次性凭据 */
export function createAssertionApi(data: Record<string, unknown>) {
  return http.post<{ webAuthLoginId: string }>('/fido2/createAssertion', data);
}

/** 重命名通行密钥 */
export function updateCredentialNameApi(data: Record<string, unknown>) {
  return http.put<void>('/fido2/updateCredName', data);
}

/** 删除通行密钥 */
export function removeCredentialApi(params: { id: string }) {
  return http.delete<void>('/fido2/deleteCred', { params });
}

/** 后端返回的 base64url 字符串形式的 WebAuthn 选项 */
export interface PublicKeyCredentialCreationOptionsJSON {
  challenge: string;
  rp: { id?: string; name: string };
  user: { displayName: string; id: string; name: string };
  pubKeyCredParams: { alg: number; type: string }[];
  allowCredentials?: { id: string; transports?: string[]; type: string }[];
  authenticatorSelection?: Record<string, unknown>;
  timeout?: number;
  attestation?: string;
  [key: string]: unknown;
}

export interface PublicKeyCredentialRequestOptionsJSON {
  allowCredentials: { id: string; transports?: string[]; type: string }[];
  challenge: string;
  rpId?: string;
  timeout?: number;
  userVerification?: string;
  [key: string]: unknown;
}
