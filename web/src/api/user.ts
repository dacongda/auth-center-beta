import type { PageQuery, PageResult } from '@/types/api';
import type { User } from '@/types/models';
import type { UserInfo } from '@/types/user';

import { http } from './client';

/** 当前登录用户信息（含可登录应用品牌配置） */
export function getUserInfoApi() {
  return http.get<UserInfo>('/user/info');
}

/** 当前用户完整资料 */
export function getMyInfoApi() {
  return http.get<User>('/user/myInfo');
}

export interface AccountSshKey {
  id: number;
  name?: string;
  publicKey: string;
  fingerprint: string;
  createdAt: string;
}

const sshKeysUrl = '/account/ssh-keys';

export function getMySshKeysApi() {
  return http.get<AccountSshKey[]>(sshKeysUrl);
}

export function addMySshKeyApi(publicKey: string, name?: string) {
  return http.post(sshKeysUrl, { publicKey, name });
}

export function renameMySshKeyApi(id: number, name: string) {
  return http.put(`${sshKeysUrl}/${id}`, { name });
}

export function deleteMySshKeyApi(id: number) {
  return http.delete(`${sshKeysUrl}/${id}`);
}

/** 按 Id 查询用户 */
export function getUserApi(params: { id: string }) {
  return http.get<User>('/user', { params });
}

/** 仅供管理列表展示，不作为账号编辑时可回写的成员关系。 */
export interface UserRow extends User {
  groupName: null | string;
  virtualGroupNames: string[];
}

/** 普通群组按路径筛选，虚拟群组按成员 ID 数组筛选。 */
export function getUserListApi(
  params: PageQuery & { name?: string; parentChain?: null | string; virtualGroupId?: number; [key: string]: unknown },
) {
  return http.get<PageResult<UserRow>>('/user/list', { params });
}

/** 新增用户 */
export function addUserApi(data: Partial<User> & Record<string, unknown>) {
  return http.post<User>('/user', data);
}

/** 更新用户；管理员修改「自己」的安全信息时后端会吊销全部会话并返回 requireReLogin */
export function updateUserApi(data: Partial<User> & Record<string, unknown>) {
  return http.put<{ requireReLogin?: boolean }>('/user', data);
}

/** 删除用户 */
export function removeUserApi(params: { id: string }) {
  return http.delete<void>('/user', { params });
}

/** Excel 导入结果（成功与「校验失败」两种响应共用该结构） */
export interface ImportUserRow {
  email?: null | string;
  id?: null | string;
  name?: null | string;
  phone?: null | string;
  roles?: string[];
  isAdmin?: boolean;
}

export interface ImportUserFailure {
  row?: number;
  id?: null | string;
  name?: null | string;
  message?: string;
}

export interface ImportUserResult {
  createdCount?: number;
  updatedCount?: number;
  successImportList?: ImportUserRow[];
  failImportList?: ImportUserFailure[];
}

/** Excel 批量导入用户（仅支持 .xlsx；校验失败时明细在 ApiError.payload.failImportList） */
export function importUserApi(groupId: number, file: File) {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('groupId', String(groupId));
  return http.upload<ImportUserResult>('/user/importUser', formData);
}

/** 更新当前用户头像 */
export function updateUserAvatarApi(file: File) {
  const formData = new FormData();
  formData.append('file', file);
  return http.upload<void>('/user/updateAvatar', formData);
}

/** 修改安全信息（密码/邮箱/手机等）；后端成功后要求重新登录 */
export function updateUserSafeInfoApi(data: Record<string, unknown>) {
  return http.post<{ requireReLogin?: boolean }>('/user/updateSafeInfo', data);
}

/** 当前用户的第三方绑定列表 */
export function myThirdPartBindApi() {
  return http.get<Record<string, unknown>[]>('/user/myThirdPartBind');
}

/** 解绑第三方登录（会吊销全部会话并要求重新登录） */
export function unBindThirdPartApi(data: Record<string, unknown>) {
  return http.post<{ requireReLogin?: boolean }>('/user/unBindThirdPart', data);
}
