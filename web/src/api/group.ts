import type { PageResult } from '@/types/api';
import type { Group } from '@/types/models';

import { http } from './client';

/** 后端按权限裁剪群组树；管理表单只使用当前组织的根及其下级。 */
export async function getGroupTreeApi(managementGroupId?: number | null) {
  const groups = (await http.get<Group[]>('/group/getGroupTree')) ?? [];
  return managementGroupId == null
    ? groups
    : groups.filter((group) => group.id === managementGroupId && !group.parentId);
}

/** 扁平化群组列表 */
export function getGroupsApi(params: Record<string, unknown> = {}) {
  return http.get<PageResult<Group> | Group[]>('/group/getGroups', { params });
}

/** 按 Id 查询群组 */
export function getGroupApi(params: { id: number }) {
  return http.get<Group>('/group', { params });
}

/** 新增群组 */
export function addGroupApi(data: Partial<Group> & Record<string, unknown>) {
  return http.post<Group>('/group', data);
}

/** 更新群组 */
export function updateGroupApi(data: Partial<Group> & Record<string, unknown>) {
  return http.put<Group>('/group', data);
}

/** 删除群组 */
export function deleteGroupApi(params: { id: number }) {
  return http.delete<void>('/group', { params });
}

/** 重算群组链（parentChain） */
export function refreshGroupChainApi() {
  return http.get<void>('/group/refreshGroupChain');
}

export interface LoginContext extends Group {
  /** 多组织入口未选定时 name 为空。普通登录不返回组织列表。 */
  loginGroups?: Pick<Group, 'displayName' | 'name'>[];
}

/** 群组 + 默认应用 + 登录页品牌配置 */
export function getGroupWithApplicationApi(params: {
  clientId?: string;
  groupName?: string;
}) {
  return http.get<LoginContext>('/group/getGroupWithApplication', { params });
}
