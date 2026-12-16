import type { PageQuery, PageResult } from '@/types/api';
import type { ApplicationDetail } from '@/types/models';

import type { CertOption } from './cert';
import type { ProviderOption } from './provider';

import { http } from './client';

/** 应用列表 */
export function getApplicationListApi(params: PageQuery & Record<string, unknown>) {
  return http.get<PageResult<ApplicationDetail>>('/application/list', { params });
}

/** 按 Id 查询应用 */
export function getApplicationApi(params: { id: number }) {
  return http.get<ApplicationDetail>('/application', { params });
}

export interface ApplicationVirtualGroupOption {
  id: number;
  name: string;
  rootGroupId: number;
  rootGroupName: string;
}

/** 应用表单的只读候选项，不需要证书或身份提供者的管理权限。 */
export function getApplicationOptionsApi() {
  return http.get<{
    certs: CertOption[];
    groupMemberRoles?: Record<number, string[]>;
    providers: ProviderOption[];
    virtualGroups?: ApplicationVirtualGroupOption[];
  }>('/application/options');
}

/** 按群组查询应用 */
export function getApplicationsByGroupIdApi(groupId: number) {
  return http.get<ApplicationDetail[]>('/application/getApplicationsByGroupId', {
    params: { groupId },
  });
}

/** 新增应用 */
export function addApplicationApi(data: Partial<ApplicationDetail>) {
  return http.post<ApplicationDetail>('/application', data);
}

/** 更新应用 */
export function updateApplicationApi(data: Partial<ApplicationDetail>) {
  return http.put<ApplicationDetail>('/application', data);
}

/** 删除应用 */
export function removeApplicationApi(params: { id: number }) {
  return http.delete<void>('/application', { params });
}
