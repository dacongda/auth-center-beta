import type { PageQuery, PageResult } from '@/types/api';
import type { UserSession } from '@/types/models';

import { http } from './client';

/** 全平台登录会话列表 */
export function getUserSessionListApi(params: PageQuery & Record<string, unknown>) {
  return http.get<PageResult<UserSession>>('/auditLogging/getUserSessionList', { params });
}

/** 不传分页参数时获取本人的全部会话，工作台可请求少量预览数据。 */
export function getMySessionListApi(params: { page?: number; pageSize?: number } = {}) {
  return http.get<UserSession[]>('/auditLogging/getMySessionList', { params });
}
