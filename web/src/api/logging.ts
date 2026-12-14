import type { PageQuery, PageResult } from '@/types/api';
import type { UserSession } from '@/types/models';

import { http } from './client';

/** 组织审计行只有不可用于登录的 id；平台管理员才有 sessionId。 */
export type AuditSession = UserSession | (Omit<UserSession, 'sessionId'> & { id: string; sessionId?: never });

export function getUserSessionListApi(params: PageQuery & Record<string, unknown>) {
  return http.get<PageResult<AuditSession>>('/auditLogging/getUserSessionList', { params });
}

/** 不传分页参数时获取本人的全部会话，工作台可请求少量预览数据。 */
export function getMySessionListApi(params: { page?: number; pageSize?: number } = {}) {
  return http.get<UserSession[]>('/auditLogging/getMySessionList', { params });
}
