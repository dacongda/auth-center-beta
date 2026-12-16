import type { PageQuery, PageResult } from '@/types/api';
import type { Provider } from '@/types/models';

import { http } from './client';

/** Provider 列表（分页；不传分页参数时后端返回数组，请用 getProviderOptionsApi） */
export function getProviderListApi(params: PageQuery & Record<string, unknown>) {
  return http.get<PageResult<Provider>>('/provider/list', { params });
}

/** Provider 下拉选项（后端只投影 Id/Name/DisplayName/FaviconUrl/Type/SubType） */
export type ProviderOption = Pick<
  Provider,
  'displayName' | 'faviconUrl' | 'id' | 'name' | 'subType' | 'type'
>;

export function getProviderOptionsApi() {
  return http.get<ProviderOption[]>('/provider/list');
}

/** 按 Id 查询 Provider（analyseCert 等额外参数直接透传） */
export function getProviderApi(params: { id: number } & Record<string, unknown>) {
  return http.get<Provider>('/provider', { params });
}

/** 新增 Provider */
export function addProviderApi(data: Partial<Provider> & Record<string, unknown>) {
  return http.post<Provider>('/provider', data);
}

/** 更新 Provider */
export function updateProviderApi(data: Partial<Provider> & Record<string, unknown>) {
  return http.put<Provider>('/provider', data);
}

/** 删除 Provider */
export function removeProviderApi(params: { id: number }) {
  return http.delete<void>('/provider', { params });
}

export function testCaptchaApi(data: { provider: Provider; captchaId: string; code: string }) {
  return http.post<void>('/provider/testCaptcha', data);
}

/** 测试邮件服务配置 */
export function testSendEmailApi(data: Record<string, unknown>) {
  return http.post<void>('/provider/testSendEmail', data);
}

/** 测试短信服务配置 */
export function testSendSmsApi(data: Record<string, unknown>) {
  return http.post<void>('/provider/testSendSMS', data);
}
