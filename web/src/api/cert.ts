import type { PageQuery, PageResult } from '@/types/api';
import type { Cert } from '@/types/models';

import { http } from './client';

/** 证书列表（分页；不传分页参数时后端返回数组，请用 getCertOptionsApi） */
export function getCertListApi(params: PageQuery & Record<string, unknown>) {
  return http.get<PageResult<Cert>>('/cert/list', { params });
}

/** 证书下拉选项（后端只投影 Id/Name/CryptoAlgorithm） */
export type CertOption = Pick<Cert, 'cryptoAlgorithm' | 'id' | 'name'>;

export function getCertOptionsApi() {
  return http.get<CertOption[]>('/cert/list');
}

/** 按 Id 查询证书 */
export function getCertApi(params: { id: number }) {
  return http.get<Cert>('/cert', { params });
}

/** 新增证书 */
export function addCertApi(data: Partial<Cert> & Record<string, unknown>) {
  return http.post<Cert>('/cert', data);
}

/** 更新证书 */
export function updateCertApi(data: Partial<Cert> & Record<string, unknown>) {
  return http.put<Cert>('/cert', data);
}

/** 删除证书 */
export function deleteCertApi(params: { id: number }) {
  return http.delete<void>('/cert', { params });
}
