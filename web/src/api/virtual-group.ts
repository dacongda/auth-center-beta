import type { PageResult } from '@/types/api';

import { http } from './client';

interface VirtualGroup {
  id: number;
  name: string;
  rootGroupId: number;
  allowBulkSshKeys: boolean;
}

export interface VirtualGroupRow extends VirtualGroup {
  virtualParentChain: string;
}

export interface VirtualGroupMember {
  id: string;
  name: string;
  groupName: string;
}

export function getVirtualGroupsApi(rootGroupId: number | null) {
  return http.get<PageResult<VirtualGroupRow>>('/virtualGroup/list', { params: { all: true, rootGroupId } });
}

export function getVirtualGroupApi(id: number) {
  return http.get<VirtualGroup & { members: VirtualGroupMember[] }>('/virtualGroup', { params: { id } });
}

export function getVirtualGroupCandidatesApi(rootGroupId: number, search: string) {
  return http.get<VirtualGroupMember[]>('/virtualGroup/candidates', { params: { rootGroupId, search } });
}

export function saveVirtualGroupApi(data: VirtualGroup & { memberIds: string[] }) {
  return data.id ? http.put<void>('/virtualGroup', data) : http.post<void>('/virtualGroup', data);
}

export function deleteVirtualGroupApi(id: number) {
  return http.delete<void>('/virtualGroup', { params: { id } });
}
