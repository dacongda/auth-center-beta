import type { TreeOption } from 'naive-ui';

import type { VirtualGroupRow } from '@/api/virtual-group';
import type { Group } from '@/types/models';

import { getGroupTreeApi } from '@/api/group';
import { getVirtualGroupsApi } from '@/api/virtual-group';

/** 两个管理列表共用轻量目录；绝不把虚拟群组写入归属、导入用的普通群组树。 */
export async function loadGroupCatalog(rootId: number | null) {
  const [tree, virtual] = await Promise.all([getGroupTreeApi(rootId), getVirtualGroupsApi(rootId)]);
  const byRoot = new Map<number, VirtualGroupRow[]>();
  for (const group of virtual.items) {
    const rows = byRoot.get(group.rootGroupId) ?? [];
    rows.push(group);
    byRoot.set(group.rootGroupId, rows);
  }
  return { tree, byRoot };
}

/**
 * 群组树的通用工具：用户页 / 用户表单 / 群组表单都要把后端群组树
 * 转成 NTree、NTreeSelect 可用的节点（key-field="id"、label-field="name"）。
 */
export function toGroupTreeOptions(groups: Group[], virtualRoot = false, byRoot?: Map<number, VirtualGroupRow[]>): TreeOption[] {
  const options = groups.map((group) => {
    const id = group.id ?? 0;
    const children = group.children?.length ? toGroupTreeOptions(group.children) : [];
    for (const virtual of byRoot?.get(id) ?? []) {
      children.push({ id: virtual.id, name: virtual.name, parentId: id, isVirtual: true });
    }
    return {
      id, name: group.name, displayName: group.displayName, parentId: group.parentId, parentChain: group.parentChain,
      children: children.length ? children : undefined,
    };
  });
  return virtualRoot ? [{ children: options, id: 0, name: 'root', parentId: 0 }] : options;
}

/** 递归拍平群组树（父在前、子在后），用于下拉选项 */
export function flattenGroups(groups: Group[]): Group[] {
  const result: Group[] = [];
  for (const group of groups) {
    result.push(group);
    if (group.children && group.children.length > 0) {
      result.push(...flattenGroups(group.children));
    }
  }
  return result;
}
