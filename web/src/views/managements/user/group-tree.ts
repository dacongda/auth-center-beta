import type { TreeOption } from 'naive-ui';

import type { Group } from '@/types/models';

/**
 * 群组树的通用工具：用户页 / 用户表单 / 群组表单都要把后端群组树
 * 转成 NTree、NTreeSelect 可用的节点（key-field="id"、label-field="name"）。
 */
export function toGroupTreeOptions(groups: Group[], virtualRoot = false): TreeOption[] {
  const options = groups.map((group) => ({
    children:
      group.children && group.children.length > 0
        ? toGroupTreeOptions(group.children)
        : undefined,
    id: group.id ?? 0,
    name: group.name,
    parentChain: group.parentChain,
  }));
  return virtualRoot ? [{ children: options, id: 0, name: 'root' }] : options;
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
