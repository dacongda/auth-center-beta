import type { Group } from '@/types/models';

import { RoleEnum } from '@/types/user';

const reservedRoles = new Set<string>(Object.values(RoleEnum));

export function isBusinessRole(role: string): boolean {
  return Boolean(role?.trim()) && !reservedRoles.has(role.trim().toLowerCase());
}

export function businessRoles(roles?: string[]): string[] {
  return [...new Set((roles ?? []).filter(isBusinessRole).map((role) => role.trim()))];
}

/** 从扁平树按 ID 回溯至根，避免同名群组或旧 parentChain、topId 干扰继承。 */
export function getGroupPath(groups: Group[], groupId?: number | null): Group[] {
  const byId = new Map(groups.map((group) => [group.id, group]));
  const path: Group[] = [];
  while (groupId) {
    const group = byId.get(groupId);
    if (!group) return []; // 孤儿或循环引用，不推断其归属
    byId.delete(groupId);
    path.push(group);
    groupId = group.parentId;
  }
  return path.reverse();
}

export function getInheritedRoles(path: Group[]): string[] {
  return businessRoles(path.flatMap((group) => group.defaultRoles ?? []));
}

export type FlatGroup = Omit<Group, 'children' | 'isLeaf'> & { hasChildren: boolean };

/** 父在前、子在后。去掉 children 和 isLeaf，避免表格重复展开或把父组当成懒加载节点。 */
export function getFlatGroupTree(groupTree: Group[], isExpanded: (group: FlatGroup) => boolean = () => true): FlatGroup[] {
  const result: FlatGroup[] = [];
  const walk = (nodes: Group[]) => {
    for (const { children, isLeaf: _isLeaf, ...node } of nodes) {
      const row = { ...node, hasChildren: Boolean(children?.length) };
      result.push(row);
      if (children?.length && isExpanded(row)) walk(children);
    }
  };
  walk(groupTree);
  return result;
}
