import type { Group } from '@/types/models';

/** 按 parentChain 汇总继承的默认角色（去重） */
export function getRolesByParentChain(
  groupTree: Group[],
  parentChain: string,
): string[] {
  const names = parentChain ? parentChain.split('/') : [];
  let roles: string[] = [];
  groupTree
    .filter((item) => names.includes(item.name ?? ''))
    .forEach((item) => {
      roles = [...roles, ...(item.defaultRoles ?? [])];
    });
  return [...new Set(roles)];
}

export type FlatGroup = Omit<Group, 'children' | 'isLeaf'> & { hasChildren: boolean };

/** 父在前、子在后。去掉 children 和 isLeaf，避免表格重复展开或把父组当成懒加载节点。 */
export function getFlatGroupTree(groupTree: Group[]): FlatGroup[] {
  const result: FlatGroup[] = [];
  const walk = (nodes: Group[]) => {
    for (const { children, isLeaf: _isLeaf, ...node } of nodes) {
      result.push({ ...node, hasChildren: Boolean(children?.length) });
      if (children?.length) walk(children);
    }
  };
  walk(groupTree);
  return result;
}
