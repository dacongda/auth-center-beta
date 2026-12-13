/** 判断是否为「纯对象」（数组与 null 都不算） */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isSafeConfigKey(key: string): boolean {
  return key !== '__proto__' && key !== 'constructor' && key !== 'prototype';
}

/**
 * 深合并：patch 覆盖 base。
 * - 纯对象逐键递归
 * - 数组与其它值整体替换（配置里的数组都表示「完整列表」）
 * - undefined 视为未提供，保留 base
 */
export function mergeDeep<T>(base: T, patch: unknown): T {
  if (patch === undefined) return base;
  if (!isPlainObject(base) || !isPlainObject(patch)) {
    return (patch as T) ?? base;
  }

  const result: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    if (!isSafeConfigKey(key) || value === undefined) continue;
    const current = (base as Record<string, unknown>)[key];
    result[key] = Object.hasOwn(base, key)
      ? mergeDeep(current, value)
      : value;
  }
  return result as T;
}

/** 按路径读取（'layout.panelWidth'） */
export function getByPath(source: unknown, path: string): unknown {
  let current: unknown = source;
  for (const key of path.split('.')) {
    if (!isSafeConfigKey(key) || !isPlainObject(current) || !Object.hasOwn(current, key)) return undefined;
    current = current[key];
  }
  return current;
}

/** 编辑器只允许写入已存在的配置字段。 */
export function setByPath(target: Record<string, unknown>, path: string, value: unknown): void {
  const keys = path.split('.');
  if (!keys.every(isSafeConfigKey)) return;
  let current: Record<string, unknown> = target;
  for (const key of keys.slice(0, -1)) {
    const next = current[key];
    if (!Object.hasOwn(current, key) || !isPlainObject(next)) return;
    current = next;
  }
  const last = keys.at(-1);
  if (last && Object.hasOwn(current, last)) current[last] = value;
}
