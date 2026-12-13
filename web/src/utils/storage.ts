const PREFIX = `${import.meta.env.VITE_APP_NAMESPACE || 'auth-center-web'}:`;

function fullKey(key: string) {
  return `${PREFIX}${key}`;
}

/** 读取并反序列化 localStorage，失败时返回兜底值 */
export function getStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(fullKey(key));
    if (raw === null) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/** 序列化写入 localStorage */
export function setStorage(key: string, value: unknown): void {
  try {
    localStorage.setItem(fullKey(key), JSON.stringify(value));
  } catch {
    // 隐私模式或配额耗尽时静默失败，不影响主流程
  }
}

export function removeStorage(key: string): void {
  try {
    localStorage.removeItem(fullKey(key));
  } catch {
    // ignore
  }
}

/** 清空本应用命名空间下的全部键 */
export function clearStorage(): void {
  try {
    Object.keys(localStorage)
      .filter((key) => key.startsWith(PREFIX))
      .forEach((key) => localStorage.removeItem(key));
  } catch {
    // ignore
  }
}
