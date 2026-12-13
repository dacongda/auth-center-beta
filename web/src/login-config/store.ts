import type { ApplicationDetail } from '@/types/models';

import type { LoginConfig, LoginConfigPatch } from './types';

import { reactive } from 'vue';

import { getStorage, removeStorage } from '@/utils/storage';

import { applicationToLoginConfigPatch } from './adapter-application';
import { isPlainObject, isSafeConfigKey, mergeDeep } from './merge';
import { normalizeLoginConfig, parseAppearanceJson, parseLoginConfigPatch } from './schema';

/**
 * 登录页配置：**逐应用**解析与存储。
 *
 * 运行时配置文档（`VITE_LOGIN_CONFIG_URL`，默认 /login-config.json）按 clientId 索引：
 * ```json
 * { "version": 2, "applications": { "<clientId>": { ...LoginConfigPatch } } }
 * ```
 *
 * 已保存完整外观的应用以服务端为准，其他浏览器中的旧本地覆盖也不能覆盖它。
 * 旧应用继续读取兼容字段、运行时 JSON 与历史本地扩展；预览草稿最后叠加。
 *
 * 本模块不依赖 pinia，便于复用与测试；涉及 store 的 composable 在 use-login-config.ts。
 */

const RUNTIME_URL = import.meta.env.VITE_LOGIN_CONFIG_URL || '/login-config.json';
const STORAGE_APP_PREFIX = 'login-config:local:app:';
/** 改造为逐应用前的旧键，读取时顺手清掉 */
const STORAGE_LEGACY_GLOBAL = 'login-config:local:global';

/** 运行时配置文档：按 clientId 索引 */
export interface LoginConfigDocument {
  version?: number;
  applications?: Record<string, LoginConfigPatch>;
}

interface RuntimeState {
  checked: boolean;
  error: null | string;
  url: string;
  version: null | number;
  /** 按 clientId 索引的配置补丁 */
  applications: Record<string, LoginConfigPatch>;
  /** 旧版单文件格式（整份就是一个 patch）：仅作所有应用的兜底，不推荐 */
  legacyFlat: LoginConfigPatch | null;
}

const runtime = reactive<RuntimeState>({
  applications: {},
  checked: false,
  error: null,
  legacyFlat: null,
  url: RUNTIME_URL,
  version: null,
});

/** 解析文档；兼容旧版「整份 JSON 即一份配置」的写法 */
function parseDocument(json: unknown): {
  applications: Record<string, LoginConfigPatch>;
  legacyFlat: LoginConfigPatch | null;
  version: null | number;
} {
  if (!isPlainObject(json)) return { applications: {}, legacyFlat: null, version: null };

  const version = typeof json.version === 'number' ? json.version : null;

  if (isPlainObject(json.applications)) {
    const applications: Record<string, LoginConfigPatch> = {};
    for (const [clientId, value] of Object.entries(json.applications)) {
      if (!isSafeConfigKey(clientId)) continue;
      const patch = parseLoginConfigPatch(value);
      if (patch) applications[clientId] = patch;
    }
    return { applications, legacyFlat: null, version };
  }

  // 旧格式：没有 applications 字段，整份当一个 patch
  return { applications: {}, legacyFlat: parseLoginConfigPatch(json), version };
}

/** 拉取运行时配置（bootstrap 时调用一次；失败静默回退到默认值） */
export async function loadRuntimeLoginConfig(force = false): Promise<void> {
  if (runtime.checked && !force) return;
  runtime.checked = true;
  // 逐应用改造后不再读取「全局覆盖」，清掉旧残留
  removeStorage(STORAGE_LEGACY_GLOBAL);

  try {
    const controller = new AbortController();
    // 配置拉取不应拖慢启动：超时即回退默认值
    const timer = setTimeout(() => controller.abort(), 3000);

    const response = await fetch(RUNTIME_URL, {
      cache: 'no-cache',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    }).finally(() => clearTimeout(timer));

    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    const json: unknown = await response.json();
    const parsed = parseDocument(json);
    runtime.applications = parsed.applications;
    runtime.legacyFlat = parsed.legacyFlat;
    runtime.version = parsed.version;
    runtime.error = null;

    if (runtime.legacyFlat) {
      console.warn(
        '[login-config] 检测到旧版单文件配置：它会对所有应用生效。请改用 { applications: { "<clientId>": {...} } } 结构按应用配置。',
      );
    }
  } catch (error) {
    runtime.applications = {};
    runtime.legacyFlat = null;
    runtime.error = error instanceof Error ? error.message : String(error);
    // 404 是正常情况（部署方未提供该文件），不打扰控制台
    if (!runtime.error.includes('404')) {
      console.warn(`[login-config] 加载 ${RUNTIME_URL} 失败，使用默认配置：`, runtime.error);
    }
  }
}

export function getRuntimeLoginConfig(): Readonly<RuntimeState> {
  return runtime;
}

/** 应用级配置键：优先 clientId（稳定），回退到 id */
export function applicationConfigKey(application?: ApplicationDetail | null): string {
  if (!application) return '';
  return application.clientId || String(application.id ?? '');
}

/** 运行时文档里该应用的配置（含旧格式兜底） */
export function getRuntimeApplicationPatch(
  application?: ApplicationDetail | null,
): LoginConfigPatch | null {
  const key = applicationConfigKey(application);
  if (key && Object.hasOwn(runtime.applications, key)) return runtime.applications[key];
  return runtime.legacyFlat;
}

function storageKeyOf(clientId: string): string {
  return `${STORAGE_APP_PREFIX}${clientId}`;
}

export function getAppLocalOverride(clientId: string): LoginConfigPatch | null {
  if (!clientId) return null;
  return parseLoginConfigPatch(getStorage<unknown>(storageKeyOf(clientId), null));
}

export function clearAppLocalOverride(clientId: string): void {
  if (!clientId) return;
  removeStorage(storageKeyOf(clientId));
}

export interface ResolveLoginConfigOptions {
  application?: ApplicationDetail | null;
  draft?: LoginConfigPatch | null;
  /** 是否使用服务端完整外观和旧字段（loginFormSetting/theme/logo） */
  includeApplication?: boolean;
  /** 是否叠加本地覆盖 */
  includeLocal?: boolean;
  /** 是否叠加运行时 JSON */
  includeRuntime?: boolean;
}

export interface ResolvedLoginConfig {
  config: LoginConfig;
  issues: string[];
}

/** 按「逐应用」的分层合并出最终配置 */
export function resolveLoginConfig(
  options: ResolveLoginConfigOptions = {},
): ResolvedLoginConfig {
  const {
    application = null,
    draft = null,
    includeApplication = true,
    includeLocal = true,
    includeRuntime = true,
  } = options;

  const raw = includeApplication ? application?.loginFormSetting?.appearanceJson : null;
  const saved = parseAppearanceJson(raw);
  const layers: (LoginConfigPatch | null)[] = [];
  if (saved) {
    layers.push(saved);
  } else {
    // 旧版曾把已过期的 Logo 等兼容字段也存到本地，不得反向覆盖数据库里的品牌。
    if (includeLocal && !raw) layers.push(getAppLocalOverride(applicationConfigKey(application)));
    if (includeApplication) layers.push(applicationToLoginConfigPatch(application));
    if (includeRuntime) layers.push(getRuntimeApplicationPatch(application));
  }
  if (draft) layers.push(parseLoginConfigPatch(draft));

  const merged = layers.reduce<LoginConfigPatch>(
    (accumulator, layer) => (layer ? mergeDeep(accumulator, layer) : accumulator),
    {},
  );

  return normalizeLoginConfig(merged);
}
