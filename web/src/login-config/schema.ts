import type { LoginConfig, LoginConfigPatch } from './types';

import { z } from 'zod';

import { themeColor } from '@/utils/color';

import { defaultLoginConfig } from './defaults';
import { isPlainObject, isSafeConfigKey, mergeDeep } from './merge';
import { LOGIN_CONFIG_GROUPS, LOGIN_CONFIG_VERSION } from './types';

/** 后端对单份 appearanceJson 的 UTF-16 字符数限制。 */
export const MAX_APPEARANCE_LENGTH = 65_536;

/**
 * 登录页配置的运行时校验。
 * schema 与 `LoginConfig` 通过下方 `LoginConfigSchemaParity` 做编译期一致性断言，
 * 任何一边改字段而另一边没跟上，都会直接编译报错。
 */

const panelSideSchema = z.enum(['center', 'left', 'right']);
const panelDividerSchema = z.enum(['glow', 'gradient', 'line', 'none']);
const shadowSchema = z.enum(['lg', 'md', 'none', 'sm']);
const controlSizeSchema = z.enum(['large', 'medium', 'small']);
const methodKeySchema = z.enum(['code', 'passkey', 'password']);

export const loginConfigSchema = z.object({
  background: z.object({
    blur: z.number().min(0).max(64),
    color: z.string(),
    gradient: z.string(),
    imageFit: z.enum(['auto', 'contain', 'cover']),
    imagePosition: z.string(),
    imageUrl: z.string(),
    overlay: z.string(),
    type: z.enum(['color', 'gradient', 'image']),
  }),
  brand: z.object({
    logoDark: z.string(),
    logoHeight: z.number().min(8).max(400),
    logoLight: z.string(),
    logoVisible: z.boolean(),
    nameVisible: z.boolean(),
    panelLogoHeight: z.number().min(8).max(400),
    panelLogoRule: z.enum(['all', 'side-only', 'top-only']),
    panelLogoVisible: z.boolean(),
    subtitleVisible: z.boolean(),
  }),
  customCss: z.string(),
  footer: z.object({
    align: z.enum(['center', 'end', 'start']),
    visible: z.boolean(),
  }),
  form: z.object({
    buttonBlock: z.boolean(),
    buttonRadius: z.number().min(0).max(80),
    buttonSize: controlSizeSchema,
    buttonStyle: z.string(),
    buttonType: z.enum(['default', 'primary', 'tertiary']),
    inputHeight: z.number().min(0).max(200),
    inputRadius: z.number().min(0).max(80),
    inputSize: controlSizeSchema,
    inputStyle: z.string(),
    labelPlacement: z.enum(['left', 'top']),
    showLabels: z.boolean(),
    showTabsIfSingle: z.boolean(),
    tabsStyle: z.enum(['bar', 'line', 'segment']),
    tabsVisible: z.boolean(),
  }),
  layout: z.object({
    asideGutter: z.number().min(0).max(400).default(defaultLoginConfig.layout.asideGutter),
    asideVisible: z.boolean(),
    asideWidth: z.number().min(0).max(2000),
    breakpoint: z.number().min(320).max(2400),
    divider: panelDividerSchema,
    gap: z.number().min(0).max(400),
    mode: panelSideSchema,
    panelGutter: z.number().min(0).max(400),
    panelMaxWidth: z.number().min(200).max(1600),
    panelPadding: z.number().min(0).max(120),
    panelRadius: z.number().min(0).max(80),
    panelShadow: shadowSchema,
    panelWidth: z.number().min(240).max(2000),
  }),
  legacy: z.object({
    backgroundStyle: z.string(),
    panelStyle: z.string(),
  }),
  links: z.object({
    align: z.enum(['between', 'center', 'end', 'start']),
    forgetVisible: z.boolean(),
    registerVisible: z.boolean(),
  }),
  methods: z.object({
    enabled: z.object({
      code: z.boolean(),
      passkey: z.boolean(),
      password: z.boolean(),
    }),
    order: z.array(methodKeySchema),
  }),
  theme: z.object({
    fontFamily: z.string(),
    primaryColor: z.string().trim().refine(value => !value || themeColor(value) !== null),
    radius: z.number().min(0).max(4),
  }),
  thirdParty: z.object({
    divider: z.boolean(),
    gap: z.number().min(0).max(80),
    mode: z.enum(['both', 'icon', 'text']),
    size: controlSizeSchema,
    style: z.string(),
    visible: z.boolean(),
  }),
  version: z.number().int().min(LOGIN_CONFIG_VERSION).max(LOGIN_CONFIG_VERSION),
  widgets: z.object({
    localeSwitch: z.boolean(),
    position: z.enum(['bottom-left', 'bottom-right', 'top-left', 'top-right']),
    themeSwitch: z.boolean(),
  }),
});

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B
  ? 1
  : 2
  ? true
  : false;
type Expect<T extends true> = T;

/** 编译期断言：schema 与手写类型必须完全一致 */
export type LoginConfigSchemaParity = Expect<
  Equal<z.infer<typeof loginConfigSchema>, LoginConfig>
>;

// 先按已知结构限制键和遍历深度，再校验值；不把外部 JSON 直接交给递归合并。
function hasConfigShape(value: unknown, shape: unknown = defaultLoginConfig): boolean {
  if (isPlainObject(shape)) {
    return isPlainObject(value) && Object.entries(value).every(([key, child]) =>
      isSafeConfigKey(key) && Object.hasOwn(shape, key)
      && (child === undefined || hasConfigShape(child, shape[key])),
    );
  }
  if (Array.isArray(shape)) return Array.isArray(value) && value.every((item) => typeof item === 'string');
  return typeof value !== 'object';
}

const patchSchema = loginConfigSchema.deepPartial();

/** 运行时文档、旧本地覆盖和导入文件都允许只指定部分字段。 */
export function parseLoginConfigPatch(value: unknown): LoginConfigPatch | null {
  if (!hasConfigShape(value)) return null;
  const parsed = patchSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/** 服务端保存的是规范化的完整对象；不支持的格式回退到应用旧字段。 */
export function parseAppearanceJson(value?: string | null): LoginConfig | null {
  if (!value || typeof value !== 'string' || value.length > MAX_APPEARANCE_LENGTH) return null;
  try {
    const source: unknown = JSON.parse(value);
    if (!hasConfigShape(source)) return null;
    // 历史数据中的非法主色不应同时丢掉其他合法设置；新提交仍必须通过严格校验。
    if (isPlainObject(source) && isPlainObject(source.theme) && typeof source.theme.primaryColor === 'string') {
      source.theme.primaryColor = themeColor(source.theme.primaryColor) ?? '';
    }
    const result = loginConfigSchema.safeParse(source);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}

export interface NormalizeResult {
  config: LoginConfig;
  /** 被丢弃并回退到默认值的字段说明（空数组表示完全通过校验） */
  issues: string[];
}

/**
 * 归一化：默认值 → 逐层覆盖 → 校验。
 * 某一分组校验失败时只回退该分组，避免一个脏字段拖垮整份配置。
 */
export function normalizeLoginConfig(patch?: null | unknown): NormalizeResult {
  if (!hasConfigShape(patch ?? {})) {
    return { config: loginConfigSchema.parse(defaultLoginConfig), issues: ['LoginConfig'] };
  }
  const merged = mergeDeep(defaultLoginConfig, patch ?? {});
  const parsed = loginConfigSchema.safeParse(merged);
  if (parsed.success) return { config: parsed.data, issues: [] };

  const issues: string[] = [];
  const repaired: Record<string, unknown> = { ...merged };

  for (const group of [...LOGIN_CONFIG_GROUPS, 'customCss', 'version'] as const) {
    const single = { ...defaultLoginConfig, [group]: repaired[group] };
    const result = loginConfigSchema.safeParse(single);
    if (result.success) continue;
    for (const issue of result.error.issues) {
      // 只保留属于当前分组的错误，避免重复报同一条
      if (issue.path[0] === group) {
        issues.push(`${issue.path.join('.')}: ${issue.message}`);
      }
    }
    repaired[group] = (defaultLoginConfig as unknown as Record<string, unknown>)[group];
  }

  const retried = loginConfigSchema.safeParse(repaired);
  if (retried.success && issues.length > 0) {
    return { config: retried.data, issues };
  }
  return { config: defaultLoginConfig, issues };
}

/** 仅校验不取值，用于配置器里的实时提示 */
export function validateLoginConfig(input: unknown): string[] {
  return normalizeLoginConfig(input).issues;
}
