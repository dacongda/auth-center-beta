import type { ApplicationDetail } from '@/types/models';

import { usePreferencesStore } from '@/stores/preferences';

/**
 * 把登录应用的品牌配置写入偏好设置（供登录后的后台外壳使用）：
 * 应用名、Logo、favicon、主色、圆角。
 *
 * 登录页自身的布局与样式不在这里处理，统一由 `src/login-config` 的配置契约负责。
 */
export function updateAppTheme(application?: ApplicationDetail | null): void {
  if (!application) return;

  const preferences = usePreferencesStore();

  preferences.applyBranding({
    favicon: application.faviconUrl ?? undefined,
    logoDark: application.logoDarkUrl ?? undefined,
    logoLight: application.logoUrl ?? undefined,
    name: application.displayName ?? undefined,
    primaryColor: application.theme?.primaryColor ?? undefined,
    radius: application.theme?.radius ?? undefined,
  });

  if (application.faviconUrl) {
    const link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (link) link.href = application.faviconUrl;
  }
}

/** 把 CSS 字符串安全地转成内联 style 对象（后端下发的 style 形如 "width: 360px;color: #fff"） */
export function parseInlineStyle(style?: null | string): Record<string, string> {
  if (!style) return {};
  const result: Record<string, string> = {};
  for (const declaration of style.split(';')) {
    const index = declaration.indexOf(':');
    if (index <= 0) continue;
    const key = declaration.slice(0, index).trim();
    const value = declaration.slice(index + 1).trim();
    if (!key || !value) continue;
    // 转成驼峰，交给 Vue 的 :style 绑定
    result[key.replace(/-(\w)/g, (_, c: string) => c.toUpperCase())] = value;
  }
  return result;
}
