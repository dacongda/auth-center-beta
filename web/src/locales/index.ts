import type { App } from 'vue';

import type { LocaleType } from '@/stores/preferences';

import { watch } from 'vue';

import { createI18n } from 'vue-i18n';

import { usePreferencesStore } from '@/stores/preferences';

import enUS from './en-US';
import zhCN from './zh-CN';

export const SUPPORTED_LOCALES: { label: string; value: LocaleType }[] = [
  // 语言名使用各自的母语写法（autonym），不随界面语言变化
  { label: '简体中文', value: 'zh-CN' },
  { label: 'English', value: 'en-US' },
];

/** 组件外 / 数据文件里可复用的翻译函数签名 */
export type Translate = (
  key: string,
  named?: Record<string, unknown> | number,
) => string;

export const i18n = createI18n({
  fallbackLocale: 'zh-CN',
  legacy: false,
  locale: 'zh-CN',
  messages: {
    'en-US': enUS,
    'zh-CN': zhCN,
  },
});

/**
 * 组件外翻译（store / 拦截器 / 路由 meta 渲染）。
 * 在 render 或 computed 中调用时会收集 locale 依赖，切换语言可自动重算；
 * 在模块顶层求值则会被固化，因此表格列这类会随语言变化的内容请放进 computed。
 */
export function t(
  key: string,
  named?: Record<string, unknown> | number,
): string {
  return (i18n.global.t as unknown as Translate)(key, named ?? {});
}

/** 判断某个 key 是否存在于当前语言（用于动态文案与兜底） */
export function te(key: string): boolean {
  return i18n.global.te(key);
}

/** 模板内使用：局部作用域下保持与 vue-i18n 的 $t 一致的调用习惯 */
export const $t = t;

/** 安装 i18n 并与偏好设置中的语言保持同步 */
export function setupI18n(app: App): void {
  const preferences = usePreferencesStore();

  i18n.global.locale.value = preferences.state.app.locale;

  watch(
    () => preferences.state.app.locale,
    (locale) => {
      i18n.global.locale.value = locale;
      document.documentElement.lang = locale;
    },
    { immediate: true },
  );

  app.use(i18n);
}

export default i18n;
