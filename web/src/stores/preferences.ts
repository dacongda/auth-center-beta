import type { GlobalThemeOverrides } from 'naive-ui';

import { computed, reactive, watch } from 'vue';

import { usePreferredDark } from '@vueuse/core';
import { defineStore } from 'pinia';

import { darken, lighten, themeColor } from '@/utils/color';
import { getStorage, setStorage } from '@/utils/storage';

export type ThemeMode = 'auto' | 'dark' | 'light';
export type LayoutMode = 'header-nav' | 'sidebar-nav';
export type LocaleType = 'en-US' | 'zh-CN';

export interface AppPreferences {
  app: {
    /** 品牌名（可被登录应用的 displayName 覆盖） */
    name: string;
    defaultAvatar: string;
    /** 登录后的默认首页 */
    defaultHomePath: string;
    /** 主布局：侧边栏导航 / 顶部导航（按角色切换） */
    layout: LayoutMode;
    locale: LocaleType;
    /** 是否用路由标题动态更新 document.title */
    dynamicTitle: boolean;
  };
  logo: {
    source: string;
    sourceLight: string;
    sourceDark: string;
    favicon: string;
  };
  theme: {
    mode: ThemeMode;
    /** 主色，形如 hsl(212, 100%, 45%) 或 #1890ff */
    colorPrimary: string;
    /** 圆角，单位 rem */
    radius: number;
  };
}

const STORAGE_KEY = 'preferences';

const defaultPreferences: AppPreferences = {
  app: {
    defaultAvatar: '/defaultAvatar.png',
    defaultHomePath: '/workspace',
    dynamicTitle: true,
    layout: 'sidebar-nav',
    locale: 'zh-CN',
    name: import.meta.env.VITE_APP_TITLE || 'HuiPass',
  },
  logo: {
    favicon: '/favicon.ico',
    source: '/AuthCenterLogo.svg',
    sourceDark: '/AuthCenterWideDarkLogo.svg',
    sourceLight: '/AuthCenterLogo.svg',
  },
  theme: {
    colorPrimary: 'hsl(212, 100%, 45%)',
    mode: 'light',
    radius: 0.5,
  },
};

/** 深合并已持久化的偏好设置，避免老版本缓存缺字段导致运行时报错 */
function mergePreferences(saved: Partial<AppPreferences> | null): AppPreferences {
  const result: AppPreferences = JSON.parse(JSON.stringify(defaultPreferences));
  if (!saved) return result;

  for (const group of ['app', 'logo', 'theme'] as const) {
    const source = saved[group];
    if (!source) continue;
    for (const [key, value] of Object.entries(source)) {
      if (value !== undefined && value !== null) {
        (result[group] as Record<string, unknown>)[key] = value;
      }
    }
  }
  result.theme.colorPrimary = themeColor(result.theme.colorPrimary) ?? defaultPreferences.theme.colorPrimary;
  return result;
}

export const usePreferencesStore = defineStore('preferences', () => {
  const state = reactive<AppPreferences>(
    mergePreferences(getStorage<Partial<AppPreferences> | null>(STORAGE_KEY, null)),
  );

  watch(
    state,
    (value) => {
      setStorage(STORAGE_KEY, value);
    },
    { deep: true },
  );

  const prefersDark = usePreferredDark();

  /** 实际是否暗色（auto 模式下跟随系统） */
  const isDark = computed(
    () =>
      state.theme.mode === 'dark'
      || (state.theme.mode === 'auto' && prefersDark.value),
  );

  watch(
    isDark,
    (dark) => {
      if (typeof document !== 'undefined') {
        document.documentElement.classList.toggle('dark', dark);
      }
    },
    { immediate: true },
  );

  /** 当前应展示的 Logo（暗色优先用深色版） */
  const logoSrc = computed(() => {
    if (isDark.value) {
      return state.logo.sourceDark || state.logo.sourceLight || state.logo.source;
    }
    return state.logo.sourceLight || state.logo.source;
  });

  /**
   * 侧栏收起时用的方形标记（只有图形、没有字标）。
   * 侧栏品牌位只有 64px 宽，宽幅 Logo 会溢出露出宽幅字标，
   * 所以收起态改用品牌的小图（favicon），没有时退回方形 Logo。
   */
  const logoMarkSrc = computed(
    () => state.logo.favicon || state.logo.source || logoSrc.value,
  );

  const appName = computed(() => state.app.name);
  const layout = computed(() => state.app.layout);
  const locale = computed(() => state.app.locale);

  /** Naive UI 主题覆盖：主色 + 圆角 */
  const themeOverrides = computed<GlobalThemeOverrides>(() => {
    const primary = state.theme.colorPrimary;
    const radius = Math.round(state.theme.radius * 16);
    return {
      common: {
        borderRadius: `${radius}px`,
        borderRadiusSmall: `${Math.max(2, Math.round(radius * 0.75))}px`,
        primaryColor: primary,
        primaryColorHover: lighten(primary, 7),
        primaryColorPressed: darken(primary, 7),
        primaryColorSuppl: lighten(primary, 7),
      },
    };
  });

  function setThemeMode(mode: ThemeMode) {
    state.theme.mode = mode;
  }

  function toggleDark() {
    state.theme.mode = isDark.value ? 'light' : 'dark';
  }

  function setLayout(value: LayoutMode) {
    state.app.layout = value;
  }

  function setLocale(value: LocaleType) {
    state.app.locale = value;
  }

  /** 应用登录应用的品牌配置（后台外壳用的主色、圆角、Logo、名称） */
  function applyBranding(branding: {
    favicon?: null | string;
    logoDark?: null | string;
    logoLight?: null | string;
    name?: null | string;
    primaryColor?: null | string;
    radius?: null | string | number;
  }) {
    if (branding.name) state.app.name = branding.name;
    if (branding.logoLight) {
      state.logo.source = branding.logoLight;
      state.logo.sourceLight = branding.logoLight;
    }
    if (branding.logoDark) {
      state.logo.sourceDark = branding.logoDark;
    }
    if (branding.favicon) {
      state.logo.favicon = branding.favicon;
    }
    if (branding.primaryColor != null) {
      state.theme.colorPrimary = themeColor(branding.primaryColor) ?? defaultPreferences.theme.colorPrimary;
    }
    if (branding.radius !== undefined && branding.radius !== null && branding.radius !== '') {
      const radius = Number.parseFloat(String(branding.radius));
      if (!Number.isNaN(radius)) state.theme.radius = radius;
    }
  }

  function reset() {
    Object.assign(state, JSON.parse(JSON.stringify(defaultPreferences)));
  }

  return {
    appName,
    applyBranding,
    isDark,
    layout,
    locale,
    logoSrc,
    logoMarkSrc,
    reset,
    setLayout,
    setLocale,
    setThemeMode,
    state,
    themeOverrides,
    toggleDark,
  };
});
