import { computed } from 'vue';

import type { MenuRecord } from '@/types/router';

import { t } from '@/locales';
import { menuRoutes } from '@/router/routes';
import { buildMenus } from '@/router/menu';
import { usePreferencesStore } from '@/stores/preferences';
import { useUserStore } from '@/stores/user';

/** 按当前角色与语言生成菜单树（翻译在渲染时进行，切换语言会重算） */
export function useMenu() {
  const userStore = useUserStore();
  const preferences = usePreferencesStore();

  const menus = computed<MenuRecord[]>(() => {
    // 显式依赖语言，保证切换语言时菜单文案同步刷新
    void preferences.state.app.locale;
    return translateMenus(buildMenus(menuRoutes, userStore.userRoles));
  });

  return { menus };
}

function translateMenus(menus: MenuRecord[]): MenuRecord[] {
  return menus.map((menu) => ({
    ...menu,
    children: menu.children ? translateMenus(menu.children) : undefined,
    label: t(menu.label),
  }));
}

/** 当前路径对应的菜单选中项：优先 meta.activeMenu，其次最长前缀匹配 */
export function findActiveMenuKey(
  menus: MenuRecord[],
  path: string,
  activeMenu?: string,
): string {
  if (activeMenu) return activeMenu;

  let matched = '';
  const walk = (items: MenuRecord[]) => {
    for (const item of items) {
      if (path === item.path || path.startsWith(`${item.path}/`)) {
        if (item.path.length > matched.length) matched = item.path;
      }
      if (item.children) walk(item.children);
    }
  };
  walk(menus);
  return matched;
}
