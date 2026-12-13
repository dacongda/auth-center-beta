import type { MenuOption } from 'naive-ui';

import type { MenuRecord } from '@/types/router';

import { h } from 'vue';

import AppIcon from '@/components/AppIcon.vue';

/** 菜单数据 → Naive UI NMenu 选项（图标渲染成 AppIcon） */
export function toMenuOptions(menus: MenuRecord[]): MenuOption[] {
  return menus.map((menu) => ({
    children: menu.children ? toMenuOptions(menu.children) : undefined,
    icon: menu.icon ? () => h(AppIcon, { icon: menu.icon, size: 18 }) : undefined,
    key: menu.path,
    label: menu.label,
  }));
}
