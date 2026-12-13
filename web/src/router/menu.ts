import type { RouteRecordRaw } from 'vue-router';

import type { MenuRecord } from '@/types/router';

/** 角色判定：authority 为空表示登录即可访问 */
export function hasAuthority(authority: string[] | undefined, roles: string[]): boolean {
  if (!authority || authority.length === 0) return true;
  return authority.some((role) => roles.includes(role));
}

/**
 * 由静态路由表推导菜单：
 * - 跳过 hideInMenu 与无权限项
 * - 没有组件也没有可见子项的父级（纯跳转目录）会被丢弃
 * - 按 meta.order 升序，缺省 999
 *
 * label 保留 i18n key，由调用方在渲染时翻译。
 */
export function buildMenus(routes: RouteRecordRaw[], roles: string[]): MenuRecord[] {
  const result: MenuRecord[] = [];

  for (const route of routes) {
    const meta = route.meta ?? {};
    if (meta.hideInMenu) continue;
    if (!hasAuthority(meta.authority, roles)) continue;

    const children = route.children ? buildMenus(route.children, roles) : [];
    if (!route.component && children.length === 0) continue;

    result.push({
      children: children.length > 0 ? children : undefined,
      icon: meta.icon,
      key: route.path,
      label: meta.title ?? String(route.name ?? route.path),
      order: meta.order,
      path: route.path,
    });
  }

  return result.sort((a, b) => (a.order ?? 999) - (b.order ?? 999));
}
