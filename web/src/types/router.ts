import 'vue-router';

/**
 * 路由 meta 约定：
 * - title       菜单与面包屑标题（已翻译）
 * - icon        iconify 图标名，如 lucide:layout-dashboard
 * - order       菜单排序，越小越靠前（缺省 999）
 * - hideInMenu  不在侧边菜单显示（详情页/编辑页常用）
 * - hideChildrenInMenu 只显示父级，子级不展开
 * - authority   允许访问的角色，缺省表示登录即可访问
 * - ignoreAccess 无需登录即可访问
 */
declare module 'vue-router' {
  interface RouteMeta {
    title?: string;
    description?: string;
    icon?: string;
    order?: number;
    hideInMenu?: boolean;
    hideChildrenInMenu?: boolean;
    authority?: string[];
    feature?: 'payment';
    ignoreAccess?: boolean;
    activeMenu?: string;
    badge?: string;
  }
}

/** 菜单项（由路由表推导，供 NMenu 使用） */
export interface MenuRecord {
  key: string;
  label: string;
  path: string;
  icon?: string;
  order?: number;
  children?: MenuRecord[];
}

/** 面包屑项 */
export interface BreadcrumbRecord {
  title: string;
  path?: string;
}
