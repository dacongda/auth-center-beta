import type { RouteRecordRaw } from 'vue-router';

/** 工作台：登录后的默认首页 */
const dashboardRoutes: RouteRecordRaw[] = [
  {
    component: () => import('@/views/dashboard/workspace.vue'),
    meta: { icon: 'dashboard', order: -1, title: 'menu.dashboard' },
    name: 'Workspace',
    path: '/workspace',
  },
];

export default dashboardRoutes;