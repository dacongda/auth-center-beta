import type { RouteRecordRaw } from 'vue-router';

import accountRoutes from './account';
import auditingLoggingRoutes from './auditing-logging';
import authSafeRoutes from './auth-safe';
import {
  BasicLayout,
  authRoutes,
  forbiddenRoute,
  notFoundRoute,
} from './core';
import dashboardRoutes from './dashboard';
import managementRoutes from './management';
import { payRoutes } from './payment';

/** 仅供菜单和动态注册使用，不加入初始路由表。 */
export const paymentRoute: RouteRecordRaw = {
  component: () => import('@/views/system/module-page.vue'),
  meta: { authority: ['platform-admin'], feature: 'payment', icon: 'apps', order: 2200, title: 'menu.payment' },
  name: 'Payment',
  path: '/payment',
  alias: ['/payment/providers', '/payment/events', '/payment/products', '/payment/orders'],
};

export function isPaymentPath(path: string): boolean {
  return /^\/payment(?:\/(?:providers|events|products|orders))?\/?$/i.test(path);
}

/** 需要登录 + 主布局的业务路由（同时也是菜单来源） */
export const menuRoutes: RouteRecordRaw[] = [
  ...dashboardRoutes,
  ...managementRoutes,
  ...authSafeRoutes,
  ...auditingLoggingRoutes,
  {
    component: () => import('@/views/system/features.vue'),
    meta: { authority: ['platform-admin'], icon: 'settings', order: 2100, title: 'menu.system' },
    name: 'SystemFeatures',
    path: '/system/features',
  },
  ...accountRoutes,
];

/** 主布局根路由：所有业务页作为子路由，共用一套外壳 */
export const rootRoute: RouteRecordRaw = {
  children: [...menuRoutes, forbiddenRoute],
  component: BasicLayout,
  meta: { hideInMenu: true },
  name: 'Root',
  path: '/',
};

export const routes: RouteRecordRaw[] = [
  // 登录页声明了根路径别名 `/`，必须先于主布局根路由注册，
  // 这样访问 `/` 时直接渲染登录页，而不是落入主布局后再跳转到 `/auth/login`。
  ...authRoutes,
  rootRoute,
  ...payRoutes,
  notFoundRoute,
];

/** 无需登录的路由名（守卫直接放行） */
export const publicRouteNames = new Set([
  'Login',
  'LoginGroup',
  'SamlLogin',
  'CasLogin',
  'MfaVerify',
  'AuthConfirm',
  'Callback',
  'ForgetPassword',
  'ForgetPasswordGroup',
  'ConfirmForgetPassword',
  'Register',
  'RegisterGroup',
  'Logout',
]);
