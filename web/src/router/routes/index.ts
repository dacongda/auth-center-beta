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

/** 需要登录 + 主布局的业务路由（同时也是菜单来源） */
export const menuRoutes: RouteRecordRaw[] = [
  ...dashboardRoutes,
  ...managementRoutes,
  ...authSafeRoutes,
  ...auditingLoggingRoutes,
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
  rootRoute,
  ...authRoutes,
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
