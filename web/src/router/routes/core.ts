import type { RouteRecordRaw } from 'vue-router';

const BasicLayout = () => import('@/layouts/BasicLayout.vue');
const AuthLayout = () => import('@/layouts/AuthLayout.vue');

/** 403：无权限（挂在 Root 下，保留主布局） */
export const forbiddenRoute: RouteRecordRaw = {
  component: () => import('@/views/_core/fallback/forbidden.vue'),
  meta: { hideInMenu: true, title: 'fallback.forbidden' },
  name: 'Forbidden',
  path: '/403',
};

/** 404 兜底：独立整页，不套布局 */
export const notFoundRoute: RouteRecordRaw = {
  component: () => import('@/views/_core/fallback/not-found.vue'),
  meta: { hideInMenu: true, title: 'fallback.notFound' },
  name: 'NotFound',
  path: '/:pathMatch(.*)*',
};

/**
 * 认证相关页面：与后端生成的 URL 必须保持一致。
 * 后端会拼出 /auth/login、/auth/callback、/auth/confirm-forget/:groupName、
 * /auth/login-saml/:clientId 等地址，改动这里要同步后端配置。
 */
export const authRoutes: RouteRecordRaw[] = [
  {
    component: AuthLayout,
    meta: { hideInMenu: true, title: 'page.login' },
    name: 'AuthLayout',
    path: '/auth',
    redirect: '/auth/login',
    children: [
      {
        // 根地址与登录页共用同一页面（别名在 routes/index.ts 的排序中优先生效）。
        alias: '/',
        component: () => import('@/views/_core/authentication/login.vue'),
        meta: { ignoreAccess: true, title: 'page.login' },
        name: 'Login',
        path: '/auth/login',
      },
      {
        component: () => import('@/views/_core/authentication/login.vue'),
        meta: { ignoreAccess: true, title: 'page.login' },
        name: 'LoginGroup',
        path: '/auth/login/:groupName',
      },
      {
        component: () => import('@/views/_core/authentication/login.vue'),
        meta: { ignoreAccess: true, title: 'page.login' },
        name: 'SamlLogin',
        path: '/auth/login-saml/:clientId',
      },
      {
        component: () => import('@/views/_core/authentication/login.vue'),
        meta: { ignoreAccess: true, title: 'page.login' },
        name: 'CasLogin',
        path: '/auth/login-cas/:clientId',
      },
      {
        component: () => import('@/views/_core/authentication/mfa-verify.vue'),
        meta: { ignoreAccess: true, title: 'page.mfaVerify' },
        name: 'MfaVerify',
        path: '/auth/mfaVerify',
      },
      {
        component: () => import('@/views/_core/authentication/change-initial-password.vue'),
        meta: { ignoreAccess: true, title: 'auth.initialPasswordChange.title' },
        name: 'ChangeInitialPassword',
        path: '/auth/change-initial-password',
      },
      {
        component: () => import('@/views/_core/authentication/auth-confirm.vue'),
        meta: { ignoreAccess: true, title: 'page.authConfirm' },
        name: 'AuthConfirm',
        path: '/auth/authConfirm',
      },
      {
        component: () => import('@/views/_core/authentication/auth-callback.vue'),
        meta: { ignoreAccess: true, title: 'page.authCallback' },
        name: 'Callback',
        path: '/auth/callback',
      },
      {
        component: () => import('@/views/_core/authentication/forget-password.vue'),
        meta: { ignoreAccess: true, title: 'page.forgetPassword' },
        name: 'ForgetPassword',
        path: '/auth/forget-password',
      },
      {
        component: () => import('@/views/_core/authentication/forget-password.vue'),
        meta: { ignoreAccess: true, title: 'page.forgetPassword' },
        name: 'ForgetPasswordGroup',
        path: '/auth/forget-password/:groupName',
      },
      {
        component: () => import('@/views/_core/authentication/confirm-forget.vue'),
        meta: { ignoreAccess: true, title: 'page.forgetPassword' },
        name: 'ConfirmForgetPassword',
        path: '/auth/confirm-forget/:groupName',
      },
      {
        component: () => import('@/views/_core/authentication/register.vue'),
        meta: { ignoreAccess: true, title: 'page.register' },
        name: 'Register',
        path: '/auth/register',
      },
      {
        component: () => import('@/views/_core/authentication/register.vue'),
        meta: { ignoreAccess: true, title: 'page.register' },
        name: 'RegisterGroup',
        path: '/auth/register/:groupName',
      },
      {
        component: () => import('@/views/_core/authentication/logout.vue'),
        meta: { ignoreAccess: true, title: 'page.logout' },
        name: 'Logout',
        path: '/auth/logout',
      },
    ],
  },
];









export { BasicLayout };
