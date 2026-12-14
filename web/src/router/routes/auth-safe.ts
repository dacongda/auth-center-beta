import type { RouteRecordRaw } from 'vue-router';

/** 应用、证书、身份提供者（认证安全，仅管理员） */
const authSafeRoutes: RouteRecordRaw[] = [
  {
    meta: {
      authority: ['admin'],
      icon: 'shield',
      order: 1100,
      title: 'menu.authSafe',
    },
    name: 'AuthSafe',
    path: '/auth-safe',
    redirect: '/auth-safe/application',
    children: [
      {
        component: () => import('@/views/managements/application/application.vue'),
        meta: { icon: 'apps', title: 'menu.applications' },
        name: 'Applications',
        path: '/auth-safe/application',
      },
      {
        component: () => import('@/views/managements/application/edit-application.vue'),
        meta: {
          activeMenu: '/auth-safe/application',
          hideInMenu: true,
          title: 'menu.applicationAdd',
        },
        name: 'AddApplication',
        path: '/auth-safe/add-application',
      },
      {
        component: () => import('@/views/managements/application/edit-application.vue'),
        meta: {
          activeMenu: '/auth-safe/application',
          hideInMenu: true,
          title: 'menu.applicationEdit',
        },
        name: 'EditApplication',
        path: '/auth-safe/edit-application/:id',
      },
      {
        component: () => import('@/views/managements/cert/cert.vue'),
        meta: { authority: ['platform-admin'], icon: 'certificate', title: 'menu.certs' },
        name: 'Certs',
        path: '/auth-safe/cert',
      },
      {
        component: () => import('@/views/managements/cert/edit-cert.vue'),
        meta: { activeMenu: '/auth-safe/cert', authority: ['platform-admin'], hideInMenu: true, title: 'menu.certAdd' },
        name: 'AddCert',
        path: '/auth-safe/add-cert',
      },
      {
        component: () => import('@/views/managements/cert/edit-cert.vue'),
        meta: { activeMenu: '/auth-safe/cert', authority: ['platform-admin'], hideInMenu: true, title: 'menu.certEdit' },
        name: 'EditCert',
        path: '/auth-safe/edit-cert/:id',
      },
      {
        component: () => import('@/views/managements/provider/provider.vue'),
        meta: { authority: ['platform-admin'], icon: 'provider', title: 'menu.providers' },
        name: 'Providers',
        path: '/auth-safe/provider',
      },
      {
        component: () => import('@/views/managements/provider/edit-provider.vue'),
        meta: {
          activeMenu: '/auth-safe/provider',
          authority: ['platform-admin'],
          hideInMenu: true,
          title: 'menu.providerAdd',
        },
        name: 'AddProvider',
        path: '/auth-safe/add-provider',
      },
      {
        component: () => import('@/views/managements/provider/edit-provider.vue'),
        meta: {
          activeMenu: '/auth-safe/provider',
          authority: ['platform-admin'],
          hideInMenu: true,
          title: 'menu.providerEdit',
        },
        name: 'EditProvider',
        path: '/auth-safe/edit-provider/:id',
      },
    ],
  },
];

export default authSafeRoutes;
