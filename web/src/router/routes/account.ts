import type { RouteRecordRaw } from 'vue-router';

/** 我的账户：不显示在侧边菜单，由右上角用户菜单进入 */
const accountRoutes: RouteRecordRaw[] = [
  {
    meta: {
      hideInMenu: true,
      icon: 'account',
      order: 3000,
      title: 'menu.account',
    },
    name: 'Account',
    path: '/account',
    redirect: '/account/editAccount/BasicInfo',
    children: [
      {
        component: () => import('@/views/account/edit-account.vue'),
        meta: { hideInMenu: true, title: 'menu.accountEdit' },
        name: 'EditAccount',
        path: '/account/editAccount/:path',
      },
      {
        component: () => import('@/views/account/add-passkey.vue'),
        meta: { hideInMenu: true, title: 'menu.passkeyAdd' },
        name: 'AddPasskey',
        path: '/account/addPasskey',
      },
      {
        component: () => import('@/views/account/enable-mfa.vue'),
        meta: { hideInMenu: true, title: 'menu.mfaEnable' },
        name: 'EnableMfa',
        path: '/account/enableMfa/:mfaType',
      },
    ],
  },
];

export default accountRoutes;
