import type { RouteRecordRaw } from 'vue-router';

/** 用户与群组管理（仅管理员） */
const managementRoutes: RouteRecordRaw[] = [
  {
    meta: {
      authority: ['admin'],
      icon: 'users',
      order: 1000,
      title: 'menu.management',
    },
    name: 'Management',
    path: '/management',
    redirect: '/management/user',
    children: [
      {
        component: () => import('@/views/managements/user/user.vue'),
        meta: { icon: 'users', title: 'menu.users' },
        name: 'Users',
        path: '/management/user',
      },
      {
        component: () => import('@/views/managements/user/add-user.vue'),
        meta: { activeMenu: '/management/user', hideInMenu: true, title: 'menu.userAdd' },
        name: 'AddUser',
        path: '/management/add-user',
      },
      {
        component: () => import('@/views/managements/user/add-user.vue'),
        meta: { activeMenu: '/management/user', hideInMenu: true, title: 'menu.userEdit' },
        name: 'EditUser',
        path: '/management/edit-user/:id',
      },
      {
        component: () => import('@/views/managements/user/group.vue'),
        meta: { icon: 'folder', title: 'menu.groups' },
        name: 'Groups',
        path: '/management/group',
      },
      {
        component: () => import('@/views/managements/user/add-group.vue'),
        meta: { activeMenu: '/management/group', authority: ['platform-admin'], hideInMenu: true, title: 'menu.groupAdd' },
        name: 'AddGroup',
        path: '/management/add-group',
      },
      {
        component: () => import('@/views/managements/user/add-group.vue'),
        meta: { activeMenu: '/management/group', authority: ['platform-admin'], hideInMenu: true, title: 'menu.groupEdit' },
        name: 'EditGroup',
        path: '/management/edit-group/:id',
      },
      {
        meta: { hideInMenu: true },
        path: '/management/virtual-group',
        redirect: '/management/group',
      },
    ],
  },
];

export default managementRoutes;
