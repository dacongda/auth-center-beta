import type { RouteRecordRaw } from 'vue-router';

/** 审计日志（仅管理员） */
const auditingLoggingRoutes: RouteRecordRaw[] = [
  {
    meta: {
      authority: ['admin'],
      icon: 'audit',
      order: 2000,
      title: 'menu.auditing',
    },
    name: 'AuditingLogging',
    path: '/auditing-logging',
    redirect: '/auditing-logging/logging',
    children: [
      {
        component: () => import('@/views/auditing-logging/user-session.vue'),
        meta: { icon: 'lock', title: 'menu.sessions' },
        name: 'Loggings',
        path: '/auditing-logging/logging',
      },
    ],
  },
];

export default auditingLoggingRoutes;
