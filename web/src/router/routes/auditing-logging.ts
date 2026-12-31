import type { RouteRecordRaw } from 'vue-router';

/** 审计日志（组织管理员只读本组织） */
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
      {
        component: () => import('@/views/auditing-logging/operation-log.vue'),
        meta: { icon: 'audit', title: 'menu.operations' },
        name: 'OperationLogs',
        path: '/auditing-logging/operations',
      },
    ],
  },
];

export default auditingLoggingRoutes;
