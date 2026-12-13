import { createRouter, createWebHistory } from 'vue-router';

import { setRouter } from '@/utils/router';

import { setupRouterGuard } from './guard';
import { routes } from './routes';

/** 路由实例：history 模式，基础路径取自 VITE_BASE */
export const router = createRouter({
  history: createWebHistory(import.meta.env.VITE_BASE || '/'),
  routes,
  scrollBehavior: (to, _from, savedPosition) => {
    if (savedPosition) return savedPosition;
    if (to.hash) return { behavior: 'smooth', el: to.hash };
    return { left: 0, top: 0 };
  },
});

setRouter(router);
setupRouterGuard(router);

export { routes };
