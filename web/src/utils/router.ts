import type { Router } from 'vue-router';

/**
 * 路由实例寄存器：store / 拦截器里需要跳转，但直接 import router 会与
 * router → guard → store 形成循环依赖，这里用注入方式解耦。
 */
let routerInstance: null | Router = null;

export function setRouter(router: Router): void {
  routerInstance = router;
}

export function getRouter(): Router {
  if (!routerInstance) {
    throw new Error('[router] 尚未初始化，请确认 bootstrap 已调用 setRouter()');
  }
  return routerInstance;
}
