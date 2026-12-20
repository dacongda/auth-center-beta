import type { RouteLocationNormalized, Router } from 'vue-router';

import { LOGIN_PATH } from '@/constants';
import { t } from '@/locales';
import { canAccess } from '@/router/menu';
import { isPaymentPath, paymentRoute, publicRouteNames } from '@/router/routes';
import { useAccessStore } from '@/stores/access';
import { resolveLoginLocation, resolveLoginRedirect, useAuthStore } from '@/stores/auth';
import { useFeaturesStore } from '@/stores/features';
import { usePreferencesStore } from '@/stores/preferences';
import { useUserStore } from '@/stores/user';
import { stopProgress, startProgress } from '@/composables/use-progress';

/** 根据当前路由与语言刷新 document.title（语言切换时也复用） */
export function updateDocumentTitle(to: Pick<RouteLocationNormalized, 'meta'>) {
  const preferences = usePreferencesStore();
  if (!preferences.state.app.dynamicTitle) return;

  const title = to.meta?.title ? t(String(to.meta.title)) : '';
  document.title = title
    ? `${title} - ${preferences.state.app.name}`
    : preferences.state.app.name;
}

/**
 * 路由守卫：
 * 1. 已登录访问普通登录页 → 恢复站内目标或回到首页
 * 2. 无需登录的页面直接放行
 * 3. 未登录 → 跳登录页并带上 redirect
 * 4. 首次进入拉取用户信息（刷新页面后恢复登录态）
 * 5. 按角色和可选功能逐级检查，验证后才注册懒加载入口
 */
export function setupRouterGuard(router: Router): void {
  let rematch: string | undefined;
  router.beforeEach(async (to) => {
    startProgress();
    const rematched = rematch === to.fullPath && to.name === 'Payment';
    rematch = undefined;

    const accessStore = useAccessStore();
    const userStore = useUserStore();
    const authStore = useAuthStore();
    const preferences = usePreferencesStore();

    // 群组登录可用于切换账号；协议入口也不能被本地登录态拦截。
    if (to.name === 'Login' && accessStore.accessToken && !to.query.client_id) {
      return resolveLoginRedirect(to.query.redirect);
    }

    const payment = isPaymentPath(to.path) || to.matched.some(record => record.meta.feature === 'payment');
    if (!payment && (to.meta.ignoreAccess || publicRouteNames.has(String(to.name ?? '')))) {
      return true;
    }

    // 根路径直接进默认首页
    if (to.name === 'Root') {
      return preferences.state.app.defaultHomePath;
    }

    if (!accessStore.accessToken) {
      if (to.path === LOGIN_PATH) return true;
      return {
        path: LOGIN_PATH,
        query: { redirect: encodeURIComponent(to.fullPath) },
        replace: true,
      };
    }

    // 刷新页面后恢复用户信息
    if (!userStore.userInfo) {
      const login = resolveLoginLocation();
      try {
        await authStore.fetchUserInfo();
      } catch {
        accessStore.reset();
        userStore.reset();
        return {
          ...login,
          query: { redirect: encodeURIComponent(to.fullPath) },
          replace: true,
        };
      }
    }

    const features = useFeaturesStore();
    const forbidden = { name: 'Forbidden', replace: true };
    if (payment && !rematched) {
      if (!userStore.isPlatformAdmin) return forbidden;
      // 未发现模块时保留原有 404，不发模块请求。系统管理页也可在本会话中启用入口。
      if (userStore.userInfo?.paymentEnabled !== true && !features.payment?.enabled) {
        return to.name === 'NotFound' ? true : forbidden;
      }
      const state = await features.refresh();
      if (!state || !features.paymentReady) return forbidden;
      if (to.name === 'NotFound') {
        router.addRoute('Root', paymentRoute);
        rematch = to.fullPath;
        return to.fullPath;
      }
    }

    // 与菜单一样逐级检查，不让子路由的 meta 覆盖父级限制。
    if (to.matched.some(({ meta }) => !canAccess(meta, userStore.userRoles, features.paymentReady))) {
      return { name: 'Forbidden', replace: true };
    }

    return true;
  });

  router.afterEach((to) => {
    stopProgress();
    updateDocumentTitle(to);
  });

  router.onError(() => {
    stopProgress();
  });
}
