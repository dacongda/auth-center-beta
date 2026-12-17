import '@/styles/global.scss';

import { createApp } from 'vue';

import { setUnauthorizedHandler } from '@/api/client';
import { loadRuntimeLoginConfig } from '@/login-config';
import { setupI18n } from '@/locales';
import { router } from '@/router';
import { pinia, useAccessStore, usePreferencesStore, useUserStore } from '@/stores';
import { resolveLoginLocation } from '@/stores/auth';
import { setupZodErrorMap } from '@/utils/zod';

import App from './app.vue';

/** 启动流程：pinia → 偏好设置（主题类）→ 登录页配置 → i18n → 路由 → 挂载 */
async function bootstrap() {
  const app = createApp(App);

  app.use(pinia);
  // 先实例化偏好设置，确保 html.dark 在首屏渲染前就位
  usePreferencesStore();
  // 登录页配置：拉取失败会静默回退默认值，不阻塞启动
  await loadRuntimeLoginConfig();
  setupI18n(app);
  // zod 默认提示走 i18n（显式 message 仍然优先）
  setupZodErrorMap();
  app.use(router);

  // 401 统一处理：清空登录态并回登录页（带 redirect）
  setUnauthorizedHandler(() => {
    const accessStore = useAccessStore();
    if (!accessStore.accessToken) return;
    const login = resolveLoginLocation();
    accessStore.reset();
    useUserStore().reset();

    const current = router.currentRoute.value;
    // 首次导航失败时由守卫保留真正的目标；回调和注销页自行显示失败原因。
    if (!current.matched.length || current.meta.ignoreAccess) return;
    void router.replace({
      ...login,
      query: { redirect: encodeURIComponent(current.fullPath) },
    });
  });

  // 等首次导航（含守卫中的用户信息拉取）完成再挂载，避免白屏闪烁
  await router.isReady();
  app.mount('#app');
}

void bootstrap();
