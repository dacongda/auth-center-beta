import type { LoginConfig } from './types';

import { computed } from 'vue';

import { useAuthStore } from '@/stores/auth';

import { legacyStyleObject } from './adapter-application';
import { resolveLoginConfig } from './store';

/**
 * 当前认证页应使用的登录配置。
 *
 * 解析链见 store.ts：优先服务端完整外观，未迁移的应用按兼容规则回退。
 * 认证子页与配置器预览都从这里取，保证「一处配置、多处一致」。
 */
export function useLoginPageConfig() {
  const authStore = useAuthStore();

  return computed<LoginConfig>(
    () => resolveLoginConfig({ application: authStore.loginApplication }).config,
  );
}

/** 注册 / 找回密码 / 重置确认页复用登录页的输入框与按钮外观 */
export function useAuthFormStyles(configOverride?: () => LoginConfig | undefined) {
  const pageConfig = useLoginPageConfig();
  // 配置器预览时传入草稿配置；正式页面不传，走解析链
  const config = computed<LoginConfig>(() => configOverride?.() ?? pageConfig.value);

  return {
    buttonStyle: computed(() => legacyStyleObject(config.value.form.buttonStyle)),
    config,
    inputStyle: computed(() => legacyStyleObject(config.value.form.inputStyle)),
  };
}
