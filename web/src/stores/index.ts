import { createPinia } from 'pinia';

export const pinia = createPinia();

export { useAccessStore } from './access';
export { useAuthStore } from './auth';
export { usePreferencesStore } from './preferences';
export { useUserStore } from './user';

import { useAccessStore } from './access';
import { useAuthStore } from './auth';
import { useUserStore } from './user';

/**
 * 清空登录相关的全部状态。
 * 偏好设置（主题/语言/品牌）属于设备级配置，不在此清理。
 */
export function resetAllStores(): void {
  useAccessStore().reset();
  useUserStore().reset();
  useAuthStore().reset();
}
