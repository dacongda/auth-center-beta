import type { UserInfo } from '@/types/user';

import { computed, ref } from 'vue';

import { defineStore } from 'pinia';

import { usePreferencesStore } from './preferences';

/** 当前登录用户信息 */
export const useUserStore = defineStore('user', () => {
  const userInfo = ref<null | UserInfo>(null);

  const userRoles = computed<string[]>(() => userInfo.value?.roles ?? []);

  const avatar = computed(() => {
    const preferences = usePreferencesStore();
    return userInfo.value?.avatar || preferences.state.app.defaultAvatar;
  });

  const displayName = computed(
    () => userInfo.value?.realName || userInfo.value?.username || '',
  );

  const isAdmin = computed(() => userRoles.value.includes('admin'));

  function setUserInfo(info: null | UserInfo) {
    userInfo.value = info;
  }

  function hasRole(roles?: string[]): boolean {
    if (!roles || roles.length === 0) return true;
    return roles.some((role) => userRoles.value.includes(role));
  }

  function reset() {
    userInfo.value = null;
  }

  return {
    avatar,
    displayName,
    hasRole,
    isAdmin,
    reset,
    setUserInfo,
    userInfo,
    userRoles,
  };
});
