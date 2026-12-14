import type { UserInfo } from '@/types/user';

import { computed, ref } from 'vue';

import { defineStore } from 'pinia';

import { RoleEnum } from '@/types/user';

import { usePreferencesStore } from './preferences';

/** 当前登录用户信息 */
export const useUserStore = defineStore('user', () => {
  const userInfo = ref<null | UserInfo>(null);

  // 只认 /user/info 下发的系统权限。缺少有效管理范围的 admin 不开放管理页。
  const userRoles = computed<string[]>(() => {
    if (!userInfo.value) return [];
    const { roles, managementGroupId } = userInfo.value;
    if (Array.isArray(roles) && roles.includes(RoleEnum.ADMIN)) {
      if (roles.includes(RoleEnum.PLATFORM_ADMIN)) return [RoleEnum.ADMIN, RoleEnum.PLATFORM_ADMIN];
      if (Number.isInteger(managementGroupId) && (managementGroupId ?? 0) > 0) return [RoleEnum.ADMIN];
    }
    return [RoleEnum.USER];
  });

  const avatar = computed(() => {
    const preferences = usePreferencesStore();
    return userInfo.value?.avatar || preferences.state.app.defaultAvatar;
  });

  const displayName = computed(
    () => userInfo.value?.realName || userInfo.value?.username || '',
  );

  const isAdmin = computed(() => userRoles.value.includes(RoleEnum.ADMIN));
  const isPlatformAdmin = computed(() => userRoles.value.includes(RoleEnum.PLATFORM_ADMIN));
  const managementGroupId = computed(() =>
    isAdmin.value && !isPlatformAdmin.value ? userInfo.value?.managementGroupId ?? null : null,
  );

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
    isPlatformAdmin,
    managementGroupId,
    reset,
    setUserInfo,
    userInfo,
    userRoles,
  };
});
