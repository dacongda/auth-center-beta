import { computed, ref, watch } from 'vue';

import { defineStore } from 'pinia';

import { getStorage, removeStorage, setStorage } from '@/utils/storage';

const TOKEN_KEY = 'access-token';
const LOGIN_GROUP_KEY = 'login-group-name';
const CODES_KEY = 'access-codes';

/**
 * 访问凭证 store：accessToken 需要持久化（刷新页面保持登录），
 * 权限码目前后端未下发（getAccessCodesApi 恒为空），保留字段以兼容后续扩展。
 */
export const useAccessStore = defineStore('access', () => {
  const accessToken = ref<null | string>(getStorage<null | string>(TOKEN_KEY, null));
  // 只记录签发当前令牌时选定的顶级组织，不能用用户的直属子组或最近浏览的登录页代替。
  const loginGroupName = ref(accessToken.value ? getStorage<null | string>(LOGIN_GROUP_KEY, null) : null);
  const accessCodes = ref<string[]>(getStorage<string[]>(CODES_KEY, []));

  watch([accessToken, loginGroupName], ([token, groupName]) => {
    if (token) setStorage(TOKEN_KEY, token);
    else removeStorage(TOKEN_KEY);
    if (token && groupName) setStorage(LOGIN_GROUP_KEY, groupName);
    else removeStorage(LOGIN_GROUP_KEY);
  });

  watch(
    accessCodes,
    (codes) => {
      setStorage(CODES_KEY, codes);
    },
    { deep: true },
  );

  const isLoggedIn = computed(() => Boolean(accessToken.value));

  function setAccessToken(token: null | string, groupName?: string) {
    accessToken.value = token || null;
    loginGroupName.value = token && groupName ? groupName : null;
  }

  function setAccessCodes(codes: string[]) {
    accessCodes.value = codes ?? [];
  }

  function reset() {
    setAccessToken(null);
    accessCodes.value = [];
  }

  return {
    accessCodes,
    accessToken,
    isLoggedIn,
    loginGroupName,
    reset,
    setAccessCodes,
    setAccessToken,
  };
});
