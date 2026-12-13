import { computed, ref, watch } from 'vue';

import { defineStore } from 'pinia';

import { getStorage, removeStorage, setStorage } from '@/utils/storage';

const TOKEN_KEY = 'access-token';
const CODES_KEY = 'access-codes';

/**
 * 访问凭证 store：accessToken 需要持久化（刷新页面保持登录），
 * 权限码目前后端未下发（getAccessCodesApi 恒为空），保留字段以兼容后续扩展。
 */
export const useAccessStore = defineStore('access', () => {
  const accessToken = ref<null | string>(getStorage<null | string>(TOKEN_KEY, null));
  const accessCodes = ref<string[]>(getStorage<string[]>(CODES_KEY, []));

  watch(accessToken, (token) => {
    if (token) setStorage(TOKEN_KEY, token);
    else removeStorage(TOKEN_KEY);
  });

  watch(
    accessCodes,
    (codes) => {
      setStorage(CODES_KEY, codes);
    },
    { deep: true },
  );

  const isLoggedIn = computed(() => Boolean(accessToken.value));

  function setAccessToken(token: null | string) {
    accessToken.value = token || null;
  }

  function setAccessCodes(codes: string[]) {
    accessCodes.value = codes ?? [];
  }

  function reset() {
    accessToken.value = null;
    accessCodes.value = [];
  }

  return {
    accessCodes,
    accessToken,
    isLoggedIn,
    reset,
    setAccessCodes,
    setAccessToken,
  };
});
