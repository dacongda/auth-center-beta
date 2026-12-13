<script lang="ts" setup>
import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NButton, NResult, NSpin } from 'naive-ui';

import { logoutApi } from '@/api';
import { t } from '@/locales';
import { resetAllStores, useAccessStore } from '@/stores';
import { resolveLoginRedirect } from '@/stores/auth';

defineOptions({ name: 'Logout' });

/**
 * 始终清除本地登录态。仅当服务端确认注销后自动离开本页。
 */
const route = useRoute();
const router = useRouter();
const accessStore = useAccessStore();

const loading = ref(true);
const failed = ref(false);
const failMessage = ref('');

function resolveLoginLocation() {
  const groupName = typeof route.query.groupName === 'string' ? route.query.groupName.trim() : '';
  const query = route.query.redirect ? { redirect: resolveLoginRedirect(route.query.redirect) } : {};
  return groupName && groupName !== '.' && groupName !== '..'
    ? { name: 'LoginGroup', params: { groupName }, query }
    : { name: 'Login', query };
}

function goLogin() {
  void router.replace(resolveLoginLocation());
}

async function handleLogout() {
  try {
    if (accessStore.accessToken) await logoutApi();
  } catch (error) {
    failed.value = true;
    failMessage.value = t('auth.logoutPage.localOnly', {
      reason: error instanceof Error ? error.message : t('auth.logoutPage.signOutFailed'),
    });
  } finally {
    resetAllStores();
    loading.value = false;
  }
  if (!failed.value) goLogin();
}

onMounted(() => {
  void handleLogout();
});
</script>

<template>
  <div class="logout">
    <div class="logout__head">
      <h1 class="logout__title">{{ t('page.logout') }}</h1>
    </div>

    <div v-if="loading" class="logout__loading">
      <NSpin size="large" />
      <p class="logout__hint">{{ t('auth.logoutPage.signingOut') }}</p>
    </div>

    <NResult
      v-else-if="failed"
      status="error"
      :title="t('auth.logoutPage.failedTitle')"
      :description="failMessage"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>
  </div>
</template>

<style lang="scss" scoped>
.logout {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.logout__head {
  text-align: center;
}

.logout__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.logout__loading {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 40px 0;
}

.logout__hint {
  margin: 0;
  color: var(--app-text-muted);
  font-size: 12px;
}
</style>
