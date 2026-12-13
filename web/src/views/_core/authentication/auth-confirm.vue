<script lang="ts" setup>
import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NAvatar,
  NButton,
  NDivider,
  NResult,
  NSpin,
} from 'naive-ui';

import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'AuthConfirm' });

/**
 * OAuth2 / OIDC 授权确认：展示授权应用、当前登录账号与申请的 scope，
 * 用户选择后回调 authStore.confirmCallback（由登录流程写入）继续 / 拒绝跳转。
 */
const authStore = useAuthStore();
const route = useRoute();
const router = useRouter();

const userInfo = computed(() => authStore.loginUserInfo);
const applicationName = computed(
  () =>
    authStore.loginApplication?.displayName
    || authStore.loginApplication?.name
    || t('auth.confirmCallbackPage.unknownApplication'),
);

const scopes = computed(() => {
  const raw = route.query.scopes;
  const value = Array.isArray(raw) ? raw.join(' ') : raw ?? '';
  return new Set(value.split(/\s+/));
});

const loading = ref(!authStore.loginUserInfo);
const errorMessage = ref('');
const confirming = ref(false);
const expired = computed(() => !confirming.value && (!authStore.confirmCallback || !authStore.loginApplication));

function goLogin() {
  void router.replace('/auth/login');
}

async function loadUserInfo() {
  loading.value = true;
  errorMessage.value = '';
  try {
    if (!authStore.loginUserInfo) {
      authStore.loginUserInfo = await authStore.fetchUserInfo(authStore.loginApplication);
    }
  } catch (error) {
    errorMessage.value = error instanceof Error
      ? error.message
      : t('auth.confirmCallbackPage.loadFailed');
  } finally {
    loading.value = false;
  }
}

function handleConfirm(success: boolean) {
  const callback = authStore.confirmCallback;
  if (confirming.value || expired.value || !callback) return;

  confirming.value = true;
  callback(success);
}

onMounted(() => {
  if (!expired.value && !authStore.loginUserInfo) {
    void loadUserInfo();
  }
});
</script>

<template>
  <div class="auth-confirm">
    <div class="auth-confirm__head">
      <h1 class="auth-confirm__title">{{ t('page.authConfirm') }}</h1>
      <p v-if="!expired" class="auth-confirm__subtitle">
        {{ t('auth.confirmCallbackPage.application', { name: applicationName }) }}
      </p>
    </div>

    <NResult
      v-if="expired || errorMessage"
      :status="expired ? 'warning' : 'error'"
      :title="expired ? t('auth.confirmCallbackPage.contextExpired') : t('auth.confirmCallbackPage.loadErrorTitle')"
      :description="errorMessage"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <div v-else-if="loading" class="auth-confirm__loading">
      <NSpin size="large" />
    </div>

    <template v-else>
      <p class="auth-confirm__hint">{{ t('auth.confirmCallbackPage.signInHint') }}</p>

      <div class="auth-confirm__account">
        <NAvatar round :size="40" :src="userInfo?.avatar ?? undefined" />
        <div class="auth-confirm__account-meta">
          <span class="auth-confirm__account-name">
            {{ userInfo?.username || userInfo?.realName || '-' }}
          </span>
          <span v-if="userInfo?.realName && userInfo?.username" class="auth-confirm__account-extra">
            {{ userInfo.realName }}
          </span>
        </div>
      </div>

      <p class="auth-confirm__hint">{{ t('auth.confirmCallbackPage.permissionsDesc') }}</p>
      <ul class="auth-confirm__scopes">
        <li>{{ t('auth.confirmCallbackPage.scopeCredential') }}</li>
        <li v-if="scopes.has('email')">{{ t('auth.confirmCallbackPage.scopeEmail') }}</li>
        <li v-if="scopes.has('phone')">{{ t('auth.confirmCallbackPage.scopePhone') }}</li>
        <li v-if="scopes.has('profile')">{{ t('auth.confirmCallbackPage.scopeProfile') }}</li>
      </ul>

      <NDivider />

      <div class="auth-confirm__actions">
        <NButton :disabled="confirming" size="large" @click="handleConfirm(false)">
          {{ t('auth.confirmCallbackPage.deny') }}
        </NButton>
        <NButton
          :disabled="confirming"
          size="large"
          type="primary"
          @click="handleConfirm(true)"
        >
          {{ t('auth.confirmCallbackPage.authorize') }}
        </NButton>
      </div>
    </template>
  </div>
</template>

<style lang="scss" scoped>
.auth-confirm {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.auth-confirm__head {
  text-align: center;
}

.auth-confirm__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.auth-confirm__subtitle {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.auth-confirm__loading {
  display: flex;
  justify-content: center;
  padding: 48px 0;
}

.auth-confirm__hint {
  margin: 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.auth-confirm__account {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  border: 1px solid var(--app-border);
  border-radius: 8px;
  background-color: var(--app-hover-bg);
}

.auth-confirm__account-meta {
  display: flex;
  min-width: 0;
  flex-direction: column;
  gap: 2px;
}

.auth-confirm__account-name {
  overflow: hidden;
  color: var(--app-text);
  font-size: 14px;
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.auth-confirm__account-extra {
  overflow: hidden;
  color: var(--app-text-muted);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.auth-confirm__scopes {
  margin: 0;
  padding-left: 18px;
  color: var(--app-text);
  font-size: 13px;
  line-height: 1.9;
}

.auth-confirm__actions {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}
</style>
