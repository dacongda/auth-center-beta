<script lang="ts" setup>
import type { LoginParams } from '@/api/auth';

import { onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NButton, NResult, NSpin } from 'naive-ui';

import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'AuthCallback' });

/**
 * 第三方登录回跳页：按 OAuth2/OIDC（state + code 或 id_token）或 SAML（SAMLResponse + RelayState）
 * 分支组装登录参数，复用 authStore.authLogin 完成登录；需要 MFA 时转二次验证页。
 */
const authStore = useAuthStore();
const route = useRoute();
const router = useRouter();

const loading = ref(true);
const failed = ref(false);
const failMessage = ref('');

async function handleCallback() {
  try {
    const state = authStore.callbackState;
    // 从同一段读取 state 和凭据，避免混用 query 与 fragment。后续导航和刷新不再携带凭据。
    const url = new URL(route.fullPath, window.location.origin);
    const fragment = new URLSearchParams(url.hash.slice(1));
    const payload = fragment.has('id_token') || fragment.has('code') ? fragment : url.searchParams;
    if (url.search || url.hash) await router.replace({ name: 'Callback' });
    if (url.searchParams.has('error') || fragment.has('error')) {
      throw new Error(t('auth.callbackPage.authorizationFailed'));
    }
    if (!state?.groupName || !state.providerName || !['login', 'bind', 'oauth', 'saml', 'cas'].includes(state.type)) {
      throw new Error(t('auth.callbackPage.invalidContext'));
    }

    const search = (state.search ?? {}) as Record<string, unknown>;
    const clientId = typeof search.client_id === 'string' ? search.client_id : undefined;
    if (state.type !== 'login' && state.type !== 'bind' && !clientId) {
      throw new Error(t('auth.callbackPage.invalidContext'));
    }

    const param: LoginParams = {
      code: state.providerName,
      groupName: state.groupName,
      loginMethod: 'ThirdPart',
      name: 'V',
      rememberMe: state.rememberMe === true,
      type: state.type,
    };
    const samlResponse = payload.get('SAMLResponse');
    if (typeof state.tempId === 'string' && state.tempId.trim()) {
      const returnedState = payload.get('state');
      const field = state.responseType || (payload.has('code') ? 'code' : 'id_token');
      const credential = field === 'id_token' || field === 'code' ? payload.get(field) : null;
      if (!returnedState || !credential || (state.expectedState && state.expectedState !== returnedState)) {
        throw new Error(t('auth.callbackPage.invalidContext'));
      }
      param.password = credential;
      param.state = returnedState;
      param.tempId = state.tempId;
    } else if (samlResponse) {
      // SAML 回跳：断言 + RelayState
      param.password = samlResponse;
      param.state = payload.get('RelayState') ?? '';
    } else {
      throw new Error(t('auth.callbackPage.invalidContext'));
    }

    // 授权策略来自当前应用，并非可忽略的品牌设置。加载失败时禁止继续提交。
    const group = await authStore.loadGroupApplication(state.groupName, clientId);
    const app = group?.defaultApplication;
    if (!app || (state.type !== 'bind' && state.applicationId != null && state.applicationId !== app.id)) {
      throw new Error(t('auth.callbackPage.applicationUnavailable'));
    }

    const protocolRouteClientId = typeof state.protocolRouteClientId === 'string' ? state.protocolRouteClientId : undefined;
    const result = await authStore.authLogin(param, search, {
      defaultLoginRoute: state.defaultLoginRoute === true,
      protocolRouteClientId,
      sessionGroup: typeof state.sessionGroup === 'string' ? state.sessionGroup : undefined,
    });
    if (result?.requireMfa) {
      await router.push({ name: 'MfaVerify' });
    }
  } catch (error) {
    authStore.callbackState = {};
    failed.value = true;
    failMessage.value = error instanceof Error
      ? error.message
      : t('auth.callbackPage.signInFailed');
  } finally {
    loading.value = false;
  }
}

function goLogin() {
  void router.replace('/auth/login');
}

onMounted(() => {
  void handleCallback();
});
</script>

<template>
  <div class="callback">
    <div class="callback__head">
      <h1 class="callback__title">{{ t('page.authCallback') }}</h1>
    </div>

    <div v-if="loading" class="callback__loading">
      <NSpin size="large" />
      <p class="callback__hint">{{ t('auth.callbackPage.signingIn') }}</p>
    </div>

    <NResult
      v-else-if="failed"
      status="error"
      :title="t('auth.callbackPage.failedTitle')"
      :description="failMessage"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <NResult
      v-else
      status="success"
      :title="t('auth.loginSuccess')"
      :description="t('auth.callbackPage.redirecting')"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>
  </div>
</template>

<style lang="scss" scoped>
.callback {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.callback__head {
  text-align: center;
}

.callback__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.callback__loading {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 40px 0;
}

.callback__hint {
  margin: 0;
  color: var(--app-text-muted);
  font-size: 12px;
}
</style>
