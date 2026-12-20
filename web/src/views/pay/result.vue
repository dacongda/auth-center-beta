<script lang="ts" setup>
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NAlert, NButton, NCard, NFlex, NResult, NSpin } from 'naive-ui';

import { ApiError, http } from '@/api/client';
import { t } from '@/locales';
import { isHttpUrl } from '@/utils/url';

import type { PayResult } from './types';

const route = useRoute();
const router = useRouter();
const token = computed(() => typeof route.query.token === 'string' ? route.query.token : '');
const loading = ref(true);
const failed = ref(false);
const loadError = ref('');
const pollError = ref('');
const result = ref<PayResult | null>(null);
const redirecting = ref(false);
const timedOut = ref(false);
const notificationTimedOut = computed(() => result.value?.paid && result.value.notificationTimedOut);
const pendingNotification = computed(() => result.value?.paid && result.value.notificationPending && !notificationTimedOut.value);
const failedStatus = computed(() => ['FAILED', 'EXPIRED', 'CANCELLED']
  .includes(String(result.value?.status ?? '').toUpperCase()));
const appUrl = computed(() => {
  const url = result.value?.redirectUrl;
  return result.value?.paid && isHttpUrl(url) ? url : '';
});
const POLL_INTERVAL = 2000;
const MAX_POLL_MS = 5 * 60_000;
const MAX_POLL_COUNT = 150;
let timer: number | undefined;
let refreshing = false;
let pollStartedAt = 0;
let pollCount = 0;

function stopPolling() {
  if (timer === undefined) return;
  window.clearInterval(timer);
  timer = undefined;
}

function shouldPoll() {
  if (!token.value || failed.value || failedStatus.value || pollError.value || !result.value) return false;
  return !result.value.paid || pendingNotification.value;
}

function returnToApp() {
  if (appUrl.value) window.location.href = appUrl.value;
}

function startPolling() {
  stopPolling();
  if (!shouldPoll()) return;
  timedOut.value = false;
  pollStartedAt = Date.now();
  pollCount = 0;
  timer = window.setInterval(() => {
    pollCount += 1;
    if (Date.now() - pollStartedAt >= MAX_POLL_MS || pollCount >= MAX_POLL_COUNT) {
      stopPolling();
      timedOut.value = true;
      return;
    }
    void refresh();
  }, POLL_INTERVAL);
}

function isFatalPollError(error: unknown) {
  return error instanceof ApiError
    && ([400, 401, 403, 404, 410].includes(error.code) || error.code >= 500);
}

function errorText(error: unknown, fallback: string) {
  return error instanceof ApiError && error.message ? error.message : fallback;
}

async function refresh() {
  if (!token.value || refreshing) return;
  refreshing = true;
  try {
    const data = await http.get<PayResult>(`/pay/checkout/${encodeURIComponent(token.value)}/result`);
    if (!token.value) return;
    if (data) {
      result.value = data;
      failed.value = false;
      pollError.value = '';
      if (!shouldPoll()) {
        stopPolling();
        timedOut.value = false;
        // 应用未确认时仅提供手动返回，回跳地址始终由结果接口给出。
        if (appUrl.value && !notificationTimedOut.value) {
          redirecting.value = true;
          returnToApp();
        }
      }
    }
  } catch (error) {
    if (!result.value) {
      failed.value = true;
      loadError.value = errorText(error, t('pay.pollFailed'));
    }
    if (isFatalPollError(error)) {
      stopPolling();
      pollError.value = errorText(error, t('pay.pollFailed'));
    }
  } finally {
    refreshing = false;
    loading.value = false;
  }
}

async function loadAndPoll() {
  await refresh();
  startPolling();
}

async function retryPolling() {
  if (!token.value) return;
  timedOut.value = false;
  pollError.value = '';
  await loadAndPoll();
}

watch(token, () => {
  stopPolling();
  loading.value = true;
  failed.value = false;
  loadError.value = '';
  pollError.value = '';
  result.value = null;
  redirecting.value = false;
  timedOut.value = false;
  if (!token.value) {
    loading.value = false;
    failed.value = true;
    loadError.value = t('pay.invalidSession');
    return;
  }
  void loadAndPoll();
}, { immediate: true });

onBeforeUnmount(stopPolling);

const STATUS_KEYS: Record<string, string> = {
  PENDING: 'pay.statusPending',
  PAYING: 'pay.statusPaying',
  PAID: 'pay.statusPaid',
  FAILED: 'pay.statusFailed',
  EXPIRED: 'pay.statusExpired',
  CANCELLED: 'pay.statusCancelled',
};

const statusText = computed(() => {
  if (notificationTimedOut.value) return t('pay.notificationTimedOut');
  if (pendingNotification.value) return t('pay.notificationPending');
  if (result.value?.paid) return t('pay.paid');
  const status = String(result.value?.status ?? '').toUpperCase();
  const key = STATUS_KEYS[status];
  return key ? t(key) : (status || t('common.unknown'));
});

const descriptionText = computed(() => {
  if (timedOut.value) return t('pay.pollTimeout');
  if (result.value?.paid || failedStatus.value) return '';
  return t('pay.waitingPayment');
});
</script>

<template>
  <div class="pay-page">
    <h1 class="pay-page__title">{{ t('pay.resultTitle') }}</h1>
    <NSpin v-if="loading && !result" :description="t('common.loading')" />
    <NResult
      v-else-if="failed || !result" status="error"
      :title="t('pay.invalidSession')" :description="loadError"
    >
      <template #footer>
        <NButton @click="retryPolling">{{ t('pay.retry') }}</NButton>
      </template>
    </NResult>
    <NCard v-else>
      <NResult
        :status="notificationTimedOut ? 'warning' : result.paid ? 'success' : failedStatus ? 'error' : 'info'"
        :title="statusText"
        :description="descriptionText"
      >
        <template #footer>
          <NFlex vertical align="center" :size="10">
            <p v-if="redirecting" class="pay-muted">{{ t('pay.returningToApp') }}</p>
            <p v-if="result.paid && result.redirectUrl && !appUrl" class="pay-error">{{ t('pay.invalidRedirect') }}</p>
            <NButton v-if="notificationTimedOut && appUrl" type="primary" @click="returnToApp">
              {{ t('pay.backToApp') }}
            </NButton>
            <NAlert v-if="pollError" type="error" :bordered="false" class="pay-alert">
              {{ pollError }}
            </NAlert>
            <NButton v-if="timedOut || pollError" @click="retryPolling">{{ t('pay.retry') }}</NButton>
            <NButton v-if="result.mode === 'CENTER'" @click="router.push({ name: 'PayProducts' })">
              {{ t('pay.backToProducts') }}
            </NButton>
          </NFlex>
        </template>
      </NResult>
    </NCard>
  </div>
</template>

<style lang="scss" scoped>
.pay-page__title {
  margin: 0 0 16px;
  font-size: 20px;
  font-weight: 600;
}

.pay-muted {
  margin: 0;
  color: var(--app-text-muted);
}

.pay-error {
  margin: 0;
  color: var(--app-danger, #d03050);
}

.pay-alert {
  width: 100%;
  text-align: left;
}
</style>
