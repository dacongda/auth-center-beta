<script lang="ts" setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NAlert, NButton, NCard, NFlex, NRadio, NRadioGroup, NResult, NSpin, NTag } from 'naive-ui';

import { ApiError, http } from '@/api/client';
import { t } from '@/locales';
import { formatAmount } from '@/utils/currency';
import { isHttpUrl } from '@/utils/url';

import type { PayAttempt, PayCheckout, PayProvider, PayResult } from './types';

const route = useRoute();
const router = useRouter();
const token = computed(() => typeof route.query.token === 'string' ? route.query.token : '');
const cancelled = computed(() => route.query.cancelled === '1');
const loading = ref(true);
const failed = ref(false);
const loadError = ref('');
const payError = ref('');
const pollError = ref('');
const checkout = ref<PayCheckout | null>(null);
const selectedProviderId = ref<number | null>(null);
const submitting = ref(false);
const qrCode = ref('');
const qrImage = ref('');
const redirecting = ref(false);
const waiting = ref(false);
const continueUrl = ref('');
const invalidRedirect = ref(false);
let h5Deadline = 0;
const pollTimedOut = ref(false);
const POLL_INTERVAL = 2000;
const MAX_POLL_MS = 5 * 60_000;
const MAX_POLL_COUNT = 150;
let timer: number | undefined;
let pollStartedAt = 0;
let pollCount = 0;
let qrRenderId = 0;

// 二维码依赖只在真正需要展示二维码时按需加载，避免进入公开收银台就下载整个 qrcode 包。
watch(qrCode, async (value) => {
  const renderId = ++qrRenderId;
  qrImage.value = '';
  if (!value) return;
  try {
    const module = await import('qrcode');
    const QRCode = module.default ?? module;
    const image = await QRCode.toDataURL(value, { margin: 1, width: 220 });
    if (renderId === qrRenderId) qrImage.value = image;
  } catch {
    // 由原始链接兜底。
  }
}, { immediate: true });

function stopPolling() {
  if (timer !== undefined) {
    window.clearInterval(timer);
    timer = undefined;
  }
  waiting.value = false;
}

function startPolling() {
  if (timer !== undefined || !token.value) return;
  pollTimedOut.value = false;
  waiting.value = true;
  pollStartedAt = Date.now();
  pollCount = 0;
  timer = window.setInterval(() => {
    pollCount += 1;
    if (Date.now() - pollStartedAt >= MAX_POLL_MS || pollCount >= MAX_POLL_COUNT) {
      stopPolling();
      pollTimedOut.value = true;
      return;
    }
    void pollResult();
  }, POLL_INTERVAL);
}

function isFatalPollError(error: unknown) {
  return error instanceof ApiError
    && ([400, 401, 403, 404, 410].includes(error.code) || error.code >= 500);
}

function errorText(error: unknown, fallback: string) {
  return error instanceof ApiError && error.message ? error.message : fallback;
}

async function pollResult() {
  if (!token.value) return;
  try {
    const result = await http.get<PayResult>(`/pay/checkout/${encodeURIComponent(token.value)}/result`);
    if (!token.value) return;
    pollError.value = '';
    if (result?.paid) {
      stopPolling();
      goResult();
      return;
    }
    if (result?.status && checkout.value) checkout.value.status = result.status;
    if (['FAILED', 'EXPIRED', 'CANCELLED'].includes(String(result?.status ?? '').toUpperCase())) {
      stopPolling();
    }
  } catch (error) {
    // 会话失效/权限类错误立即停止，避免每 2 秒重复请求和弹错。
    if (isFatalPollError(error)) {
      stopPolling();
      pollError.value = errorText(error, t('pay.pollFailed'));
    }
  }
}

function goResult() {
  if (!token.value) return;
  void router.replace({ name: 'PayResult', query: { token: token.value } });
}

function applyRedirect(url: string | null | undefined) {
  if (!isHttpUrl(url)) {
    continueUrl.value = '';
    invalidRedirect.value = true;
    return;
  }
  invalidRedirect.value = false;
  continueUrl.value = url;
  h5Deadline = new URL(url).origin === 'https://wx.tenpay.com' ? Date.now() + 290_000 : 0;
}

function continueToPayment() {
  if (!continueUrl.value || redirecting.value) return;
  if (!isHttpUrl(continueUrl.value)) {
    continueUrl.value = '';
    invalidRedirect.value = true;
    return;
  }
  if (h5Deadline) {
    if (Date.now() >= h5Deadline) {
      void load();
      return;
    }
    // WeChat checks the registered origin. Never send the checkout token as a referrer.
    const link = document.createElement('a');
    link.href = continueUrl.value;
    link.referrerPolicy = 'strict-origin';
    redirecting.value = true;
    link.click();
    return;
  }
  redirecting.value = true;
  window.location.href = continueUrl.value;
}

function onPageShow(event: PageTransitionEvent) {
  // 浏览器前进/后退恢复页面（bfcache）时恢复可点击状态，但不自动再次跳转。
  if (event.persisted) redirecting.value = false;
}

function applyAttempt(attempt: PayAttempt) {
  if (checkout.value && attempt.status) checkout.value.status = attempt.status;
  if (checkout.value && (attempt.qrCode || attempt.redirectUrl)) {
    checkout.value.providerId ??= selectedProviderId.value;
  }
  const status = String(attempt.status ?? checkout.value?.status ?? '').toUpperCase();
  if (status === 'PAID') {
    stopPolling();
    goResult();
    return;
  }
  if (attempt.redirectUrl) {
    applyRedirect(attempt.redirectUrl);
    stopPolling();
    return;
  }
  if (attempt.qrCode) {
    qrCode.value = attempt.qrCode;
    startPolling();
    return;
  }
  if (['FAILED', 'EXPIRED', 'CANCELLED'].includes(status)) {
    stopPolling();
    return;
  }
  startPolling();
}

async function clearCancelled() {
  if (!cancelled.value) return;
  await router.replace({ name: 'PayCheckout', query: { token: token.value } });
}

async function submitPay() {
  if (!token.value || submitting.value || !checkout.value) return;
  const providerId = checkout.value.providerId ?? selectedProviderId.value;
  if (providerId === null || providerId === undefined) return;
  submitting.value = true;
  payError.value = '';
  try {
    await clearCancelled();
    const attempt = await http.post<PayAttempt>(
      `/pay/checkout/${encodeURIComponent(token.value)}/pay`,
      { providerId },
    );
    applyAttempt(attempt ?? {});
  } catch (error) {
    payError.value = errorText(error, t('pay.requestFailed'));
  } finally {
    submitting.value = false;
  }
}

async function load() {
  stopPolling();
  loading.value = true;
  failed.value = false;
  loadError.value = '';
  payError.value = '';
  pollError.value = '';
  checkout.value = null;
  selectedProviderId.value = null;
  qrCode.value = '';
  waiting.value = false;
  redirecting.value = false;
  continueUrl.value = '';
  invalidRedirect.value = false;
  pollTimedOut.value = false;
  if (!token.value) {
    loading.value = false;
    failed.value = true;
    loadError.value = t('pay.invalidSession');
    return;
  }
  try {
    const data = await http.get<PayCheckout>(`/pay/checkout/${encodeURIComponent(token.value)}`);
    if (data) checkout.value = { ...data, providers: Array.isArray(data.providers) ? data.providers : [] };
  } catch (error) {
    loading.value = false;
    failed.value = true;
    loadError.value = errorText(error, t('pay.invalidSession'));
    return;
  }
  loading.value = false;
  const current = checkout.value;
  if (!current) return;
  const status = String(current.status ?? '').toUpperCase();
  if (status === 'PAID') {
    goResult();
    return;
  }
  if (['FAILED', 'EXPIRED', 'CANCELLED'].includes(status)) return;
  if (current.redirectUrl) {
    // 已发起过渠道支付时只展示显式按钮，不自动跳转：浏览器返回到本页不会再次被弹走。
    applyRedirect(current.redirectUrl);
    return;
  }
  if (current.qrCode) {
    qrCode.value = current.qrCode;
    if (!cancelled.value) startPolling();
    return;
  }
  if (current.providerId !== null && !cancelled.value) {
    await submitPay();
  }
}

watch(token, () => void load(), { immediate: true });
onMounted(() => window.addEventListener('pageshow', onPageShow));
onBeforeUnmount(() => {
  stopPolling();
  window.removeEventListener('pageshow', onPageShow);
});

function channelLabel(channel: string) {
  if (channel === 'Alipay') return t('payment.alipay');
  if (channel === 'WeChatPay') return t('payment.wechatPay');
  return channel;
}

function providerLabel(provider: PayProvider) {
  const name = provider.displayName?.trim() || provider.name?.trim();
  if (name) return name;
  const channel = channelLabel(provider.channel?.trim() ?? '');
  return channel || t('pay.providerFallback');
}

const providerDisplayText = computed(() => {
  const current = checkout.value;
  if (!current || current.providerId === null) return '';
  const name = typeof current.providerName === 'string' ? current.providerName.trim() : '';
  if (name) return name;
  const provider = current.providers.find(item => item.id === current.providerId);
  return provider ? providerLabel(provider) : t('pay.providerFallback');
});

const STATUS_KEYS: Record<string, string> = {
  PENDING: 'pay.statusPending',
  PAYING: 'pay.statusPaying',
  PAID: 'pay.statusPaid',
  FAILED: 'pay.statusFailed',
  EXPIRED: 'pay.statusExpired',
  CANCELLED: 'pay.statusCancelled',
};

function statusLabel(status: string) {
  const key = STATUS_KEYS[status.toUpperCase()];
  return key ? t(key) : status;
}

const displayStatus = computed(() => {
  const serverStatus = String(checkout.value?.status ?? '').toUpperCase();
  if (cancelled.value && !['PAID', 'FAILED', 'EXPIRED', 'CANCELLED'].includes(serverStatus)) return 'CANCELLED';
  return serverStatus;
});
const rawStatus = computed(() => String(checkout.value?.status ?? '').toUpperCase());
const terminalStatus = computed(() => ['FAILED', 'EXPIRED', 'CANCELLED'].includes(rawStatus.value));
const showContinueButton = computed(() => !!continueUrl.value && !redirecting.value);
const showPayButton = computed(() => {
  const current = checkout.value;
  if (!current || redirecting.value) return false;
  if (['PAID', 'FAILED', 'EXPIRED', 'CANCELLED'].includes(rawStatus.value)) return false;
  if (current.providerId === null && current.providers.length === 0) return false;
  if (continueUrl.value && !cancelled.value) return false;
  if (waiting.value && !cancelled.value) return false;
  return true;
});
const qrLink = computed(() => (/^(https?:|weixin:|alipays?:)/i.test(qrCode.value) ? qrCode.value : ''));
</script>

<template>
  <div class="pay-page">
    <NFlex justify="space-between" align="center" class="pay-page__head">
      <h1 class="pay-page__title">{{ t('pay.checkoutTitle') }}</h1>
      <NButton v-if="checkout?.mode === 'CENTER'" text @click="router.push({ name: 'PayProducts' })">
        {{ t('pay.backToProducts') }}
      </NButton>
    </NFlex>
    <NSpin v-if="loading" :description="t('common.loading')" />
    <NResult
      v-else-if="failed || !checkout" status="error"
      :title="t('pay.invalidSession')" :description="loadError"
    >
      <template #footer>
        <NButton @click="load">{{ t('pay.retry') }}</NButton>
      </template>
    </NResult>
    <NCard v-else>
      <div class="pay-summary">
        <div class="pay-summary__row">
          <span class="pay-summary__label">{{ t('pay.orderNo') }}</span>
          <span>{{ checkout.orderNo }}</span>
        </div>
        <div class="pay-summary__row">
          <span class="pay-summary__label">{{ t('pay.subject') }}</span>
          <span>{{ checkout.subject }}</span>
        </div>
        <p v-if="checkout.description" class="pay-summary__desc">{{ checkout.description }}</p>
        <div class="pay-summary__row">
          <span class="pay-summary__label">{{ t('pay.amount') }}</span>
          <strong>{{ formatAmount(checkout.amountMinor, checkout.currency) }}</strong>
        </div>
        <div class="pay-summary__row">
          <span class="pay-summary__label">{{ t('pay.status') }}</span>
          <NTag size="small">{{ statusLabel(displayStatus) }}</NTag>
        </div>
        <div v-if="checkout.providerId !== null" class="pay-summary__row">
          <span class="pay-summary__label">{{ t('pay.provider') }}</span>
          <span>{{ providerDisplayText }}</span>
        </div>
      </div>
      <template v-if="checkout.providerId === null">
        <h3 class="pay-section-title">{{ t('pay.chooseProvider') }}</h3>
        <NRadioGroup
          v-if="checkout.providers.length" v-model:value="selectedProviderId"
          class="pay-provider-list"
        >
          <NFlex vertical :size="10">
            <NRadio v-for="provider in checkout.providers" :key="provider.id" :value="provider.id">
              <span class="pay-provider__name">{{ providerLabel(provider) }}</span>
              <NTag size="small" :bordered="false">{{ channelLabel(provider.channel) }}</NTag>
            </NRadio>
          </NFlex>
        </NRadioGroup>
        <p v-else class="pay-muted">{{ t('pay.noProviders') }}</p>
      </template>
      <NAlert v-if="cancelled && !terminalStatus" class="pay-alert" type="warning" :bordered="false">
        {{ t('pay.cancelledNotice') }}
      </NAlert>
      <NAlert v-if="terminalStatus" class="pay-alert" type="warning" :bordered="false">
        {{ t('pay.terminalHint') }}
      </NAlert>
      <NAlert v-if="invalidRedirect" class="pay-alert" type="error" :bordered="false">
        {{ t('pay.invalidRedirect') }}
      </NAlert>
      <NAlert v-if="pollError" class="pay-alert" type="error" :bordered="false">
        {{ pollError }}
      </NAlert>
      <NAlert v-if="payError" class="pay-alert" type="error" :bordered="false">
        {{ payError }}
      </NAlert>
      <div v-if="qrCode && !terminalStatus" class="pay-qr">
        <p>{{ t('pay.scanToPay') }}</p>
        <img v-if="qrImage" :src="qrImage" :alt="t('pay.scanToPay')" class="pay-qr__image" />
        <a v-if="qrLink" :href="qrLink" target="_blank" rel="noopener noreferrer">{{ t('pay.qrCodeLink') }}</a>
        <code class="pay-qr__value">{{ qrCode }}</code>
        <p class="pay-muted">{{ pollTimedOut ? t('pay.pollTimeout') : t('pay.waitingPayment') }}</p>
      </div>
      <p v-else-if="redirecting" class="pay-muted">{{ t('pay.redirecting') }}</p>
      <p v-else-if="waiting && !continueUrl" class="pay-muted">
        {{ pollTimedOut ? t('pay.pollTimeout') : t('pay.waitingPayment') }}
      </p>
      <NButton
        v-if="showContinueButton" class="pay-submit" type="primary" block
        :loading="redirecting" @click="continueToPayment"
      >
        {{ t('pay.continueToPay') }}
      </NButton>
      <NButton
        v-if="showPayButton" class="pay-submit" :type="cancelled ? 'default' : 'primary'" block
        :disabled="(checkout.providerId === null && selectedProviderId === null) || submitting"
        :loading="submitting" @click="submitPay"
      >
        {{ cancelled ? t('pay.repay') : t('pay.pay') }}
      </NButton>
      <NButton
        v-if="pollError || payError || pollTimedOut" class="pay-submit" block
        @click="load"
      >
        {{ t('pay.retry') }}
      </NButton>
    </NCard>
  </div>
</template>

<style lang="scss" scoped>
.pay-page__head {
  margin-bottom: 16px;
}

.pay-page__title {
  margin: 0;
  font-size: 20px;
  font-weight: 600;
}

.pay-summary {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--app-border);
}

.pay-summary__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.pay-summary__label {
  color: var(--app-text-muted);
}

.pay-summary__desc {
  margin: 0;
  color: var(--app-text-muted);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.pay-section-title {
  margin: 18px 0 10px;
  font-size: 15px;
  font-weight: 600;
}

.pay-provider-list {
  display: block;
}

.pay-provider__name {
  margin-right: 8px;
}

.pay-muted {
  color: var(--app-text-muted);
}

.pay-alert {
  margin-top: 14px;
}

.pay-qr {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 16px;
  padding: 14px;
  text-align: center;
  background: var(--app-hover-bg);
  border-radius: 6px;
}

.pay-qr__value {
  word-break: break-all;
}

.pay-qr__image {
  align-self: center;
  width: 220px;
  height: 220px;
  background: #fff;
  border-radius: 6px;
}

.pay-submit {
  margin-top: 20px;
}
</style>
