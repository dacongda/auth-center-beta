<script lang="ts" setup>
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NAlert, NButton, NCard, NFlex, NRadio, NRadioGroup, NResult, NSpin, NTag } from 'naive-ui';

import { ApiError, http } from '@/api/client';
import { t } from '@/locales';
import { formatAmount } from '@/utils/currency';
import { isHttpUrl } from '@/utils/url';

import type { PayOrderCreated, PayProduct, PayProvider } from './types';

const route = useRoute();
const router = useRouter();
const publicId = computed(() => typeof route.params.publicId === 'string' ? route.params.publicId : '');
const loading = ref(true);
const failed = ref(false);
const loadError = ref('');
const paying = ref(false);
const payError = ref('');
const product = ref<PayProduct | null>(null);
const providerId = ref<number | null>(null);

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

async function load() {
  if (!publicId.value) {
    loading.value = false;
    failed.value = true;
    loadError.value = '';
    return;
  }
  loading.value = true;
  failed.value = false;
  loadError.value = '';
  payError.value = '';
  product.value = null;
  providerId.value = null;
  try {
    const data = await http.get<PayProduct>(`/pay/products/${encodeURIComponent(publicId.value)}`);
    if (data) product.value = { ...data, providers: Array.isArray(data.providers) ? data.providers : [] };
  } catch (error) {
    failed.value = true;
    loadError.value = error instanceof ApiError && error.message ? error.message : t('pay.unavailable');
  } finally {
    loading.value = false;
  }
}

watch(publicId, () => void load(), { immediate: true });

async function pay() {
  if (!product.value || providerId.value === null || paying.value) return;
  paying.value = true;
  payError.value = '';
  try {
    const order = await http.post<PayOrderCreated>(
      `/pay/products/${encodeURIComponent(publicId.value)}/orders`,
      { providerId: providerId.value },
    );
    if (!isHttpUrl(order?.checkoutUrl)) {
      payError.value = t('pay.invalidCheckoutUrl');
      return;
    }
    window.location.href = order.checkoutUrl;
  } catch (error) {
    payError.value = error instanceof ApiError && error.message ? error.message : t('pay.requestFailed');
  } finally {
    paying.value = false;
  }
}
</script>

<template>
  <div class="pay-page">
    <NFlex justify="space-between" align="center" class="pay-page__head">
      <h1 class="pay-page__title">{{ t('pay.productDetailTitle') }}</h1>
      <NButton text @click="router.push({ name: 'PayProducts' })">{{ t('pay.backToProducts') }}</NButton>
    </NFlex>
    <NSpin v-if="loading" :description="t('common.loading')" />
    <NResult v-else-if="failed || !product" status="error" :title="t('pay.unavailable')" :description="loadError">
      <template #footer>
        <NButton @click="load">{{ t('pay.retry') }}</NButton>
      </template>
    </NResult>
    <NCard v-else>
      <h2 class="pay-product__name">{{ product.name }}</h2>
      <p v-if="product.description" class="pay-product__desc">{{ product.description }}</p>
      <p class="pay-product__amount">{{ formatAmount(product.amountMinor, product.currency) }}</p>
      <h3 class="pay-section-title">{{ t('pay.chooseProvider') }}</h3>
      <NRadioGroup v-if="product.providers.length" v-model:value="providerId" class="pay-provider-list">
        <NFlex vertical :size="10">
          <NRadio v-for="provider in product.providers" :key="provider.id" :value="provider.id">
            <span class="pay-provider__name">{{ providerLabel(provider) }}</span>
            <NTag size="small" :bordered="false">{{ channelLabel(provider.channel) }}</NTag>
          </NRadio>
        </NFlex>
      </NRadioGroup>
      <p v-else class="pay-muted">{{ t('pay.noProviders') }}</p>
      <NAlert v-if="payError" class="pay-alert" type="error" :bordered="false">
        {{ payError }}
      </NAlert>
      <NButton
        class="pay-submit" type="primary" block
        :disabled="providerId === null || paying" :loading="paying" @click="pay"
      >
        {{ t('pay.pay') }}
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

.pay-product__name {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}

.pay-product__desc {
  margin: 8px 0 0;
  color: var(--app-text-muted);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.pay-product__amount {
  margin: 14px 0;
  font-size: 22px;
  font-weight: 600;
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

.pay-submit {
  margin-top: 20px;
}
</style>
