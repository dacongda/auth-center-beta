<script lang="ts" setup>
import { onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';

import { NButton, NCard, NEmpty, NFlex, NResult, NSpin } from 'naive-ui';

import { ApiError, http } from '@/api/client';
import { t } from '@/locales';
import { formatAmount } from '@/utils/currency';

import type { PayProduct } from './types';

const router = useRouter();
const loading = ref(true);
const failed = ref(false);
const loadError = ref('');
const products = ref<PayProduct[]>([]);

async function load() {
  loading.value = true;
  failed.value = false;
  loadError.value = '';
  try {
    const data = await http.get<PayProduct[]>('/pay/products');
    products.value = Array.isArray(data) ? data : [];
  } catch (error) {
    failed.value = true;
    loadError.value = error instanceof ApiError && error.message ? error.message : t('pay.unavailable');
  } finally {
    loading.value = false;
  }
}

onMounted(load);

function open(product: PayProduct) {
  void router.push({ name: 'PayProduct', params: { publicId: product.publicId } });
}
</script>

<template>
  <div class="pay-page">
    <h1 class="pay-page__title">{{ t('pay.productsTitle') }}</h1>
    <NSpin v-if="loading" :description="t('common.loading')" />
    <NResult v-else-if="failed" status="error" :title="t('pay.unavailable')" :description="loadError">
      <template #footer>
        <NButton @click="load">{{ t('pay.retry') }}</NButton>
      </template>
    </NResult>
    <NEmpty v-else-if="!products.length" :description="t('pay.empty')" />
    <div v-else class="pay-products">
      <NCard
        v-for="product in products" :key="product.publicId" class="pay-product-card"
        hoverable @click="open(product)"
      >
        <NFlex justify="space-between" align="center" :wrap="false">
          <div class="pay-product-card__body">
            <h2 class="pay-product-card__name">{{ product.name }}</h2>
            <p v-if="product.description" class="pay-product-card__desc">{{ product.description }}</p>
          </div>
          <NFlex vertical align="end" :size="8">
            <strong class="pay-product-card__amount">{{ formatAmount(product.amountMinor, product.currency) }}</strong>
            <NButton type="primary" size="small" @click.stop="open(product)">
              {{ t('pay.buy') }}
            </NButton>
          </NFlex>
        </NFlex>
      </NCard>
    </div>
  </div>
</template>

<style lang="scss" scoped>
.pay-page__title {
  margin: 0 0 16px;
  font-size: 20px;
  font-weight: 600;
}

.pay-products {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.pay-product-card {
  cursor: pointer;
}

.pay-product-card__body {
  min-width: 0;
}

.pay-product-card__name {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
}

.pay-product-card__desc {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.pay-product-card__amount {
  font-size: 16px;
  white-space: nowrap;
}
</style>
