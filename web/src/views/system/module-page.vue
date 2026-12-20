<script lang="ts" setup>
import type { DataTableColumns } from 'naive-ui';

import { computed, h, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useDocumentVisibility } from '@vueuse/core';
import { NAlert, NButton, NFlex, NInput, NPopconfirm, NResult, NSelect, NSpin, NTab, NTabs, NTag } from 'naive-ui';
import { z } from 'zod';

import { ApiError, http } from '@/api/client';
import AppIcon from '@/components/AppIcon.vue';
import AppPage from '@/components/AppPage.vue';
import AppTable from '@/components/AppTable.vue';
import { t } from '@/locales';
import { useAccessStore } from '@/stores/access';
import { useFeaturesStore } from '@/stores/features';
import { formatAmount } from '@/utils/currency';
import { formatDateTime } from '@/utils/format';
import { toast } from '@/utils/toast';

import PaymentProductForm from './payment-product-form.vue';
import PaymentProviderForm from './payment-provider-form.vue';
import { orderSchema, usePaymentOrders } from './use-payment-orders';

/** 后端会省略 null 属性；可空文本缺失时回退为空串，避免整页解析失败。 */
const nullableText = () => z.string().nullable().default('').transform(value => value ?? '');

const providerSchema = z.object({
  id: z.number().int(),
  name: z.string().default(''),
  displayName: nullableText(),
  channel: z.enum(['Stripe', 'PayPal', 'WeChatPay', 'Alipay']),
  merchant: nullableText(),
  configured: z.boolean().default(false),
  applicationId: z.number().int().nullable().default(null),
  applicationName: z.string().nullable().default(null),
  callbackUrl: nullableText(),
});
const eventSchema = z.object({
  id: z.number().int(),
  channel: z.string(),
  providerName: z.string(),
  applicationName: z.string(),
  eventId: z.string(),
  eventType: z.string(),
  transactionId: z.string(),
  receivedAt: z.string(),
});
const productSchema = z.object({
  id: z.number().int(),
  publicId: z.string(),
  applicationId: z.number().int(),
  applicationName: z.string().nullable().default(null),
  name: z.string(),
  description: z.string(),
  amountMinor: z.number().int(),
  currency: z.string(),
  providerIds: z.array(z.number().int()),
  enabled: z.boolean(),
  defaultReturnMode: z.enum(['APP_TICKET', 'CENTER_RESULT']),
  defaultReturnUrl: z.string(),
  notifyUrl: z.string(),
});
const appSchema = z.object({
  id: z.number().int(),
  name: z.string(),
  displayName: nullableText(),
  clientId: z.string(),
});
type Provider = z.infer<typeof providerSchema>;
type PaymentEvent = z.infer<typeof eventSchema>;
type Product = z.infer<typeof productSchema>;
type PaymentApp = z.infer<typeof appSchema>;

const route = useRoute();
const router = useRouter();
const access = useAccessStore();
const features = useFeaturesStore();
const visibility = useDocumentVisibility();
const version = features.payment?.version;
const verified = ref(false);
type PaymentTab = 'providers' | 'events' | 'products' | 'orders';
const TAB_PATHS: Record<PaymentTab, string> = {
  providers: '/payment/providers',
  events: '/payment/events',
  products: '/payment/products',
  orders: '/payment/orders',
};
function tabFromPath(path: string): PaymentTab {
  const normalized = path.replace(/\/+$/, '');
  if (normalized === '/payment/events') return 'events';
  if (normalized === '/payment/products') return 'products';
  if (normalized === '/payment/orders') return 'orders';
  return 'providers';
}
const tab = ref<PaymentTab>('providers');
const refreshKey = ref(0);
const loading = ref(false);
const loadError = ref(false);
const providers = ref<Provider[]>([]);
const events = ref<PaymentEvent[]>([]);
const products = ref<Product[]>([]);
const orders = usePaymentOrders(() => refreshKey.value++, channelName);
const apps = ref<PaymentApp[]>([]);
// undefined 关闭，null 新增，已有记录则编辑。
const editor = ref<Provider | null>();
const productEditor = ref<Product | null>();
const deleting = ref<number | null>(null);
const deletingProduct = ref<number | null>(null);

watch(() => route.path, path => {
  tab.value = tabFromPath(path);
}, { immediate: true });

function onTabChange(value: string | number) {
  const next = String(value) as PaymentTab;
  if (!Object.prototype.hasOwnProperty.call(TAB_PATHS, next)) return;
  if (tab.value !== next) tab.value = next;
  const target = TAB_PATHS[next];
  if (route.path.replace(/\/+$/, '') !== target) void router.replace({ path: target, force: true });
}

// 版本变更也撤销旧页面。401 和登出由统一会话流程负责导航。
watch(() => features.paymentReady && features.payment?.version === version, valid => {
  if (valid) return;
  verified.value = false;
  editor.value = undefined;
  productEditor.value = undefined;
  if (access.accessToken && router.currentRoute.value.name === 'Payment') {
    void router.replace({ name: 'Forbidden' });
  }
}, { immediate: true });

// 首次加载已由守卫复核；隐藏时移除数据，再次可见时先复核再请求当前页签。
watch(visibility, async (state, previous, onCleanup) => {
  verified.value = false;
  if (state !== 'visible') return;
  let active = true;
  let timer: number | undefined;
  onCleanup(() => {
    active = false;
    window.clearInterval(timer);
  });
  if (previous) await features.refresh();
  if (!active || !features.paymentReady || features.payment?.version !== version) return;
  verified.value = true;
  timer = window.setInterval(() => void features.refresh(), 25_000);
}, { immediate: true });

watch([verified, tab, refreshKey], async ([visible, current], _, onCleanup) => {
  providers.value = [];
  events.value = [];
  products.value = [];
  orders.items = [];
  orders.total = 0;
  apps.value = [];
  if (!visible) return;
  loadError.value = false;
  loading.value = true;
  const controller = new AbortController();
  const { signal } = controller;
  onCleanup(() => controller.abort());
  try {
    if (current === 'orders') {
      const data = await http.get<{ version: number; total: number; items: unknown }>('/modules/payment/orders', {
        params: orders.params, signal,
      });
      if (signal.aborted) return;
      if (data?.version !== version) {
        features.clear();
      } else {
        orders.items = orderSchema.array().parse(data.items);
        orders.total = data.total;
      }
    } else if (current === 'products') {
      const [productData, appData, providerData] = await Promise.all([
        http.get<{ version: number; items: unknown }>('/modules/payment/products', { signal }),
        http.get<unknown>('/modules/payment/apps', { signal }),
        http.get<{ version: number; items: unknown }>('/modules/payment/providers', { signal }),
      ]);
      if (signal.aborted) return;
      if (productData?.version !== version || providerData?.version !== version) {
        features.clear();
      } else {
        products.value = productSchema.array().parse(productData.items);
        apps.value = appSchema.array().parse(appData);
        providers.value = providerSchema.array().parse(providerData.items);
      }
    } else {
      const data = await http.get<{ version: number; items: unknown }>(`/modules/payment/${current}`, { signal });
      if (signal.aborted) return;
      if (data?.version !== version) {
        features.clear();
      } else if (current === 'providers') {
        providers.value = providerSchema.array().parse(data.items);
      } else {
        events.value = eventSchema.array().parse(data.items);
      }
    }
  } catch (error) {
    if (signal.aborted) return;
    if (error instanceof ApiError && [401, 403, 404].includes(error.code)) {
      features.clear();
    } else {
      // 解析失败、网络抖动或服务端异常保留功能状态，在当前页提供重试。
      loadError.value = true;
    }
  } finally {
    if (!signal.aborted) loading.value = false;
  }
}, { immediate: true });

function channelName({ channel }: { channel: string }) {
  if (channel === 'Alipay') return t('payment.alipay');
  if (channel === 'WeChatPay') return t('payment.wechatPay');
  return channel;
}

const channelOptions = computed(() => providerSchema.shape.channel.options.map(channel => ({
  value: channel, label: channelName({ channel }),
})));

function onSaved() {
  editor.value = undefined;
  toast.success(t('common.success'));
  refreshKey.value++;
}

async function removeProvider(id: number) {
  if (!verified.value || deleting.value !== null) return;
  deleting.value = id;
  try {
    await http.delete(`/modules/payment/providers/${id}`);
    onSaved();
  } catch {
    // 请求错误已由客户端提示。
  } finally {
    deleting.value = null;
  }
}

function onProductSaved() {
  productEditor.value = undefined;
  toast.success(t('common.success'));
  refreshKey.value++;
}

async function removeProduct(id: number) {
  if (!verified.value || deletingProduct.value !== null) return;
  deletingProduct.value = id;
  try {
    await http.delete(`/modules/payment/products/${id}`);
    onProductSaved();
  } catch {
    // 请求错误已由客户端提示。
  } finally {
    deletingProduct.value = null;
  }
}

function productProviderNames(row: Product) {
  const names = row.providerIds
    .map(id => providers.value.find(provider => provider.id === id)?.name)
    .filter((name): name is string => !!name);
  return names.length ? names.join(', ') : '—';
}

async function copyCallback(url: string) {
  try {
    await navigator.clipboard.writeText(url);
    toast.success(t('common.copied'));
  } catch {
    toast.error(t('payment.copyFailed'));
  }
}

const providerColumns = computed<DataTableColumns<Provider>>(() => [
  { key: 'name', title: t('common.name'), minWidth: 130 },
  { key: 'displayName', title: t('payment.displayName'), minWidth: 130, render: row => row.displayName || '—' },
  { key: 'channel', title: t('payment.channel'), width: 130, render: channelName },
  { key: 'merchant', title: t('payment.merchant'), minWidth: 140, render: row => row.merchant || '—' },
  {
    key: 'configured', title: t('payment.status'), width: 150,
    render: row => h(NTag, { size: 'small', type: row.configured ? 'success' : 'warning' },
      () => row.configured ? t('payment.configured') : t('payment.pending')),
  },
  {
    key: 'applicationName', title: t('payment.boundApplication'), minWidth: 150,
    render: row => row.applicationName || t('payment.unbound'),
  },
  {
    key: 'callbackUrl', title: t('payment.callbackUrl'), minWidth: 300,
    render: ({ applicationId, callbackUrl }) => applicationId === null || !callbackUrl ? '—'
      : h('span', { style: { overflowWrap: 'anywhere' } }, callbackUrl),
  },
  {
    key: 'action', title: t('common.actions'), align: 'center', fixed: 'right', width: 270,
    render: row => h(NFlex, { justify: 'center', align: 'center' }, () => [
      h(NButton, {
        text: true, type: 'primary', disabled: deleting.value !== null, onClick: () => { editor.value = row; },
      }, () => t('common.edit')),
      row.applicationId !== null && row.callbackUrl ? h(NButton, {
        text: true, type: 'primary', title: t('payment.callbackUrl'), onClick: () => copyCallback(row.callbackUrl),
      }, () => t('common.copy')) : null,
      h(NButton, {
        text: true, type: 'primary',
        onClick: () => router.push(row.applicationId === null
          ? { name: 'Applications' } : { name: 'EditApplication', params: { id: row.applicationId } }),
      }, () => row.applicationId === null ? t('menu.applications') : t('menu.applicationEdit')),
      h(NPopconfirm, { onPositiveClick: () => removeProvider(row.id) }, {
        default: () => t('payment.deleteConfirm', { name: row.name }),
        trigger: () => h(NButton, {
          text: true, type: 'error', loading: deleting.value === row.id, disabled: deleting.value !== null,
        }, () => t('common.delete')),
      }),
    ]),
  },
]);

const eventColumns = computed<DataTableColumns<PaymentEvent>>(() => [
  { key: 'receivedAt', title: t('payment.receivedAt'), width: 185, render: row => formatDateTime(row.receivedAt) },
  { key: 'providerName', title: t('payment.provider'), minWidth: 140 },
  { key: 'channel', title: t('payment.channel'), width: 150, render: channelName },
  { key: 'applicationName', title: t('payment.application'), minWidth: 130 },
  { key: 'eventType', title: t('payment.eventType'), minWidth: 180 },
  { key: 'eventId', title: t('payment.eventId'), minWidth: 180 },
  { key: 'transactionId', title: t('payment.transactionId'), minWidth: 180, render: row => row.transactionId || '—' },
]);

const productColumns = computed<DataTableColumns<Product>>(() => [
  { key: 'name', title: t('common.name'), minWidth: 140 },
  {
    key: 'applicationName', title: t('payment.application'), minWidth: 130,
    render: row => row.applicationName || '—',
  },
  {
    key: 'amount', title: t('payment.amount'), minWidth: 120,
    render: row => formatAmount(row.amountMinor, row.currency),
  },
  { key: 'currency', title: t('payment.currency'), width: 90 },
  {
    key: 'providers', title: t('payment.providers'), minWidth: 150,
    render: row => productProviderNames(row),
  },
  {
    key: 'enabled', title: t('common.status'), width: 110,
    render: row => h(NTag, { size: 'small', type: row.enabled ? 'success' : 'default' },
      () => row.enabled ? t('common.enabled') : t('common.disabled')),
  },
  {
    key: 'defaultReturnMode', title: t('payment.returnMode'), minWidth: 140,
    render: row => row.defaultReturnMode === 'APP_TICKET'
      ? t('payment.returnModeAppTicket') : t('payment.returnModeCenterResult'),
  },
  {
    key: 'action', title: t('common.actions'), align: 'center', fixed: 'right', width: 160,
    render: row => h(NFlex, { justify: 'center', align: 'center' }, () => [
      h(NButton, {
        text: true, type: 'primary', disabled: deletingProduct.value !== null,
        onClick: () => { productEditor.value = row; },
      }, () => t('common.edit')),
      h(NPopconfirm, { onPositiveClick: () => removeProduct(row.id) }, {
        default: () => t('payment.deleteProductConfirm', { name: row.name }),
        trigger: () => h(NButton, {
          text: true, type: 'error', loading: deletingProduct.value === row.id,
          disabled: deletingProduct.value !== null,
        }, () => t('common.delete')),
      }),
    ]),
  },
]);
</script>

<template>
  <AppPage auto-content-height :title="t('menu.payment')">
    <template #extra>
      <NFlex align="center" :gap="8">
        <NTag type="warning" size="small">
          {{ t('payment.experimental') }} · {{ t('payment.experimentalVersion') }}
        </NTag>
        <NButton :loading="loading" :disabled="!verified" @click="refreshKey++">{{ t('common.refresh') }}</NButton>
      </NFlex>
    </template>
    <div v-if="verified" class="payment-content">
      <NAlert type="warning" :bordered="false">{{ t('payment.experimentalNotice') }}</NAlert>
      <NTabs :value="tab" type="line" @update:value="onTabChange">
        <NTab name="providers">
          <span class="pay-tab"><AppIcon icon="provider" :size="16" />{{ t('payment.providers') }}</span>
        </NTab>
        <NTab name="events">
          <span class="pay-tab"><AppIcon icon="link" :size="16" />{{ t('payment.events') }}</span>
        </NTab>
        <NTab name="products">
          <span class="pay-tab"><AppIcon icon="package" :size="16" />{{ t('payment.products') }}</span>
        </NTab>
        <NTab name="orders">
          <span class="pay-tab"><AppIcon icon="receipt" :size="16" />{{ t('payment.orders') }}</span>
        </NTab>
      </NTabs>
      <NResult
        v-if="loadError" status="error" :title="t('payment.loadFailed')"
        :description="t('payment.loadFailedTip')"
      >
        <template #footer>
          <NButton @click="refreshKey++">{{ t('payment.retry') }}</NButton>
        </template>
      </NResult>
      <template v-else>
        <AppTable
          v-if="tab === 'providers'" :columns="providerColumns" :data="providers" :loading="loading"
          :title="t('common.totalItems', { count: providers.length })"
        >
          <template #toolbar>
            <NButton type="primary" :disabled="loading || deleting !== null" @click="editor = null">
              {{ t('payment.addProvider') }}
            </NButton>
          </template>
        </AppTable>
        <AppTable
          v-else-if="tab === 'events'" :columns="eventColumns" :data="events" :loading="loading"
          :title="t('common.totalItems', { count: events.length })"
        />
        <AppTable
          v-else-if="tab === 'products'" :columns="productColumns" :data="products" :loading="loading"
          :title="t('common.totalItems', { count: products.length })"
        >
          <template #toolbar>
            <NButton type="primary" :disabled="loading || deletingProduct !== null" @click="productEditor = null">
              {{ t('payment.addProduct') }}
            </NButton>
          </template>
        </AppTable>
        <AppTable
          v-else :columns="orders.columns" :data="orders.items" :loading="loading" :pagination="orders.pagination"
          :title="t('common.totalItems', { count: orders.total })"
        >
          <template #toolbar>
            <NInput
              v-model:value="orders.search" clearable style="width: min(420px, 75vw)"
              :placeholder="t('payment.orderSearchPlaceholder')" @keyup.enter="orders.query"
            />
            <NSelect
              v-model:value="orders.status" clearable style="width: 150px"
              :options="orders.statusOptions" :placeholder="t('payment.orderStatus')"
            />
            <NButton @click="orders.query">{{ t('payment.query') }}</NButton>
          </template>
        </AppTable>
      </template>
    </div>
    <NSpin v-else :description="t('common.loading')" />
    <PaymentProviderForm
      v-if="editor !== undefined" :show="verified" :provider="editor" :channels="channelOptions"
      @cancel="editor = undefined" @saved="onSaved"
    />
    <PaymentProductForm
      v-if="productEditor !== undefined" :show="verified" :product="productEditor"
      :apps="apps" :providers="providers"
      @cancel="productEditor = undefined" @saved="onProductSaved"
    />
  </AppPage>
</template>

<style scoped>
.pay-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.payment-content {
  display: flex;
  flex-direction: column;
  gap: 12px;
  height: 100%;
}

.payment-content > .app-table { flex: 1; }
</style>
