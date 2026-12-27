<script lang="ts" setup>
import { computed, reactive, ref, watch } from 'vue';
import {
  NButton,
  NFlex,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NSelect,
  NSwitch,
} from 'naive-ui';

import { http } from '@/api/client';
import { t } from '@/locales';

interface ProductFormValue {
  id: number;
  applicationId: number;
  name: string;
  description: string;
  amountMinor: number;
  currency: string;
  providerIds: number[];
  enabled: boolean;
  defaultReturnMode: 'APP_TICKET' | 'CENTER_RESULT';
  defaultReturnUrl: string;
  notifyUrl: string;
}

interface AppOption {
  id: number;
  name: string;
  displayName: string;
}

interface ProviderOption {
  id: number;
  name: string;
  displayName: string;
  configured: boolean;
  channel: string;
  applicationId: number | null;
}

const props = defineProps<{
  show: boolean;
  product: ProductFormValue | null;
  apps: AppOption[];
  providers: ProviderOption[];
}>();
const emit = defineEmits<{ cancel: []; saved: [] }>();

const form = reactive({
  applicationId: (props.product?.applicationId ?? null) as number | null,
  name: props.product?.name ?? '',
  description: props.product?.description ?? '',
  amountMinor: (props.product?.amountMinor ?? 100) as number | null,
  currency: props.product?.currency ?? 'CNY',
  providerIds: [...(props.product?.providerIds ?? [])],
  enabled: props.product?.enabled ?? true,
  defaultReturnMode: (props.product?.defaultReturnMode ?? 'APP_TICKET') as 'APP_TICKET' | 'CENTER_RESULT',
  defaultReturnUrl: props.product?.defaultReturnUrl ?? '',
  notifyUrl: props.product?.notifyUrl ?? '',
});
const saving = ref(false);

const appOptions = computed(() => props.apps.map(app => ({
  label: app.displayName ? `${app.displayName} (${app.name})` : app.name,
  value: app.id,
})));

const availableProviders = computed(() => props.providers
  .filter(provider => provider.applicationId === form.applicationId && provider.configured)
  .filter(({ channel }) => form.currency === 'CNY' || !['Alipay', 'WeChatPay'].includes(channel))
  .filter(({ channel }) => channel !== 'WeChatPay' || (form.amountMinor ?? 0) <= 2_147_483_647));
const providerOptions = computed(() => availableProviders.value.map(provider => ({
  label: provider.displayName || provider.name,
  value: provider.id,
})));

// 切换应用、币种或金额时移除不再适用的提供商。
watch(availableProviders, () => {
  const allowed = new Set(availableProviders.value.map(provider => provider.id));
  form.providerIds = form.providerIds.filter(id => allowed.has(id));
}, { immediate: true });

const CURRENCIES = ['CNY', 'USD', 'EUR', 'GBP', 'JPY', 'HKD'];
const currencyOptions = computed(() => {
  const codes = [...CURRENCIES];
  if (form.currency && !codes.includes(form.currency)) codes.push(form.currency);
  return codes.map(code => ({ label: code, value: code }));
});

const returnModeOptions = computed(() => [
  { label: t('payment.returnModeAppTicket'), value: 'APP_TICKET' },
  { label: t('payment.returnModeCenterResult'), value: 'CENTER_RESULT' },
]);

const valid = computed(() => form.applicationId !== null
  && !!form.name.trim()
  && typeof form.amountMinor === 'number' && Number.isInteger(form.amountMinor) && form.amountMinor > 0
  && !!form.currency
  && form.providerIds.length > 0
  && (form.defaultReturnMode !== 'APP_TICKET' || !!form.defaultReturnUrl.trim())
  && (form.defaultReturnMode !== 'CENTER_RESULT' || !!form.notifyUrl.trim()));

async function save() {
  if (!props.show || saving.value || !valid.value || form.applicationId === null || form.amountMinor === null) return;
  const payload = {
    applicationId: form.applicationId,
    name: form.name.trim(),
    description: form.description.trim(),
    amountMinor: form.amountMinor,
    currency: form.currency,
    providerIds: form.providerIds,
    enabled: form.enabled,
    defaultReturnMode: form.defaultReturnMode,
    defaultReturnUrl: form.defaultReturnUrl.trim(),
    notifyUrl: form.notifyUrl.trim(),
  };
  saving.value = true;
  try {
    if (props.product) await http.put(`/modules/payment/products/${props.product.id}`, payload);
    else await http.post('/modules/payment/products', payload);
    emit('saved');
  } catch {
    // 请求错误已由客户端提示，保留表单供修正。
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <NModal
    :show="show" preset="card" :title="product ? t('payment.editProduct') : t('payment.addProduct')"
    style="width: min(620px, 94vw)" :content-style="{ maxHeight: 'calc(100dvh - 160px)', overflowY: 'auto' }"
    :closable="!saving" :close-on-esc="!saving" :mask-closable="false" @update:show="emit('cancel')"
  >
    <NForm :disabled="saving" @submit.prevent="save">
      <NFormItem :label="t('payment.application')" required>
        <NSelect
          v-model:value="form.applicationId" :options="appOptions" :disabled="saving"
          :input-props="{ 'aria-label': t('payment.application') }"
        />
      </NFormItem>
      <NFormItem :label="t('common.name')" required>
        <NInput
          v-model:value="form.name" :maxlength="160" :disabled="saving"
          :input-props="{ 'aria-label': t('common.name') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.description')">
        <NInput
          v-model:value="form.description" type="textarea" :rows="3" :maxlength="1000" :disabled="saving"
          :input-props="{ 'aria-label': t('payment.description') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.amountMinor')" required>
        <NInputNumber
          v-model:value="form.amountMinor" :min="1" :precision="0" :show-button="false"
          :disabled="saving" style="width: 100%"
          :input-props="{ 'aria-label': t('payment.amountMinor') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.currency')" required>
        <NSelect
          v-model:value="form.currency" :options="currencyOptions" :disabled="saving"
          :input-props="{ 'aria-label': t('payment.currency') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.providers')" required>
        <NSelect
          v-model:value="form.providerIds" multiple :options="providerOptions" :disabled="saving"
          :input-props="{ 'aria-label': t('payment.providers') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.productEnabled')">
        <NSwitch v-model:value="form.enabled" :disabled="saving" :aria-label="t('payment.productEnabled')" />
      </NFormItem>
      <NFormItem :label="t('payment.returnMode')" required>
        <NSelect
          v-model:value="form.defaultReturnMode" :options="returnModeOptions" :disabled="saving"
          :input-props="{ 'aria-label': t('payment.returnMode') }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.returnUrl')">
        <NInput
          v-model:value="form.defaultReturnUrl" :maxlength="1000" :disabled="saving"
          :placeholder="t('ui.placeholderInput')"
          :input-props="{ 'aria-label': t('payment.returnUrl'), autocomplete: 'off' }"
        />
      </NFormItem>
      <NFormItem :label="t('payment.notifyUrl')">
        <NInput
          v-model:value="form.notifyUrl" :maxlength="1000" :disabled="saving"
          :placeholder="t('ui.placeholderInput')"
          :input-props="{ 'aria-label': t('payment.notifyUrl'), autocomplete: 'off' }"
        />
      </NFormItem>
    </NForm>
    <template #footer>
      <NFlex justify="end">
        <NButton :disabled="saving" @click="emit('cancel')">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" :disabled="!valid" :loading="saving" @click="save">{{ t('common.save') }}</NButton>
      </NFlex>
    </template>
  </NModal>
</template>
