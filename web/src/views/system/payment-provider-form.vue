<script lang="ts" setup>
import { computed, ref, watch } from 'vue';
import { NButton, NCheckbox, NFlex, NForm, NFormItem, NInput, NModal, NSelect } from 'naive-ui';

import { http } from '@/api/client';
import { t } from '@/locales';

const fields = {
  Stripe: ['AccountId', 'WebhookSecret', 'LiveMode', 'SecretKey'],
  PayPal: ['MerchantId', 'WebhookId', 'ClientId', 'ClientSecret', 'Environment'],
  WeChatPay: ['Mode', 'MerchantId', 'AppId', 'PublicKeyId', 'PublicKey', 'ApiV3Key', 'MerchantSerialNo', 'PrivateKey'],
  Alipay: ['Mode', 'SellerId', 'AppId', 'PublicKey', 'PrivateKey'],
};
type Channel = keyof typeof fields;

const props = defineProps<{
  show: boolean;
  provider: { id: number; name: string; displayName: string; channel: Channel } | null;
  channels: { value: Channel; label: string }[];
}>();
const emit = defineEmits<{ cancel: []; saved: [] }>();

const name = ref(props.provider?.name ?? '');
const displayName = ref(props.provider?.displayName ?? '');
const channel = ref<Channel>(props.provider?.channel ?? 'Stripe');
const configure = ref(!props.provider);
const settings = ref<Record<string, string>>({});
const saving = ref(false);
const valid = computed(() => !!name.value.trim() && (!configure.value
  || fields[channel.value].every(key => settings.value[key]?.trim())));

// 切换渠道或取消重新配置时，清空已填写的凭据。
watch([channel, configure], () => {
  settings.value = {};
  if (!configure.value) return;
  if (channel.value === 'Alipay') settings.value.Mode = 'Page';
  if (channel.value === 'WeChatPay') settings.value.Mode = 'Native';
  if (channel.value === 'Stripe') settings.value.LiveMode = 'false';
  if (channel.value === 'PayPal') settings.value.Environment = 'Sandbox';
}, { immediate: true });

const paymentModes = computed(() => channel.value === 'Alipay' ? [
  { label: t('payment.alipayPage'), value: 'Page' },
  { label: t('payment.alipayScan'), value: 'Precreate' },
] : [
  { label: t('payment.wechatNative'), value: 'Native' },
  { label: t('payment.wechatH5'), value: 'H5' },
]);

const modes = computed(() => [
  { label: t('payment.test'), value: 'false' },
  { label: t('payment.live'), value: 'true' },
]);
const environments = computed(() => [
  { label: t('payment.sandbox'), value: 'Sandbox' },
  { label: t('payment.live'), value: 'Live' },
]);

function inputType(key: string) {
  if (key === 'PublicKey' || key === 'PrivateKey') return 'textarea';
  return ['ClientSecret', 'WebhookSecret', 'ApiV3Key', 'SecretKey'].includes(key) ? 'password' : 'text';
}

async function save() {
  if (!props.show || saving.value || !valid.value) return;
  const payload = {
    name: name.value.trim(), displayName: displayName.value.trim(), channel: channel.value,
    ...(configure.value ? { settings: settings.value } : {}),
  };
  saving.value = true;
  try {
    if (props.provider) await http.put(`/modules/payment/providers/${props.provider.id}`, payload);
    else await http.post('/modules/payment/providers', payload);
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
    :show="show" preset="card" :title="provider ? t('payment.editProvider') : t('payment.addProvider')"
    style="width: min(560px, 94vw)" :content-style="{ maxHeight: 'calc(100dvh - 160px)', overflowY: 'auto' }"
    :closable="!saving" :close-on-esc="!saving" :mask-closable="false" @update:show="emit('cancel')"
  >
    <NForm :disabled="saving" @submit.prevent="save">
      <NFormItem :label="t('common.name')" required>
        <NInput v-model:value="name" :maxlength="128" :input-props="{ 'aria-label': t('common.name') }" />
      </NFormItem>
      <NFormItem :label="t('payment.displayName')">
        <NInput v-model:value="displayName" :maxlength="128" :input-props="{ 'aria-label': t('payment.displayName') }" />
      </NFormItem>
      <NFormItem :label="t('payment.channel')" required>
        <NSelect v-model:value="channel" :options="channels" :disabled="!!provider || saving" />
      </NFormItem>
      <NFormItem v-if="provider" :show-label="false">
        <NCheckbox v-model:checked="configure">{{ t('payment.reconfigure') }}</NCheckbox>
      </NFormItem>
      <template v-if="configure">
        <NFormItem v-for="key in fields[channel]" :key="key" :label="t(`payment.fields.${key}`)" required>
          <NSelect v-if="key === 'Mode'" v-model:value="settings[key]" :options="paymentModes" />
          <NSelect v-else-if="key === 'LiveMode'" v-model:value="settings[key]" :options="modes" />
          <NSelect v-else-if="key === 'Environment'" v-model:value="settings[key]" :options="environments" />
          <NInput
            v-else v-model:value="settings[key]" :type="inputType(key)" :rows="4"
            :placeholder="key === 'WebhookSecret' ? 'whsec_…' : t('ui.placeholderInput')"
            :input-props="{ 'aria-label': t(`payment.fields.${key}`), autocomplete: inputType(key) === 'password' ? 'new-password' : 'off' }"
          />
        </NFormItem>
      </template>
    </NForm>
    <template #footer>
      <NFlex justify="end">
        <NButton :disabled="saving" @click="emit('cancel')">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" :disabled="!valid" :loading="saving" @click="save">{{ t('common.save') }}</NButton>
      </NFlex>
    </template>
  </NModal>
</template>
