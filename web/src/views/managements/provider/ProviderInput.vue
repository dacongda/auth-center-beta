<script setup lang="ts">
import type { Provider } from '@/types/models';
import type { ProviderField } from './provider-data';
import { computed } from 'vue';
import { NButton, NFormItem, NGrid, NGridItem, NInput, NInputNumber, NSelect, NSpace, NSwitch } from 'naive-ui';
import { t } from '@/locales';

const props = defineProps<{ form: Provider; field: ProviderField; hasSavedSecret?: boolean; prompt?: boolean }>();
const emit = defineEmits<{ fetch: [] }>();
const keys = { id: 'Id', name: 'Name', preferredName: 'PreferredName', email: 'Email', phone: 'Phone' };
const options = computed(() => {
  const { form, field } = props;
  if (form.subType === 'OIDC' && field.name === 'tokenType') return ['id_token', 'code'];
  if (form.subType === 'S3' && field.name === 'authEndpoint') return ['Path', 'Virtual-Host'];
  return field.options;
});
</script>

<template>
  <NGrid v-if="field.name === 'userInfoMap'" cols="2" :x-gap="12">
    <NGridItem v-for="(label, key) in keys" :key="key">
      <NFormItem :label="label" label-placement="top" :show-feedback="false">
        <NInput v-if="form.userInfoMap" v-model:value="form.userInfoMap[key]" />
      </NFormItem>
    </NGridItem>
  </NGrid>
  <NSwitch v-else-if="field.name === 'enableSSL'" :value="!!form.enableSSL" @update:value="form.enableSSL = $event" />
  <NInputNumber
    v-else-if="field.name === 'port' || field.name === 'certId'"
    v-model:value="form[field.name]"
    :min="1"
    :max="field.name === 'port' ? (form.type === 'Captcha' ? 10 : 65535) : 2147483647"
    :precision="0"
    :placeholder="field.placeholder"
  />
  <NInput
    v-else-if="field.name === 'clientSecret'"
    v-model:value="form.clientSecret"
    type="password"
    autocomplete="new-password"
    :placeholder="hasSavedSecret ? t('providers.form.keepSecret') : field.placeholder"
  />
  <NSelect
    v-else-if="options"
    v-model:value="form[field.name]"
    :placeholder="field.placeholder"
    :options="options?.map(value => ({ label: value, value }))"
  />
  <NSpace v-else-if="!prompt && field.name === 'configureUrl' && ['SAML', 'OIDC'].includes(form.subType)" class="w-full" :wrap="false">
    <NInput v-model:value="form.configureUrl" :placeholder="field.placeholder" />
    <NButton secondary type="primary" @click="emit('fetch')">
      {{ form.subType === 'SAML' ? t('providers.form.fetchMetadata') : t('providers.form.fetchConfig') }}
    </NButton>
  </NSpace>
  <NInput
    v-else
    v-model:value="form[field.name]"
    :placeholder="field.placeholder ?? (field.placeholderKey ? t(field.placeholderKey) : undefined)"
    :type="field.type === 'textarea' || (form.type === 'Email' && ['body', 'linkBody'].includes(field.name)) ? 'textarea' : 'text'"
    :rows="prompt ? 3 : form.type === 'Email' ? 10 : 8"
  />
</template>
