<script lang="ts" setup>
import type { SelectOption } from 'naive-ui';

import type { Cert } from '@/types/models';

import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NCard,
  NDatePicker,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpin,
  useMessage,
} from 'naive-ui';
import { z } from 'zod';

import { addCertApi, getCertApi, updateCertApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';

/**
 * 证书新增 / 编辑共用。
 * 旧版用表单 schema 描述字段，这里改写为 NForm + useZodForm，
 * 字段与选项保持完全一致：类型、加密算法、Bit size、SHA 大小、有效期、证书文本域。
 */
defineOptions({ name: 'EditCert' });

const route = useRoute();
const router = useRouter();
const message = useMessage();

const certId = computed(() => (route.params.id ? Number(route.params.id) : null));
const editing = computed(() => Boolean(certId.value));

const typeOptions = computed<SelectOption[]>(() => [
  { label: t('certs.type.jwk'), value: 'jwk' },
]);
const cryptoAlgorithmOptions: SelectOption[] = [
  { label: 'RSA', value: 'RS' },
  { label: 'ECDsa', value: 'ES' },
];
const bitSizeOptions: SelectOption[] = [1024, 2048, 3072, 4096].map((value) => ({
  label: String(value),
  value,
}));
const cryptoSHASizeOptions: SelectOption[] = [256, 384, 512].map((value) => ({
  label: String(value),
  value,
}));

/** 校验规则工厂：每次校验时构建，提示文案才跟随当前语言 */
const schema = () =>
  z.object({
    bitSize: z.number({ invalid_type_error: t('certs.validation.bitSize') }),
    cryptoAlgorithm: z
      .string({ invalid_type_error: t('certs.validation.cryptoAlgorithm') })
      .min(1, t('certs.validation.cryptoAlgorithm')),
    cryptoSHASize: z.number({
      invalid_type_error: t('certs.validation.shaSize'),
    }),
    distinguishedName: z.string(),
    name: z.string().min(1, t('certs.validation.name')),
    notAfter: z.number({ invalid_type_error: t('certs.validation.notAfter') }),
    subject: z.string(),
    type: z
      .string({ invalid_type_error: t('certs.validation.type') })
      .min(1, t('certs.validation.type')),
  });

type CertFormValues = z.infer<ReturnType<typeof schema>>;

/** 默认有效期：当前时间 + 10 年（与旧版 defaultValue 一致） */
function createDefaultNotAfter(): number {
  return new Date().setFullYear(new Date().getFullYear() + 10);
}

function createEmptyValues(): CertFormValues {
  return {
    bitSize: 2048,
    cryptoAlgorithm: 'RS',
    cryptoSHASize: 256,
    distinguishedName: 'CN=www.example.com, O=Example Inc., OU=Admin',
    name: '',
    notAfter: createDefaultNotAfter(),
    subject: '',
    type: 'jwk',
  };
}

const form = useZodForm(schema, createEmptyValues());

/** 编辑时后端返回的完整证书（用于 Subject / 证书文本域展示） */
const certDetail = ref<Cert | null>(null);
const loading = ref(false);
const saving = ref(false);

const certificateText = computed(() =>
  certDetail.value?.certificate
    ? `-----BEGIN CERTIFICATE-----\n${certDetail.value.certificate}\n-----END CERTIFICATE-----`
    : '',
);

async function loadForm(): Promise<void> {
  loading.value = true;
  form.clearError();
  certDetail.value = null;
  try {
    if (certId.value) {
      // 旧版传 analyseCert=true 让后端解析 Subject / NotAfter；web 的 getCertApi
      // 只声明了 id，这里用同时满足其参数类型的方式带上额外查询参数。
      const params: { id: number } & Record<string, unknown> = {
        analyseCert: true,
        id: certId.value,
      };
      const cert = await getCertApi(params);
      certDetail.value = cert;
      form.reset({
        bitSize: Number(cert.bitSize ?? 0) || 2048,
        cryptoAlgorithm: cert.cryptoAlgorithm || 'RS',
        cryptoSHASize: Number(cert.cryptoSHASize ?? 0) || 256,
        distinguishedName: cert.distinguishedName ?? '',
        name: cert.name,
        notAfter: cert.notAfter
          ? new Date(cert.notAfter).getTime()
          : createDefaultNotAfter(),
        subject: cert.subject ?? '',
        type: cert.type || 'jwk',
      });
    } else {
      form.reset(createEmptyValues());
    }
  } finally {
    loading.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (!form.validate()) return;
  const values = form.model;

  saving.value = true;
  try {
    if (certId.value) {
      // 更新接口只接受 name / type，其余字段随表单提交以保持与旧版一致
      await updateCertApi({
        bitSize: values.bitSize,
        cryptoAlgorithm: values.cryptoAlgorithm,
        cryptoSHASize: values.cryptoSHASize,
        id: certId.value,
        name: values.name.trim(),
        type: values.type,
      });
      message.success(t('certs.form.updateSuccess'));
      await router.push({ name: 'Certs' });
    } else {
      await addCertApi({
        bitSize: values.bitSize,
        cryptoAlgorithm: values.cryptoAlgorithm,
        cryptoSHASize: values.cryptoSHASize,
        distinguishedName: values.distinguishedName.trim(),
        name: values.name.trim(),
        notAfter: new Date(values.notAfter).toISOString(),
        type: values.type,
      });
      message.success(t('certs.form.addSuccess'));
      await router.push({ name: 'Certs' });
    }
  } catch {
    // 保存失败的错误提示由请求层统一弹出
  } finally {
    saving.value = false;
  }
}

function handleReset(): void {
  void loadForm();
}

onMounted(() => {
  void loadForm();
});

// AddCert / EditCert 共用同一路由组件，参数变化时重新加载
watch(certId, () => {
  void loadForm();
});
</script>

<template>
  <AppPage :title="editing ? t('certs.form.editTitle') : t('certs.form.addTitle')">
    <template #extra>
      <NButton @click="router.back()">{{ t('common.back') }}</NButton>
    </template>

    <NCard>
      <NSpin :show="loading">
        <NForm label-placement="left" label-width="140">
          <NFormItem
            :feedback="form.feedback('name')"
            :validation-status="form.status('name')"
            :label="t('certs.form.name')"
          >
            <NInput
              v-model:value="form.model.name"
              :placeholder="t('certs.form.namePlaceholder')"
              @update:value="() => form.clearError('name')"
            />
          </NFormItem>

          <NFormItem v-if="!editing" :label="t('certs.form.distinguishedName')">
            <NInput
              v-model:value="form.model.distinguishedName"
              :placeholder="t('certs.form.distinguishedNamePlaceholder')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('type')"
            :validation-status="form.status('type')"
            :label="t('certs.form.type')"
          >
            <NSelect
              v-model:value="form.model.type"
              :options="typeOptions"
              clearable
              :placeholder="t('ui.placeholderSelect')"
              @update:value="() => form.clearError('type')"
            />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('cryptoAlgorithm')"
            :validation-status="form.status('cryptoAlgorithm')"
            :label="t('certs.form.cryptoAlgorithm')"
          >
            <NSelect
              v-model:value="form.model.cryptoAlgorithm"
              :disabled="editing"
              :options="cryptoAlgorithmOptions"
              clearable
              :placeholder="t('ui.placeholderSelect')"
            />
          </NFormItem>

          <NFormItem v-if="form.model.cryptoAlgorithm === 'RS'" :label="t('certs.form.bitSize')">
            <NSelect
              v-model:value="form.model.bitSize"
              :disabled="editing"
              :options="bitSizeOptions"
              clearable
              :placeholder="t('ui.placeholderSelect')"
            />
          </NFormItem>

          <NFormItem :label="t('certs.form.shaSize')">
            <NSelect
              v-model:value="form.model.cryptoSHASize"
              :disabled="editing"
              :options="cryptoSHASizeOptions"
              clearable
              :placeholder="t('ui.placeholderSelect')"
            />
          </NFormItem>

          <NFormItem v-if="editing" :label="t('certs.form.subject')">
            <NInput :value="form.model.subject" disabled />
          </NFormItem>

          <NFormItem
            :feedback="form.feedback('notAfter')"
            :validation-status="form.status('notAfter')"
            :label="t('certs.form.notAfter')"
          >
            <NDatePicker
              v-model:value="form.model.notAfter"
              :disabled="editing"
              format="yyyy-MM-dd HH:mm:ss"
              type="datetime"
            />
          </NFormItem>

          <NFormItem v-if="editing" :label="t('certs.form.certificate')">
            <NInput
              :value="certificateText"
              :autosize="{ minRows: 6, maxRows: 14 }"
              class="cert-text"
              readonly
              type="textarea"
            />
          </NFormItem>

          <div class="form-actions">
            <NButton @click="handleReset">{{ t('common.reset') }}</NButton>
            <NButton :loading="saving" type="primary" @click="handleSubmit">
              {{ t('common.submit') }}
            </NButton>
          </div>
        </NForm>
      </NSpin>
    </NCard>
  </AppPage>
</template>

<style lang="scss" scoped>
.cert-text :deep(.n-input__textarea-el) {
  font-family: ui-monospace, sfmono-regular, menlo, consolas, monospace;
  font-size: 12px;
  line-height: 1.6;
}
</style>
