<script lang="ts" setup>
import type { ProviderField } from './provider-data';
import type { Provider } from '@/types/models';

import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NCard,
  NForm,
  NFormItem,
  NModal,
  NInput,
  NResult,
  NSelect,
  NSpace,
  NSpin,
  useMessage,
} from 'naive-ui';

import {
  addProviderApi,
  getProviderApi,
  testCaptchaApi,
  testSendEmailApi,
  testSendSmsApi,
  updateProviderApi,
} from '@/api';
import AppPage from '@/components/AppPage.vue';
import Captcha from '@/components/Captcha.vue';
import { t } from '@/locales';

import {
  DefaultEmailTemplate,
  getProviderTypeOptions,
  providerFieldArray,
  providerFields,
  providerFormValues,
  providerTypes,
} from './provider-data';
import ProviderInput from './ProviderInput.vue';
import { prepareTemplate, parseProviderTemplate } from './provider-template';

/**
 * 身份提供者新增 / 编辑。
 * 不同「类型 + 子类型」组合展示不同的配置字段，字段顺序见 provider-data.ts。
 */
defineOptions({ name: 'EditProvider' });

const route = useRoute();
const router = useRouter();
const message = useMessage();

const providerId = computed(() =>
  route.params.id ? Number(route.params.id) : null,
);

const initial: Provider = { name: '', subType: 'SMTP', type: 'Email' };
const form = ref<Provider>(initial);
const formKey = ref(0);
const loadState = ref<'loading' | 'ready' | 'failed'>('loading');
const retry = ref(0);
const saving = ref(false);
const sending = ref(false);
const testDestination = ref('');
const drafts = new Map<string, { form: Provider; fields: ProviderField[]; template: string }>();
let snapshot: Provider = initial;
function hasSecret(target: Provider) {
  return target.type === snapshot.type && target.subType === snapshot.subType && !!snapshot.hasClientSecret;
}
const hasSavedSecret = computed(() => hasSecret(form.value));
const pending = ref<(ReturnType<typeof prepareTemplate> & { filename: string }) | null>(null);

const fieldList = ref<ProviderField[]>([]);
const fileInput = ref<HTMLInputElement>();
const templateName = ref('');

function fieldLabel(field: ProviderField) {
  return field.label ?? (field.labelKey ? t(field.labelKey) : field.name);
}

function resetFields() {
  fieldList.value = providerFields(form.value);
  templateName.value = '';
  formKey.value++;
}

async function importTemplate(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  const target = form.value;
  try {
    if (!/\.json$/i.test(file.name) || file.size > 256 * 1024) throw new Error();
    const template = parseProviderTemplate(await file.text());
    if (form.value !== target || saving.value) return;
    const { type, subType } = template;
    const source = target.type === type && target.subType === subType
      ? target : drafts.get(`${type}:${subType}`)?.form;
    const { id, name, displayName, faviconUrl, createdAt, updatedAt } = target;
    const draft = providerFormValues({ ...source, type, subType, id, name, displayName, faviconUrl, createdAt, updatedAt });
    pending.value = { ...prepareTemplate(draft, providerFields(draft), template), filename: file.name };
  } catch {
    message.error(t('providers.form.invalidTemplate'));
  }
}

function confirmTemplate() {
  const draft = pending.value;
  if (!draft || saving.value || loadState.value !== 'ready') return;
  if (!validateFields(draft.form, draft.fields)) return;
  selectProvider(draft.form.type, draft.form.subType);
  form.value = { ...draft.form, ...draft.fixed };
  // 主表单沿用内置标签、控件和顺序，只补充原来没有的字段。
  const fields = providerFields(form.value).map(field => ({ ...field }));
  for (const question of draft.fields) {
    const existing = fields.find(field => field.name === question.name);
    if (existing?.labelKey) existing.required = question.required;
    else if (existing) Object.assign(existing, question);
    else if (!['name', 'displayName', 'faviconUrl'].includes(question.name)) fields.push(question);
  }
  fieldList.value = fields;
  templateName.value = draft.filename;
  pending.value = null;
  formKey.value++;
}

// 后台用同一个 port 字段保存验证码长度和 SMTP 端口。
const portMax = computed(() => form.value.type === 'Captcha' ? 10 : 65535);
const portError = computed(() => {
  if (!fieldList.value.some((field) => field.name === 'port')) return;
  const { port } = form.value;
  if (port == null || !Number.isInteger(port) || port < 1 || port > portMax.value) {
    return t('providers.form.integerRange', { max: portMax.value });
  }
});

/** 类型下拉选项含译文，随语言切换重算 */
const providerTypeOptions = computed(() => getProviderTypeOptions(t));

watch([providerId, retry], async ([id], _previous, onCleanup) => {
  let stale = false;
  onCleanup(() => { stale = true; });
  loadState.value = 'loading';
  try {
    const detail = id === null ? initial : await getProviderApi({ id });
    if (stale) return;
    if (!detail?.type || !detail.subType) {
      loadState.value = 'failed';
      return;
    }
    snapshot = id === null ? initial : { ...detail, id, clientSecret: undefined };
    onReset();
    loadState.value = 'ready';
  } catch {
    if (!stale) loadState.value = 'failed';
  }
}, { immediate: true });

function onReset() {
  pending.value = null;
  drafts.clear();
  testDestination.value = '';
  form.value = providerFormValues(snapshot);
  // 同时重建输入控件，后端省略的空字段不能保留上次输入。
  resetFields();
}

/** 仅名称等公共信息跨类型沿用；切回原子类型时恢复它自己的配置。 */
function selectProvider(type: string, subType?: string) {
  const current = form.value;
  if (current.type === type && (!subType || current.subType === subType)) return;
  subType ??= providerTypes[type]?.[0];
  if (!subType) return;
  drafts.set(`${current.type}:${current.subType}`, {
    form: current, fields: fieldList.value, template: templateName.value,
  });
  const draft = drafts.get(`${type}:${subType}`);
  const { id, name, displayName, faviconUrl, createdAt, updatedAt } = current;
  form.value = providerFormValues({
    ...draft?.form,
    type, subType, id, name, displayName, faviconUrl, createdAt, updatedAt,
  });
  testDestination.value = '';
  if (draft) {
    fieldList.value = draft.fields;
    templateName.value = draft.template;
    formKey.value++;
  } else resetFields();
}

function getPayload() {
  if (loadState.value !== 'ready') return;
  if (!form.value.name.trim()) {
    message.warning(`${t('providers.form.name')}: ${t('validation.required')}`);
    return;
  }
  if (portError.value) {
    message.warning(portError.value);
    return;
  }
  if (!validateFields(form.value, fieldList.value)) return;
  return { ...providerFormValues(form.value) };
}

function validateFields(target: Provider, fields: ProviderField[]) {
  for (const field of fields) {
    const value = target[field.name];
    if (field.name === 'clientSecret' && hasSecret(target)) continue;
    const empty = typeof value === 'object' && value
      ? !Object.values(value).some(v => v?.trim()) : !String(value ?? '').trim();
    if (field.required && empty) {
      message.warning(`${fieldLabel(field)}: ${t('validation.required')}`);
      return false;
    }
  }
  return true;
}

async function onSubmit() {
  const payload = getPayload();
  if (!payload || saving.value) return;
  saving.value = true;
  try {
    if (providerId.value) {
      await updateProviderApi(payload);
      if (providerId.value !== payload.id) return;
      snapshot = {
        ...payload,
        hasClientSecret: Boolean(payload.clientSecret?.trim() ||
          (payload.type === snapshot.type && payload.subType === snapshot.subType && snapshot.hasClientSecret)),
        clientSecret: undefined,
      };
      onReset();
      message.success(t('providers.form.updateSuccess'));
    } else {
      await addProviderApi(payload);
      message.success(t('providers.form.addSuccess'));
      router.back();
    }
  } catch {
    // 请求层已显示错误，保留当前草稿，允许修正和重试。
  } finally {
    saving.value = false;
  }
}

const captcha = ref<InstanceType<typeof Captcha>>();
// 配置变更时替换快照，让验证码组件取消旧挑战。
const captchaDraft = computed(() =>
  form.value.type === 'Captcha' && form.value.subType !== 'Default' && fieldList.value.length
    ? providerFormValues(form.value)
    : null,
);

function testCaptcha() {
  const provider = captchaDraft.value;
  if (!provider || sending.value || !getPayload()) return;
  const missing = providerFieldArray.Captcha[provider.subType]?.find(({ name }) =>
    !(name === 'clientSecret' && hasSavedSecret.value) && !String(provider[name] ?? '').trim(),
  );
  if (missing) {
    message.warning(`${fieldLabel(missing)}: ${t('validation.required')}`);
    return;
  }
  captcha.value?.showPopupCaptcha(async ({ captchaId, code }) => {
    sending.value = true;
    try {
      await testCaptchaApi({ provider, captchaId, code });
      if (provider === captchaDraft.value) message.success(t('providers.form.captchaSuccess'));
    } catch {
      // 请求层已显示验票失败原因。
    } finally {
      sending.value = false;
    }
  }, {});
}

async function testSend() {
  if (sending.value) return;
  const payload = getPayload();
  if (!payload || (payload.type !== 'Email' && payload.type !== 'SMS')) return;
  const destination = testDestination.value.trim();
  if (!destination) {
    message.warning(t('providers.form.destinationPlaceholder'));
    return;
  }
  const send = payload.type === 'Email' ? testSendEmailApi : testSendSmsApi;
  sending.value = true;
  try {
    await send({ ...payload, destination });
    message.success(t('providers.form.sendSuccess'));
  } catch {
    // 请求层已显示发送失败原因。
  } finally {
    sending.value = false;
  }
}

function resetEmailBody(name: ProviderField['name']) {
  if (name === 'body' || name === 'linkBody') form.value[name] = DefaultEmailTemplate[name];
}

/** 邮件模板预览：放进 sandbox iframe，脚本被完全禁止。 */
function previewHtml(body?: null | string): string {
  return (body ?? '')
    .replaceAll('%code%', '123456')
    .replaceAll('%link%', window.location.href);
}

async function fetchMetadata() {
  const target = form.value;
  const url = target.configureUrl;
  if (!url) return;
  // 拉取期间用户可能切换子类型、重置或更改地址。
  const isCurrent = () => form.value === target && target.configureUrl === url;
  try {
    const response = await fetch(url);
    if (!response.ok) throw new Error(response.statusText);
    if (target.subType === 'SAML') {
      const body = await response.text();
      if (isCurrent()) target.body = body;
      return;
    }
    const data = await response.json();
    if (!isCurrent()) return;
    target.authEndpoint = data.authorization_endpoint ?? target.authEndpoint;
    target.tokenEndpoint = data.token_endpoint ?? target.tokenEndpoint;
    target.userInfoEndpoint = data.userinfo_endpoint ?? target.userInfoEndpoint;
    target.jwksEndpoint = data.jwks_uri ?? target.jwksEndpoint;
  } catch {
    if (isCurrent()) message.error(t('error.requestFailed'));
  }
}
</script>

<template>
  <AppPage :title="providerId ? t('providers.form.editTitle') : t('providers.form.addTitle')">
    <template #extra>
      <NButton @click="router.back()">{{ t('common.back') }}</NButton>
    </template>

    <NCard>
      <NSpin v-if="loadState === 'loading'" :description="t('common.loading')" />
      <NResult v-else-if="loadState === 'failed'" status="error" :title="t('providers.form.loadFailed')">
        <template #footer>
          <NButton @click="retry++">{{ t('providers.form.retry') }}</NButton>
        </template>
      </NResult>
      <NForm v-else :key="formKey" label-placement="left" label-width="150">
        <NFormItem :label="t('providers.form.template')">
          <NSpace align="center">
            <input ref="fileInput" hidden type="file" accept=".json,application/json" @change="importTemplate" />
            <NButton secondary type="primary" :disabled="saving" @click="fileInput?.click()">
              {{ t('providers.form.importTemplate') }}
            </NButton>
            <NButton tag="a" href="/provider-template.json?v=2" download="provider-template.json" text type="primary">
              {{ t('providers.form.templateExample') }}
            </NButton>
            <span v-if="templateName">{{ templateName }}</span>
          </NSpace>
        </NFormItem>
        <NFormItem :label="t('providers.form.name')">
          <NInput v-model:value="form.name" />
        </NFormItem>
        <NFormItem :label="t('providers.form.displayName')">
          <NInput v-model:value="form.displayName" />
        </NFormItem>
        <NFormItem :label="t('providers.form.type')">
          <NSelect
            :options="providerTypeOptions"
            :value="form.type"
            @update:value="(value: unknown) => selectProvider(String(value))"
          />
        </NFormItem>
        <NFormItem :label="t('providers.form.subType')">
          <NSelect
            :value="form.subType"
            @update:value="(value: unknown) => selectProvider(form.type, String(value))"
            :options="
              (providerTypes[form.type] ?? []).map((item) => ({
                label: item,
                value: item,
              }))
            "
          />
        </NFormItem>
        <NFormItem :label="t('providers.form.faviconUrl')">
          <NInput v-model:value="form.faviconUrl" />
        </NFormItem>
        <NFormItem :label="t('providers.form.faviconPreview')">
          <img v-if="form.faviconUrl" alt="" :src="form.faviconUrl" style="height: 50px" />
        </NFormItem>

        <template v-for="field in fieldList" :key="`${form.type}:${form.subType}:${field.name}`">
          <NFormItem
            :label="fieldLabel(field)"
            :required="field.required"
            :feedback="field.name === 'port' ? portError : undefined"
            :validation-status="field.name === 'port' && portError ? 'error' : undefined"
          >
            <ProviderInput :form="form" :field="field" :has-saved-secret="hasSavedSecret" @fetch="fetchMetadata" />
          </NFormItem>

          <template v-if="form.type === 'Email' && (field.name === 'body' || field.name === 'linkBody')">
            <NFormItem label=" ">
              <NButton secondary type="primary" @click="resetEmailBody(field.name)">
                {{ t('providers.form.resetDefault') }}
              </NButton>
            </NFormItem>
            <NFormItem :label="t('providers.form.previewTitle', { name: fieldLabel(field) })">
              <NCard>
                <iframe
                  class="preview-frame"
                  sandbox=""
                  :srcdoc="previewHtml(form[field.name])"
                  :title="t('providers.form.emailPreview')"
                />
              </NCard>
            </NFormItem>
          </template>
        </template>

        <NFormItem v-if="captchaDraft" :label="t('auth.captcha')">
          <NButton :loading="sending" :disabled="sending" @click="testCaptcha">
            {{ t('providers.form.captchaTest') }}
          </NButton>
          <Captcha ref="captcha" :provider="captchaDraft" />
        </NFormItem>

        <!-- 邮件 / 短信连通性测试 -->
        <NFormItem
          v-if="form.type === 'Email' || form.type === 'SMS'"
          :label="form.type === 'Email' ? t('providers.form.emailTest') : t('providers.form.smsTest')"
        >
          <NSpace class="w-full" :wrap="false">
            <NInput
              v-model:value="testDestination"
              :placeholder="t('providers.form.destinationPlaceholder')"
            />
            <NButton :loading="sending" :disabled="sending" @click="testSend">
              {{ t('providers.form.send') }}
            </NButton>
          </NSpace>
        </NFormItem>

        <div class="form-actions">
          <NButton @click="onReset">{{ t('common.reset') }}</NButton>
          <NButton :loading="saving" type="primary" @click="onSubmit">{{ t('common.submit') }}</NButton>
        </div>
      </NForm>
    </NCard>
    <NModal
      v-if="pending"
      show
      preset="card"
      style="width: min(540px, 94vw)"
      :title="t('providers.form.templateTitle')"
      :mask-closable="false"
      @update:show="pending = null"
    >
      <div class="template-content">
        <strong>{{ pending.filename }} · {{ pending.form.type }} / {{ pending.form.subType }}</strong>
        <p>{{ t('providers.form.templateHint') }}</p>
        <NForm label-placement="top" @submit.prevent="confirmTemplate">
          <NFormItem v-for="field in pending.fields" :key="field.name" :label="fieldLabel(field)" :required="field.required">
            <ProviderInput :form="pending.form" :field="field" :has-saved-secret="hasSecret(pending.form)" prompt />
          </NFormItem>
        </NForm>
      </div>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="pending = null">{{ t('common.cancel') }}</NButton>
          <NButton type="primary" @click="confirmTemplate">{{ t('providers.form.templateApply') }}</NButton>
        </NSpace>
      </template>
    </NModal>
  </AppPage>
</template>

<style lang="scss" scoped>
.template-content {
  max-height: 65vh;
  overflow-y: auto;
  overflow-wrap: anywhere;
}

.preview-frame {
  width: 100%;
  height: 360px;
  border: 0;
  border-radius: 6px;
  background-color: #fff;
}
</style>
