<script lang="ts" setup>
import type { Provider, UserInfoMap } from '@/types/models';

import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NCard,
  NForm,
  NFormItem,
  NGrid,
  NGridItem,
  NInput,
  NInputNumber,
  NResult,
  NSelect,
  NSpace,
  NSpin,
  NSwitch,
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
  providerFormValues,
  providerTypes,
} from './provider-data';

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
const drafts = new Map<string, Provider>();
let snapshot: Provider = initial;
const hasSavedSecret = computed(() => form.value.type === snapshot.type &&
  form.value.subType === snapshot.subType && snapshot.hasClientSecret);

const fieldList = computed(() =>
  providerFieldArray[form.value.type]?.[form.value.subType] ?? [],
);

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

const userInfoMap = computed<UserInfoMap>(() => form.value.userInfoMap ?? {});

/** backend 允许 null，NSwitch 只接受 boolean */
const enableSSL = computed({
  get: () => Boolean(form.value.enableSSL),
  set: (value: boolean) => {
    form.value.enableSSL = value;
  },
});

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
  drafts.clear();
  testDestination.value = '';
  form.value = providerFormValues(snapshot);
  // 同时重建输入控件，后端省略的空字段不能保留上次输入。
  formKey.value++;
}

/** 仅名称等公共信息跨类型沿用；切回原子类型时恢复它自己的配置。 */
function selectProvider(type: string, subType?: string) {
  const current = form.value;
  if (current.type === type && (!subType || current.subType === subType)) return;
  subType ??= providerTypes[type]?.[0];
  if (!subType) return;
  drafts.set(`${current.type}:${current.subType}`, current);
  const { id, name, displayName, faviconUrl, createdAt, updatedAt } = current;
  form.value = providerFormValues({
    ...drafts.get(`${type}:${subType}`),
    type, subType, id, name, displayName, faviconUrl, createdAt, updatedAt,
  });
  testDestination.value = '';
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
  return { ...providerFormValues(form.value) };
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
  const missing = fieldList.value.find(({ name }) =>
    !(name === 'clientSecret' && hasSavedSecret.value) && !String(provider[name] ?? '').trim(),
  );
  if (missing) {
    message.warning(`${t(missing.labelKey)}: ${t('validation.required')}`);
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

/** 邮件模板预览：放进 sandbox iframe，脚本被完全禁止，无需额外净化库 */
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
          <!-- accessKeyId -->
          <NFormItem v-if="field.name === 'clientId'" :label="t(field.labelKey)">
            <NInput v-model:value="form.clientId" />
          </NFormItem>

          <!-- accessKeySecret -->
          <NFormItem v-if="field.name === 'clientSecret'" :label="t(field.labelKey)">
            <NInput
              v-model:value="form.clientSecret"
              type="password"
              autocomplete="new-password"
              :placeholder="hasSavedSecret ? t('providers.form.keepSecret') : undefined"
            />
          </NFormItem>

          <!-- discovery / metadata / smtp server -->
          <NFormItem v-if="field.name === 'configureUrl'" :label="t(field.labelKey)">
            <NSpace class="w-full" :wrap="false">
              <NInput v-model:value="form.configureUrl" />
              <NButton
                v-if="form.subType === 'SAML'"
                secondary
                type="primary"
                @click="fetchMetadata"
              >
                {{ t('providers.form.fetchMetadata') }}
              </NButton>
              <NButton
                v-if="form.subType === 'OIDC'"
                secondary
                type="primary"
                @click="fetchMetadata"
              >
                {{ t('providers.form.fetchConfig') }}
              </NButton>
            </NSpace>
          </NFormItem>

          <!-- auth endpoint -->
          <NFormItem v-if="field.name === 'authEndpoint'" :label="t(field.labelKey)">
            <NSelect
              v-if="form.subType === 'S3'"
              v-model:value="form.authEndpoint"
              :options="[
                { label: 'Path', value: 'Path' },
                { label: 'Virtual-Host', value: 'Virtual-Host' },
              ]"
            />
            <NInput v-else v-model:value="form.authEndpoint" />
          </NFormItem>

          <NFormItem v-if="field.name === 'tokenEndpoint'" :label="t(field.labelKey)">
            <NInput v-model:value="form.tokenEndpoint" />
          </NFormItem>

          <NFormItem v-if="field.name === 'jwksEndpoint'" :label="t(field.labelKey)">
            <NInput v-model:value="form.jwksEndpoint" />
          </NFormItem>

          <NFormItem v-if="field.name === 'tokenType'" :label="t(field.labelKey)">
            <NSelect
              v-if="form.subType === 'OIDC'"
              v-model:value="form.tokenType"
              :options="[
                { label: 'id_token', value: 'id_token' },
                { label: 'code', value: 'code' },
              ]"
            />
            <NInput v-else v-model:value="form.tokenType" />
          </NFormItem>

          <NFormItem v-if="field.name === 'userInfoEndpoint'" :label="t(field.labelKey)">
            <NInput v-model:value="form.userInfoEndpoint" />
          </NFormItem>

          <NFormItem v-if="field.name === 'scopes'" :label="t(field.labelKey)">
            <NInput v-model:value="form.scopes" />
          </NFormItem>

          <!-- 用户映射 -->
          <NFormItem v-if="field.name === 'userInfoMap'" :label="t(field.labelKey)">
            <NGrid cols="2" :x-gap="12">
              <NGridItem>
                <NFormItem label="Id" label-placement="top" :show-feedback="false">
                  <NInput v-model:value="userInfoMap.id" />
                </NFormItem>
              </NGridItem>
              <NGridItem>
                <NFormItem label="Name" label-placement="top" :show-feedback="false">
                  <NInput v-model:value="userInfoMap.name" />
                </NFormItem>
              </NGridItem>
              <NGridItem>
                <NFormItem
                  label="PreferredName"
                  label-placement="top"
                  :show-feedback="false"
                >
                  <NInput v-model:value="userInfoMap.preferredName" />
                </NFormItem>
              </NGridItem>
              <NGridItem>
                <NFormItem label="Email" label-placement="top" :show-feedback="false">
                  <NInput v-model:value="userInfoMap.email" />
                </NFormItem>
              </NGridItem>
              <NGridItem>
                <NFormItem label="Phone" label-placement="top" :show-feedback="false">
                  <NInput v-model:value="userInfoMap.phone" />
                </NFormItem>
              </NGridItem>
            </NGrid>
          </NFormItem>

          <NFormItem
            v-if="field.name === 'port'"
            :label="t(field.labelKey)"
            :feedback="portError"
            :validation-status="portError ? 'error' : undefined"
          >
            <NInputNumber v-model:value="form.port" :min="1" :max="portMax" :precision="0" />
          </NFormItem>

          <NFormItem v-if="field.name === 'subject'" :label="t(field.labelKey)">
            <NInput v-model:value="form.subject" />
          </NFormItem>

          <!-- 邮件模板：正文/链接内容 + 预览 -->
          <template v-if="form.type === 'Email' && field.name === 'body'">
            <NFormItem label=" ">
              <NButton
                secondary
                type="primary"
                @click="form.body = DefaultEmailTemplate.body"
              >
                {{ t('providers.form.resetDefault') }}
              </NButton>
            </NFormItem>
            <NFormItem :label="t(field.labelKey)">
              <NInput v-model:value="form.body" :rows="10" type="textarea" />
            </NFormItem>
            <NFormItem
              :label="t('providers.form.previewTitle', { name: t(field.labelKey) })"
            >
              <NCard>
                <iframe
                  class="preview-frame"
                  sandbox=""
                  :srcdoc="previewHtml(form.body)"
                  :title="t('providers.form.emailPreview')"
                />
              </NCard>
            </NFormItem>
          </template>

          <template v-if="form.type === 'Email' && field.name === 'linkBody'">
            <NFormItem label=" ">
              <NButton
                secondary
                type="primary"
                @click="form.linkBody = DefaultEmailTemplate.linkBody"
              >
                {{ t('providers.form.resetDefault') }}
              </NButton>
            </NFormItem>
            <NFormItem :label="t(field.labelKey)">
              <NInput v-model:value="form.linkBody" :rows="10" type="textarea" />
            </NFormItem>
            <NFormItem
              :label="t('providers.form.previewTitle', { name: t(field.labelKey) })"
            >
              <NCard>
                <iframe
                  class="preview-frame"
                  sandbox=""
                  :srcdoc="previewHtml(form.linkBody)"
                  :title="t('providers.form.emailPreview')"
                />
              </NCard>
            </NFormItem>
          </template>

          <!-- 非邮件类型的 body（如 SAML 元数据、jwks、路径前缀） -->
          <NFormItem
            v-if="form.type !== 'Email' && field.name === 'body'"
            :label="t(field.labelKey)"
          >
            <NInput
              v-model:value="form.body"
              :placeholder="field.placeholderKey ? t(field.placeholderKey) : undefined"
              :type="field.type === 'textarea' ? 'textarea' : 'text'"
              :rows="field.type === 'textarea' ? 8 : undefined"
            />
          </NFormItem>

          <NFormItem v-if="field.name === 'regionId'" :label="t(field.labelKey)">
            <NInput v-model:value="form.regionId" />
          </NFormItem>

          <NFormItem v-if="field.name === 'sceneId'" :label="t(field.labelKey)">
            <NInput v-model:value="form.sceneId" />
          </NFormItem>

          <NFormItem v-if="field.name === 'domain'" :label="t(field.labelKey)">
            <NInput v-model:value="form.domain" />
          </NFormItem>

          <NFormItem v-if="field.name === 'enableSSL'" :label="t(field.labelKey)">
            <NSwitch v-model:value="enableSSL" />
          </NFormItem>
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
  </AppPage>
</template>

<style lang="scss" scoped>
.preview-frame {
  width: 100%;
  height: 360px;
  border: 0;
  border-radius: 6px;
  background-color: #fff;
}
</style>
