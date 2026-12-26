<script lang="ts" setup>
import type { LoginParams } from '@/api/auth';
import type { LoginContext } from '@/api/group';
import type { LoginConfig, LoginMethodKey } from '@/login-config';
import type { ApplicationDetail, Provider } from '@/types/models';

import { computed, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import { NButton, NCheckbox, NForm, NFormItem, NInput, NResult, NSelect, NSpin, NTabPane, NTabs } from 'naive-ui';
import { z } from 'zod';

import { createAssertionApi, getAssertionOptionsApi, sendVerificationCodeApi } from '@/api';
import AppIcon from '@/components/AppIcon.vue';
import Captcha from '@/components/Captcha.vue';
import SendCode from '@/components/SendCode.vue';
import { t } from '@/locales';
import { legacyStyleObject, useLoginPageConfig } from '@/login-config';
import { useAuthStore } from '@/stores/auth';
import { getStorage, removeStorage, setStorage } from '@/utils/storage';
import { toast } from '@/utils/toast';
import { coerceToArrayBuffer, coerceToBase64Url } from '@/utils/web-authn';

defineOptions({ name: 'Login' });

/**
 * 登录页。
 *
 * 外观与结构全部来自 `LoginConfig`（布局由外层 AuthShell 负责，本页负责表单区）：
 * 登录方式集合与顺序、页签风格、标签、输入框/按钮尺寸与圆角、辅助链接、第三方按钮。
 * 文案仍走 i18n；配置只管样式与显隐。
 *
 * 预览模式（应用编辑页 / 配置器）下不请求接口、不写品牌偏好。
 */
const props = withDefaults(
  defineProps<{
    /** 覆盖配置（配置器实时预览用） */
    config?: LoginConfig | null;
    isPreview?: boolean;
    previewApplication?: ApplicationDetail | null;
    previewGroupName?: string;
  }>(),
  {
    config: null,
    isPreview: false,
    previewApplication: null,
    previewGroupName: '',
  },
);

const authStore = useAuthStore();
const pageConfig = useLoginPageConfig();
const route = useRoute();
const router = useRouter();

const config = computed<LoginConfig>(() => props.config ?? pageConfig.value);

/** 后端要求的 loginMethod 取值（首字母大写） */
const METHOD_TO_API: Record<LoginMethodKey, string> = {
  code: 'Code',
  passkey: 'Passkey',
  password: 'Password',
};

const METHOD_LABEL_KEY: Record<LoginMethodKey, string> = {
  code: 'auth.loginWithCode',
  passkey: 'auth.loginWithPasskey',
  password: 'auth.loginWithPassword',
};

const group = ref<LoginContext | null>(null);
const groupName = ref<string | null>(null);
const groupOptions = computed(() => (group.value?.loginGroups ?? []).map(({ name, displayName }) => ({
  label: displayName && displayName !== name ? `${displayName} (${name})` : name,
  value: name,
})));
// 组织未选定前只展示应用品牌和选择器，不发码或发起第三方跳转。
const application = computed(() => {
  if (props.isPreview) return props.previewApplication;
  return groupName.value ? group.value?.defaultApplication : null;
});
const captchaProvider = computed(() => application.value?.providers?.find((item) => item.type === 'Captcha'));
const authProviders = computed(() => application.value?.providers?.filter((item) => item.type === 'Auth') ?? []);
const loadingGroup = ref(false);
const loadError = ref('');
let loadSequence = 0;

const loginMethod = ref<LoginMethodKey>('password');
const loading = ref(false);
const errors = ref<Record<string, string>>({});

const ACCOUNT_KEY = 'remembered-account';
const savedAccount = props.isPreview ? '' : getStorage<string>(ACCOUNT_KEY, '');
const form = reactive({ name: typeof savedAccount === 'string' ? savedAccount : '', password: '' });
const rememberMe = ref(Boolean(form.name));

watch(rememberMe, (checked) => {
  if (!props.isPreview && !checked) removeStorage(ACCOUNT_KEY);
});

const captchaRef = ref<InstanceType<typeof Captcha> | null>(null);
const captchaId = ref('');
/** 图形/行为验证码的答案：后端用 CaptchaId + Code 校验，漏传就会被判「验证码错误」 */
const captchaCode = ref('');
const verifyId = ref('');

/** 应用实际支持（后端 loginMethods）∩ 配置启用 的登录方式，按配置顺序 */
const availableMethods = computed<LoginMethodKey[]>(() => {
  const supported = new Set(
    (application.value?.loginMethods ?? []).map((item) =>
      String(item.name ?? '').toLowerCase(),
    ),
  );
  const { enabled, order } = config.value.methods;

  return order.filter((key) => enabled[key] && supported.has(key));
});

/** 配置隐藏页签后只剩一种方式，表单固定用它 */
watch(
  availableMethods,
  (keys, previous) => {
    if (keys.length && (props.isPreview || !previous?.length || !keys.includes(loginMethod.value) || !config.value.form.tabsVisible)) {
      loginMethod.value = keys[0];
    }
  },
  { immediate: true },
);

function resetChallenge() {
  form.password = '';
  captchaId.value = '';
  captchaCode.value = '';
  verifyId.value = '';
  errors.value = {};
}

function selectGroup(name: string) {
  if (loading.value || name === groupName.value || !groupOptions.value.some(option => option.value === name)) return;
  if (route.name === 'SamlLogin' || route.name === 'CasLogin') {
    // 协议入口把组织名编码在 clientId 路径参数中，跳转到对应组织的登录页并保留查询参数。
    const clientId = String(route.params.clientId ?? '');
    void router.push({ name: route.name, params: { clientId: `${clientId}-${name}` }, query: { ...route.query } });
    return;
  }
  // 选定组织后进入该组织的独立登录页（/auth/login/{groupName}），不再在同一页展示组织选择。
  void router.push({ name: 'LoginGroup', params: { groupName: name }, query: { ...route.query } });
}

watch(loginMethod, resetChallenge);
watch(() => form.name, () => { verifyId.value = ''; });

const showTabs = computed(() => {
  if (!config.value.form.tabsVisible) return false;
  const count = availableMethods.value.length;
  return count > 1 || (count === 1 && config.value.form.showTabsIfSingle);
});

const inputStyle = computed(() => legacyStyleObject(config.value.form.inputStyle));
const buttonStyle = computed(() => legacyStyleObject(config.value.form.buttonStyle));

/** 输入框高度 > 0 时才锁定高度，否则让 Naive UI 按 size 决定 */
const formFixedHeightClass = computed(() =>
  config.value.form.inputHeight > 0 ? 'login__form--fixed-height' : '',
);

const showLinks = computed(
  () => config.value.links.registerVisible || config.value.links.forgetVisible,
);

const showThirdParty = computed(
  () => config.value.thirdParty.visible && authProviders.value.length > 0,
);

const loginType = computed<'cas' | 'login' | 'oauth' | 'saml'>(() => {
  const responseType = route.query.response_type;
  if (typeof responseType === 'string' && responseType.length > 0) return 'oauth';
  if (route.name === 'SamlLogin') return 'saml';
  if (route.name === 'CasLogin') return 'cas';
  return 'login';
});

// SAML/CAS 的路径可能附带群组名；群组接口解析后返回的 clientId 才是实际应用 ID。
const protocolClientId = computed(() => application.value?.clientId || String(route.params.clientId ?? ''));
// 若入口未指定组织且存在多选，重登 URL 须显式带上本次选中的组织。
const protocolRouteClientId = computed(() => group.value?.name && typeof route.params.clientId === 'string'
  ? route.params.clientId : undefined);
const defaultLoginRoute = computed(() => route.name === 'Login' && !!group.value?.name);
// 仅显式组织路径或协议入口记录登录组织；裸默认入口不记录，登出后回到 /auth/login 跟随当前默认组织。
const sessionGroup = computed(() => route.name === 'Login' && !route.query.client_id
  ? undefined : groupName.value ?? undefined);

const codeRule = computed(() => {
  const methods = (application.value?.loginMethods ?? []).filter((item) => item.name?.toLowerCase() === 'code');
  if (methods.length && methods.every((item) => item.rule === 'onlySms')) return 'onlySms';
  if (methods.length && methods.every((item) => item.rule === 'onlyEmail')) return 'onlyEmail';
  return '';
});
const nameLabel = computed(() => {
  if (loginMethod.value === 'passkey') return t('auth.loginPage.passkeyAccount');
  if (loginMethod.value !== 'code') return t('auth.username');
  if (codeRule.value === 'onlyEmail') return t('auth.email');
  if (codeRule.value === 'onlySms') return t('auth.phone');
  return t('auth.loginPage.emailOrPhone');
});
const namePlaceholder = computed(() => {
  if (loginMethod.value !== 'code') return nameLabel.value;
  if (codeRule.value === 'onlyEmail') return t('auth.emailTip');
  if (codeRule.value === 'onlySms') return t('auth.phoneTip');
  return t('auth.codePlaceholder');
});
const phonePattern = /^\+?[\d\s().-]+$/;
const codeDestination = computed(() => z.string().trim().refine((value) => {
  const email = /^[^\s@]+@[^\s@]+$/.test(value);
  const phone = phonePattern.test(value) && /^\d{7,15}$/.test(value.replace(/\D/g, ''));
  return (codeRule.value !== 'onlySms' && email) || (codeRule.value !== 'onlyEmail' && phone);
}, namePlaceholder.value));

/** 当前登录方式对应的校验规则 */
const schema = computed(() => {
  if (loginMethod.value === 'passkey') return z.object({ name: z.string() });
  if (loginMethod.value === 'code') {
    return z.object({ name: codeDestination.value, password: z.string().min(1, t('auth.codeTip')) });
  }
  return z.object({
    name: z.string().trim().min(1, t('auth.usernameTip')),
    password: z.string().min(1, t('auth.passwordTip')),
  });
});

function validate(): boolean {
  const result = schema.value.safeParse(form);
  if (result.success) {
    errors.value = {};
    return true;
  }
  const map: Record<string, string> = {};
  for (const issue of result.error.issues) {
    const key = issue.path.join('.') || '_';
    if (!map[key]) map[key] = issue.message;
  }
  errors.value = map;
  return false;
}

function status(field: string): 'error' | undefined {
  return errors.value[field] ? 'error' : undefined;
}

function feedback(field: string): string | undefined {
  return errors.value[field];
}

function clearError(field: string) {
  if (!errors.value[field]) return;
  const next = { ...errors.value };
  delete next[field];
  errors.value = next;
}

/** 通行密钥登录：拿到一次性 credential 作为 password 提交 */
async function passkeyAssertion(username: string): Promise<null | string> {
  // 数字工号也可能形似手机号，不能由前端根据格式判断账号类型。
  const { options, optionId } = await getAssertionOptionsApi(username ? { id: username, allowAlias: true } : {});

  const publicKey = {
    ...options,
    allowCredentials: (options.allowCredentials ?? []).map((item) => ({
      ...item,
      id: coerceToArrayBuffer(item.id, 'credentialId'),
    })),
    challenge: coerceToArrayBuffer(options.challenge, 'challenge'),
  } as unknown as PublicKeyCredentialRequestOptions;

  let credential: Credential | null = null;
  try {
    credential = await navigator.credentials.get({ publicKey });
  } catch {
    toast.error(t('auth.loginPage.operationCanceled'));
    return null;
  }
  if (!credential) return null;

  const pk = credential as PublicKeyCredential;
  const response = pk.response as AuthenticatorAssertionResponse;

  const { webAuthLoginId } = await createAssertionApi({
    cacheOptionId: optionId,
    requestValue: {
      extensions: pk.getClientExtensionResults(),
      id: pk.id,
      rawId: coerceToBase64Url(pk.rawId),
      response: {
        authenticatorData: coerceToBase64Url(response.authenticatorData),
        clientDataJSON: coerceToBase64Url(response.clientDataJSON),
        signature: coerceToBase64Url(response.signature),
        userHandle: response.userHandle
          ? coerceToBase64Url(response.userHandle)
          : null,
      },
      type: pk.type,
    },
  });

  return webAuthLoginId ?? null;
}

async function doLogin() {
  if (props.isPreview || !groupName.value || loading.value || !availableMethods.value.includes(loginMethod.value)) return;

  loading.value = true;
  try {
    const account = form.name.trim();
    const params: LoginParams = {
      captchaId: captchaId.value,
      code: captchaCode.value,
      groupName: groupName.value,
      loginMethod: METHOD_TO_API[loginMethod.value],
      name: account,
      password: form.password,
      rememberMe: rememberMe.value,
      verifyId: verifyId.value,
    };

    if (loginMethod.value === 'passkey') {
      const credentialId = await passkeyAssertion(account);
      if (!credentialId) return;
      // LoginUser.Name 必填；Passkey 的实际账号由后端从一次性凭据解析。
      params.name = account || 'Passkey';
      params.password = credentialId;
    }

    params.type = loginType.value;

    const oAuthParams: Record<string, any> = { ...route.query };
    if (loginType.value === 'saml' || loginType.value === 'cas') {
      oAuthParams.client_id = protocolClientId.value;
    }

    const result = await authStore.authLogin(params, oAuthParams, {
      defaultLoginRoute: defaultLoginRoute.value,
      protocolRouteClientId: protocolRouteClientId.value,
      sessionGroup: sessionGroup.value,
    });
    if (rememberMe.value && account) setStorage(ACCOUNT_KEY, account);
    else removeStorage(ACCOUNT_KEY);
    if (result?.requireMfa) {
      await router.push({ name: 'MfaVerify' });
    }
  } catch {
    // 请求层已显示错误，下次提交重新验证。
  } finally {
    // 包括用户取消 Passkey 的提前返回，验证码仅限本次尝试。
    captchaId.value = '';
    captchaCode.value = '';
    loading.value = false;
  }
}

async function handleSubmit() {
  if (props.isPreview) {
    toast.info(t('auth.loginPage.previewNoSubmit'));
    return;
  }
  if (loading.value || !availableMethods.value.includes(loginMethod.value)) return;
  if (!validate()) return;

  // 应用配置了验证码 Provider：先完成验证码再提交
  if (captchaProvider.value) {
    captchaRef.value?.showPopupCaptcha((params) => {
      // 各验证码形态都会通过 params.code 回传答案（图形码为输入值，第三方为 token）
      if (params?.code) captchaCode.value = String(params.code);
      void doLogin();
    }, {});
    return;
  }

  await doLogin();
}

function validateCodeDestination(): boolean {
  if (props.isPreview || loginMethod.value !== 'code') return false;
  if (!codeDestination.value.safeParse(form.name).success) {
    errors.value.name = namePlaceholder.value;
    return false;
  }
  clearError('name');
  return true;
}

async function handleResend(
  captchaCodeId: string,
  captchaAnswer: string,
  type: string,
): Promise<string> {
  if (!validateCodeDestination()) return '';
  const destination = form.name.trim();
  const sentFor = groupName.value;
  const authType = destination.includes('@') ? 'Email' : 'SMS';
  const { mfaEnableId } = await sendVerificationCodeApi({
    applicationId: application.value?.id,
    authType,
    captchaCode: captchaAnswer,
    captchaId: captchaCodeId,
    destination,
    purpose: 'Login',
    type,
  });
  if (groupName.value !== sentFor || form.name.trim() !== destination || loginMethod.value !== 'code') return '';
  if (!mfaEnableId) {
    toast.error(t('validation.codeSendFailed'));
    return '';
  }
  verifyId.value = mfaEnableId;
  return verifyId.value;
}

async function handleThirdParty(provider: Provider) {
  if (props.isPreview || !groupName.value || !application.value || loading.value) return;
  const searchParams = new URLSearchParams(window.location.search);
  // SAML / CAS 登录页的 URL 用 :clientId 承载应用，回跳时后端靠 query 的 client_id 找应用
  if (loginType.value === 'saml' || loginType.value === 'cas') {
    searchParams.set('client_id', protocolClientId.value);
  }

  const providerItem = (application.value?.providerItems ?? []).find(
    (item) => item.providerId === provider.id,
  );

  loading.value = true;
  try {
    await authStore.thirdPartRedirect(provider, providerItem, {
      applicationId: application.value.id,
      applicationName: application.value.name,
      clientId: searchParams.get('client_id'),
      defaultLoginRoute: defaultLoginRoute.value,
      groupName: groupName.value,
      protocolRouteClientId: protocolRouteClientId.value,
      providerName: provider.name,
      rememberMe: rememberMe.value,
      search: Object.fromEntries(searchParams),
      sessionGroup: sessionGroup.value,
      type: loginType.value,
    });
  } catch {
    // 请求层已提示错误；未能跳转时允许再次选择登录方式。
    authStore.callbackState = {};
  } finally {
    loading.value = false;
  }
}

async function loadApplication() {
  const sequence = ++loadSequence;
  if (props.isPreview || !['Login', 'LoginGroup', 'SamlLogin', 'CasLogin'].includes(String(route.name))) return;
  const clientId = route.params.clientId || route.query.client_id;
  loadingGroup.value = true;
  loadError.value = '';
  group.value = null;
  groupName.value = null;
  resetChallenge();
  try {
    if ((clientId != null || loginType.value !== 'login') && (typeof clientId !== 'string' || !clientId.trim())) {
      loadError.value = t('auth.callbackPage.applicationUnavailable');
      return;
    }
    // 未指定组织时由后端解析系统设置的默认登录组织（失效时回退 built-in）。
    const requested = route.params.groupName ? String(route.params.groupName) : undefined;
    const loaded = await authStore.loadGroupApplication(requested, typeof clientId === 'string' ? clientId : undefined);
    if (sequence !== loadSequence) return;
    if (!loaded?.defaultApplication || (!loaded.name && (loaded.loginGroups?.length ?? 0) < 2)) {
      loadError.value = t('auth.loginPage.groupNoDefaultApplication');
      return;
    }
    group.value = loaded;
    groupName.value = loaded.name || null;
  } catch (error) {
    if (sequence !== loadSequence) return;
    loadError.value = error instanceof Error ? error.message : t('auth.callbackPage.applicationUnavailable');
  } finally {
    if (sequence === loadSequence) loadingGroup.value = false;
  }
}

watch(() => route.fullPath, loadApplication, { immediate: true });
</script>

<template>
  <div class="login">
    <NSpin v-if="loadingGroup" />
    <NResult
      v-else-if="loadError"
      status="error"
      :title="t('auth.loginPage.loadFailed')"
      :description="loadError"
    >
      <template #footer>
        <NButton @click="loadApplication">{{ t('auth.loginPage.retry') }}</NButton>
      </template>
    </NResult>
    <NFormItem
      v-else-if="groupOptions.length > 1 && !groupName"
      class="login__organization"
      :label="t('auth.loginPage.organization')"
      label-placement="top"
      :show-feedback="false"
    >
      <NSelect
        :value="groupName"
        :options="groupOptions"
        :disabled="loading || authStore.loginLoading"
        :filterable="groupOptions.length > 6"
        :placeholder="t('auth.loginPage.chooseOrganization')"
        :size="config.form.inputSize"
        @update:value="selectGroup"
      />
    </NFormItem>
    <p v-if="application && !availableMethods.length && !showThirdParty" class="app-hint">
      {{ t('auth.loginPage.noMethods') }}
    </p>

    <NTabs
      v-if="showTabs"
      v-model:value="loginMethod"
      class="login__tabs"
      justify-content="space-evenly"
      :size="config.form.inputSize"
      :type="config.form.tabsStyle"
    >
      <NTabPane
        v-for="key in availableMethods"
        :key="key"
        :name="key"
        >
        <template #tab>{{ t(METHOD_LABEL_KEY[key]) }}</template>
      </NTabPane>
    </NTabs>

    <NForm
      v-if="availableMethods.length"
      class="login__form"
      :class="formFixedHeightClass"
      :label-placement="config.form.labelPlacement"
      :show-label="config.form.showLabels"
      @keyup.enter="handleSubmit"
      @submit.prevent
    >
      <NFormItem
        :feedback="feedback('name')"
        :label="nameLabel"
        :validation-status="status('name')"
      >
        <NInput
          v-model:value="form.name"
          :placeholder="namePlaceholder"
          :size="config.form.inputSize"
          :style="inputStyle"
          @update:value="clearError('name')"
        />
      </NFormItem>

      <NFormItem
        v-if="loginMethod === 'password'"
        :feedback="feedback('password')"
        :label="t('auth.password')"
        :validation-status="status('password')"
      >
        <NInput
          v-model:value="form.password"
          :placeholder="t('auth.password')"
          :size="config.form.inputSize"
          :style="inputStyle"
          show-password-on="mousedown"
          type="password"
          @update:value="clearError('password')"
        />
      </NFormItem>

      <NFormItem
        v-else-if="loginMethod === 'code'"
        :feedback="feedback('password')"
        :label="t('auth.code')"
        :validation-status="status('password')"
      >
        <SendCode
          :key="groupName ?? undefined"
          v-model:code="form.password"
          :application-id="application?.id"
          :before-send="validateCodeDestination"
          :captcha-provider="captchaProvider"
          :disable-destination="true"
          :disable-send="props.isPreview"
          :resend="handleResend"
          :size="config.form.inputSize"
          type="Code"
        />
      </NFormItem>

      <div v-else class="login__passkey">
        <AppIcon icon="key" :size="18" />
        <span>{{ t('auth.loginPage.passkeyHint') }}</span>
      </div>

      <NCheckbox v-model:checked="rememberMe" class="login__remember" :disabled="props.isPreview">
        {{ t('auth.loginPage.rememberAccount') }}
      </NCheckbox>

      <NButton
        :block="config.form.buttonBlock"
        :loading="loading || authStore.loginLoading"
        :size="config.form.buttonSize"
        :style="buttonStyle"
        :type="config.form.buttonType"
        @click="handleSubmit"
      >
        {{ t('auth.login') }}
      </NButton>
    </NForm>

    <Captcha
      v-if="!props.isPreview && availableMethods.length && captchaProvider"
      :key="groupName ?? undefined"
      ref="captchaRef"
      v-model:captcha-id="captchaId"
      v-model:value="captchaCode"
      :application-id="application?.id"
      :provider="captchaProvider"
    />

    <div
      v-if="showLinks && application"
      class="login__links"
      :class="`login__links--${config.links.align}`"
    >
      <template v-if="props.isPreview">
        <span v-if="config.links.registerVisible">{{ t('auth.register') }}</span>
        <span v-if="config.links.forgetVisible">{{ t('auth.forgetPassword') }}</span>
      </template>
      <template v-else>
        <RouterLink v-if="config.links.registerVisible" :to="{ name: 'RegisterGroup', params: { groupName } }">
          {{ t('auth.register') }}
        </RouterLink>
        <RouterLink v-if="config.links.forgetVisible" :to="{ name: 'ForgetPasswordGroup', params: { groupName } }">
          {{ t('auth.forgetPassword') }}
        </RouterLink>
      </template>
    </div>

    <div
      v-if="showThirdParty"
      class="login__third-part"
      :class="{ 'login__third-part--divider': config.thirdParty.divider }"
    >
      <NButton
        v-for="item in authProviders"
        :key="item.id"
        :aria-label="item.displayName || item.name"
        :disabled="props.isPreview || loading"
        :size="config.thirdParty.size"
        :style="legacyStyleObject(config.thirdParty.style)"
        @click="handleThirdParty(item)"
      >
        <img
          v-if="config.thirdParty.mode !== 'text' && item.faviconUrl"
          class="login__third-part-icon"
          :src="item.faviconUrl"
          alt=""
        />
        <span v-if="config.thirdParty.mode !== 'icon'" class="login__third-part-label">
          {{ item.displayName || item.name }}
        </span>
      </NButton>
    </div>
  </div>
</template>

<style lang="scss" scoped>
.login {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.login__form {
  margin-top: 4px;

  /* 输入框 / 按钮的圆角由配置驱动，通过 Naive UI 的 CSS 变量生效 */
  :deep(.n-input) {
    --n-border-radius: var(--login-input-radius);
  }

  :deep(.n-button) {
    --n-border-radius: var(--login-button-radius);
  }
}

.login__form--fixed-height {
  :deep(.n-input),
  :deep(.n-base-selection) {
    height: var(--login-input-height);
  }

  :deep(.n-button) {
    height: var(--login-input-height);
  }
}

.login__tabs {
  :deep(.n-tabs-nav) {
    margin-bottom: 4px;
  }
}

.login__remember {
  display: flex;
  width: fit-content;
  margin-bottom: 16px;
}

.login__passkey {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px 0;
  color: var(--app-text-muted);
  font-size: 13px;
}

.login__links {
  display: flex;
  color: var(--app-text-muted);
  font-size: 12px;

  &--between {
    justify-content: space-between;
  }

  &--center {
    justify-content: center;
    gap: 16px;
  }

  &--start {
    justify-content: flex-start;
    gap: 16px;
  }

  &--end {
    justify-content: flex-end;
    gap: 16px;
  }

  a:hover {
    color: var(--login-primary);
  }
}

.login__third-part {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: var(--login-third-gap);
  padding-top: 6px;

  &--divider {
    border-top: 1px dashed var(--app-border);
  }
}

.login__third-part-icon {
  height: 18px;
}

.login__third-part-label {
  margin-left: 4px;
}
</style>
