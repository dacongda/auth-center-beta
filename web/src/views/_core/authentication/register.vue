<script lang="ts" setup>
import type { ApplicationDetail, Group } from '@/types/models';
import type { LoginConfig } from '@/login-config';

import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';

import {
  NButton,
  NForm,
  NFormItem,
  NInput,
  NResult,
  NSpin,
  useMessage,
} from 'naive-ui';
import { z } from 'zod';

import { registerApi, sendVerificationCodeApi } from '@/api';
import Captcha from '@/components/Captcha.vue';
import PhoneInput from '@/components/PhoneInput.vue';
import SendCode from '@/components/SendCode.vue';
import { useZodForm } from '@/composables/use-zod-form';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useAuthFormStyles } from '@/login-config';
import { passwordPolicyRule, passwordPolicySchema } from '@/utils/password-policy';

defineOptions({ name: 'Register' });

/** 配置器预览用：注入草稿配置与应用数据，且不真的提交注册 */
const props = defineProps<{
  config?: LoginConfig | null;
  isPreview?: boolean;
  previewApplication?: ApplicationDetail | null;
  previewGroupName?: string;
}>();

/**
 * 注册页：群组可关闭注册；邮箱 / 短信验证码是否可见由应用的 ProviderItem 规则决定，
 * 验证码提供商存在时，提交前需先通过图形 / 行为验证码。
 */
const authStore = useAuthStore();
const route = useRoute();
const router = useRouter();
const message = useMessage();

const groupName = ref('built-in');
const group = ref<Group | null>(null);
const loadingGroup = ref(true);
const loadError = ref('');

const application = computed(() =>
  props.isPreview
    ? (props.previewApplication ?? null)
    : (group.value?.defaultApplication ?? null),
);

/** 图形 / 行为验证码提供商 */
const captchaProvider = computed(
  () => (application.value?.providers ?? []).find((item) => item.type === 'Captcha') ?? null,
);

/**
 * 注册流程可用的验证码渠道。
 * 后端取「同类型第一个 ProviderItem」再判断其 Rule 是否包含 Register（见 AuthController.Register），
 * 手机还兼容历史类型 `Phone`，所以这里按同样口径匹配，避免前后端对「要不要填验证码」判断不一致。
 */
function findRegisterProvider(types: string[]) {
  const first = (application.value?.providerItems ?? []).find((item) =>
    types.includes(String(item.type ?? '')),
  );
  return first && (first.rule ?? []).includes('Register') ? first : null;
}

const emailProvider = computed(() => findRegisterProvider(['Email']));
const smsProvider = computed(() => findRegisterProvider(['Phone', 'SMS']));

const { buttonStyle, config, inputStyle } = useAuthFormStyles(() => props.config ?? undefined);
const passwordRule = passwordPolicyRule(() => group.value);

const schema = () =>
  z
    .object({
      confirmPassword: z.string().min(1, t('auth.passwordTip')),
      email: z.string().min(1, t('auth.emailTip')).email(t('validation.email')),
      id: z.string().min(1, t('auth.usernameTip')),
      name: z.string().min(1, t('auth.registerPage.nameRequired')),
      password: passwordPolicySchema(group.value),
      phone: z.string().min(1, t('auth.phoneTip')),
    })
    .refine((data) => data.password === data.confirmPassword, {
      message: t('auth.passwordAgainTip'),
      path: ['confirmPassword'],
    });

const form = useZodForm(schema, {
  confirmPassword: '',
  email: '',
  id: '',
  name: '',
  password: '',
  phone: '',
});

const emailCode = ref('');
const phoneCode = ref('');
const emailVerifyId = ref('');
const phoneVerifyId = ref('');

const captchaRef = ref<InstanceType<typeof Captcha> | null>(null);
const captchaId = ref('');
const captchaCode = ref('');

const loading = ref(false);

function goLogin() {
  if (props.isPreview) return;
  const requested = typeof route.params.groupName === 'string' ? route.params.groupName : null;
  void router.push(requested
    ? { name: 'LoginGroup', params: { groupName: requested } }
    : { name: 'Login' });
}

/** 发送邮箱 / 短信验证码，返回后端下发的验证码 Id（提交注册时回传） */
async function handleResend(
  captchaIdValue: string,
  captchaCodeValue: string,
  type: string,
): Promise<string> {
  if (props.isPreview || loading.value) return '';
  const destination = type === 'Email' ? form.model.email : form.model.phone;
  const { mfaEnableId } = await sendVerificationCodeApi({
    applicationId: application.value?.id,
    authType: type,
    captchaCode: captchaCodeValue,
    captchaId: captchaIdValue,
    destination,
    purpose: 'Register',
  });
  if (!mfaEnableId) {
    message.error(t('validation.codeSendFailed'));
    return '';
  }
  if (type === 'Email') {
    emailVerifyId.value = mfaEnableId;
    emailCode.value = '';
  } else {
    phoneVerifyId.value = mfaEnableId;
    phoneCode.value = '';
  }
  return mfaEnableId;
}

/** zod 只覆盖基础字段，验证码是否必填取决于应用是否开通了对应提供商 */
function validateAll(): boolean {
  if (!form.validate()) return false;

  const extra: Record<string, string> = {};
  if (emailProvider.value && !emailCode.value) {
    extra.emailVerifyCode = t('auth.registerPage.emailCodeRequired');
  }
  if (smsProvider.value && !phoneCode.value) {
    extra.phoneVerifyCode = t('auth.registerPage.phoneCodeRequired');
  }
  if (Object.keys(extra).length > 0) {
    form.errors.value = { ...form.errors.value, ...extra };
    return false;
  }
  return true;
}

async function doRegister() {
  if (props.isPreview || loading.value) return;
  if (!application.value) {
    message.error(t('auth.registerPage.groupNoDefaultApplication'));
    return;
  }

  loading.value = true;
  try {
    await registerApi({
      captchaId: captchaId.value,
      code: captchaCode.value,
      email: form.model.email,
      emailVerifyCode: emailCode.value,
      emailVerifyId: emailVerifyId.value,
      groupName: groupName.value,
      id: form.model.id,
      name: form.model.name,
      password: form.model.password,
      phone: form.model.phone,
      phoneVerifyCode: phoneCode.value,
      phoneVerifyId: phoneVerifyId.value,
    });
    message.success(t('auth.registerSuccess'));
    await router.push({ name: 'LoginGroup', params: { groupName: groupName.value } });
  } catch {
    // 请求层已提示；再次提交时重新取验证码。
  } finally {
    captchaCode.value = '';
    captchaId.value = '';
    loading.value = false;
  }
}

async function handleSubmit() {
  if (props.isPreview) {
    message.info(t('auth.registerPage.previewNoSubmit'));
    return;
  }
  if (loading.value) return;
  if (!validateAll()) return;

  // 应用配置了验证码提供商：先完成验证码再提交
  if (captchaProvider.value) {
    captchaRef.value?.showPopupCaptcha(() => void doRegister(), {});
    return;
  }

  await doRegister();
}

onMounted(async () => {
  if (props.isPreview) {
    groupName.value = props.previewGroupName || 'built-in';
    loadingGroup.value = false;
    if (!props.previewApplication) loadError.value = t('auth.registerPage.previewMissingApplication');
    return;
  }

  const requested = typeof route.params.groupName === 'string' ? route.params.groupName : undefined;
  groupName.value = requested ?? 'built-in';

  try {
    const loaded = await authStore.loadGroupApplication(requested);
    group.value = loaded;
    if (!loaded?.defaultApplication) {
      loadError.value = t('auth.registerPage.groupNoDefaultApplication');
      return;
    }
    groupName.value = loaded.name || groupName.value;
  } catch {
    loadError.value = t('auth.registerPage.groupLoadFailed');
  } finally {
    loadingGroup.value = false;
  }
});
</script>

<template>
  <div class="register">
    <div class="register__head">
      <h1 class="register__title">{{ t('page.register') }}</h1>
    </div>

    <div v-if="loadingGroup" class="register__loading">
      <NSpin size="large" />
    </div>

    <NResult
      v-else-if="loadError"
      status="error"
      :title="t('auth.registerPage.loadErrorTitle')"
      :description="loadError"
    >
      <template v-if="!props.isPreview" #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <NResult
      v-else-if="group?.disableSignup"
      status="error"
      :title="t('auth.registerPage.signupDisabledTitle')"
      :description="t('auth.registerPage.signupDisabledDesc')"
    >
      <template #footer>
        <NButton @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
      </template>
    </NResult>

    <template v-else>
      <NForm :model="form.model" class="register__form" label-placement="top" @submit.prevent @keyup.enter="handleSubmit">
        <NFormItem
          :feedback="form.feedback('id')"
          :show-label="false"
          :validation-status="form.status('id')"
        >
          <NInput
            v-model:value="form.model.id"
            :placeholder="t('auth.username')"
            :size="config.form.inputSize"
            :style="inputStyle"
            @update:value="form.clearError('id')"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('name')"
          :show-label="false"
          :validation-status="form.status('name')"
        >
          <NInput
            v-model:value="form.model.name"
            :size="config.form.inputSize"
            :style="inputStyle"
            :placeholder="t('auth.registerPage.namePlaceholder')"
            @update:value="form.clearError('name')"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('password')"
          :show-label="false"
          :validation-status="form.status('password')"
          path="password"
          :rule="passwordRule"
        >
          <NInput
            v-model:value="form.model.password"
            :placeholder="t('auth.password')"
            :size="config.form.inputSize"
            :style="inputStyle"
            show-password-on="mousedown"
            type="password"
            @update:value="form.clearError('password')"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('confirmPassword')"
          :show-label="false"
          :validation-status="form.status('confirmPassword')"
        >
          <NInput
            v-model:value="form.model.confirmPassword"
            :placeholder="t('auth.confirmPassword')"
            :size="config.form.inputSize"
            :style="inputStyle"
            show-password-on="mousedown"
            type="password"
            @update:value="form.clearError('confirmPassword')"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('email')"
          :show-label="false"
          :validation-status="form.status('email')"
        >
          <NInput
            v-model:value="form.model.email"
            :placeholder="t('auth.emailTip')"
            :size="config.form.inputSize"
            :style="inputStyle"
            @update:value="form.clearError('email')"
          />
        </NFormItem>

        <NFormItem
          v-if="emailProvider"
          :feedback="form.feedback('emailVerifyCode')"
          :show-label="false"
          :validation-status="form.status('emailVerifyCode')"
        >
          <SendCode
            v-model:code="emailCode"
            :application-id="application?.id"
            :captcha-provider="captchaProvider ?? undefined"
            :disable-destination="true"
            :disable-send="props.isPreview || loading"
            :resend="handleResend"
            :size="config.form.inputSize"
            type="Email"
          />
        </NFormItem>

        <NFormItem
          :feedback="form.feedback('phone')"
          :show-label="false"
          :validation-status="form.status('phone')"
        >
          <PhoneInput
            v-model:value="form.model.phone"
            :size="config.form.inputSize"
            @update:value="form.clearError('phone')"
          />
        </NFormItem>

        <NFormItem
          v-if="smsProvider"
          :feedback="form.feedback('phoneVerifyCode')"
          :show-label="false"
          :validation-status="form.status('phoneVerifyCode')"
        >
          <SendCode
            v-model:code="phoneCode"
            :application-id="application?.id"
            :captcha-provider="captchaProvider ?? undefined"
            :disable-destination="true"
            :disable-send="props.isPreview || loading"
            :resend="handleResend"
            :size="config.form.inputSize"
            type="SMS"
          />
        </NFormItem>

        <NButton
          :block="config.form.buttonBlock"
          :disabled="props.isPreview"
          :loading="loading"
          :size="config.form.buttonSize"
          :style="buttonStyle"
          :type="config.form.buttonType"
          @click="handleSubmit"
        >
          {{ t('auth.register') }}
        </NButton>
      </NForm>

      <Captcha
        v-if="!props.isPreview && captchaProvider"
        ref="captchaRef"
        v-model:captcha-id="captchaId"
        v-model:value="captchaCode"
        :application-id="application?.id"
        :provider="captchaProvider"
      />

      <div class="register__links">
        <span>{{ t('auth.registerPage.haveAccount') }}</span>
        <span v-if="props.isPreview">{{ t('auth.backToLogin') }}</span>
        <RouterLink v-else :to="`/auth/login/${groupName}`">
          {{ t('auth.backToLogin') }}
        </RouterLink>
      </div>
    </template>
  </div>
</template>

<style lang="scss" scoped>
.register {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.register__head {
  text-align: center;
}

.register__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.register__loading {
  display: flex;
  justify-content: center;
  padding: 48px 0;
}

.register__form {
  display: flex;
  flex-direction: column;
}

.register__links {
  display: flex;
  justify-content: center;
  gap: 4px;
  color: var(--app-text-muted);
  font-size: 12px;

  a {
    color: var(--app-text);
    text-decoration: underline;
  }
}
</style>
