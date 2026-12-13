<script lang="ts" setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue';
import { useRouter } from 'vue-router';

import {
  NButton,
  NCheckbox,
  NDivider,
  NForm,
  NFormItem,
  NResult,
  useMessage,
} from 'naive-ui';

import { sendVerificationCodeApi } from '@/api';
import SendCode from '@/components/SendCode.vue';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'MfaVerify' });

/**
 * MFA 二次验证：验证方式与首选方式来自 authStore.mfaVerifyRequest，
 * 提交时复用 authStore.paramsCache / oAuthParmsCache 重新走 authLogin。
 */
const authStore = useAuthStore();
const router = useRouter();
const message = useMessage();

const MFA_METHOD_LABEL_KEYS: Record<string, string> = {
  Email: 'auth.mfaPage.methodEmail',
  RecoveryCode: 'auth.mfaPage.methodRecoveryCode',
  SMS: 'auth.mfaPage.methodSms',
  TOTP: 'auth.mfaPage.methodTotp',
};

const request = computed(() => authStore.mfaVerifyRequest);
const application = computed(() => authStore.loginApplication);

const curType = ref('');
const code = ref('');
const trustMfa = ref(false);
const verifyCodeIds = reactive(new Map<string, string>());
const verifying = ref(false);

watch(() => request.value?.mfaVerifyId, () => {
  curType.value = request.value?.preferredMfa || request.value?.avaliableMfa?.[0] || '';
  verifyCodeIds.clear();
  code.value = '';
  trustMfa.value = false;
}, { immediate: true });

const alternativeMethods = computed(() =>
  (request.value?.avaliableMfa ?? []).filter((item) => item !== curType.value),
);

/**
 * 旧版只有在验证方式不是 TOTP、且验证码提供商为 Default 子类型时才自行调用
 * getCaptcha 拉取图形验证码；这里把图形验证码的拉取 / 刷新交给 Captcha 组件
 * （SendCode 内部已内嵌），只负责在 TOTP / 救援代码方式下不启用验证码。
 */
const captchaProvider = computed(() => {
  const provider = (application.value?.providers ?? []).find(
    (item) => item.type === 'Captcha',
  );
  if (!provider) return undefined;
  if (curType.value === 'TOTP' || curType.value === 'RecoveryCode') return undefined;
  return provider;
});

function methodLabel(method: string): string {
  const key = MFA_METHOD_LABEL_KEYS[method];
  return key ? t(key) : method;
}

function goLogin() {
  if (verifying.value) return;
  const groupName = authStore.paramsCache?.groupName || 'built-in';
  const type = authStore.paramsCache?.type;
  // 只恢复原登录页的查询参数，不回填登录表单、验证码或第三方断言。
  const query = { ...authStore.oAuthParmsCache };
  const client = query.client_id;
  if ((type === 'saml' || type === 'cas') && typeof client === 'string' && client) {
    // 提交时已将路径中的群组后缀拆掉。OAuth 则必须原样保留 client_id。
    const clientId = groupName === 'built-in' ? client : `${client}-${groupName}`;
    delete query.client_id;
    void router.replace({
      name: type === 'saml' ? 'SamlLogin' : 'CasLogin',
      params: { clientId },
      query,
    });
    return;
  }
  void router.replace({ name: 'LoginGroup', params: { groupName }, query });
}

// 包括浏览器后退；不重置已登录用户、协议授权确认回调或应用信息。
onBeforeUnmount(() => {
  authStore.paramsCache = null;
  authStore.oAuthParmsCache = null;
  authStore.mfaVerifyRequest = null;
});

/** 只清空输入；旧渠道的发码记录在本次 MFA 挑战内仍然有效。 */
function switchMethod(method: string) {
  if (method === curType.value || verifying.value) return;
  curType.value = method;
  code.value = '';
}

/** 发送邮箱 / 短信验证码；verifyId 为 MFA 挑战 Id（登录时缓存的 captchaId） */
async function handleResend(captchaId: string, captchaCode: string, method: string) {
  if (method !== curType.value || (method !== 'Email' && method !== 'SMS')) return false;
  const verifyId = authStore.paramsCache?.captchaId;
  if (!verifyId) {
    message.error(t('auth.mfaPage.contextExpired'));
    return false;
  }
  const { mfaEnableId } = await sendVerificationCodeApi({
    applicationId: application.value?.id,
    authType: method,
    captchaCode,
    captchaId,
    purpose: 'Mfa',
    verifyId,
  });
  if (verifyId !== authStore.paramsCache?.captchaId) return false;
  if (!mfaEnableId) {
    message.error(t('validation.codeSendFailed'));
    return false;
  }
  // 发送期间可能已经切换渠道：只更新原渠道，失败时也不覆盖旧 ID。
  verifyCodeIds.set(method, mfaEnableId);
  if (method === curType.value) code.value = '';
  return mfaEnableId;
}

async function handleVerify() {
  if (verifying.value) return;
  if (!curType.value) {
    message.error(t('auth.mfaPage.noMethod'));
    return;
  }
  if (!code.value) {
    message.warning(t('auth.mfaPage.codeRequired'));
    return;
  }
  const verifyCodeId = verifyCodeIds.get(curType.value) ?? '';
  if ((curType.value === 'Email' || curType.value === 'SMS') && !verifyCodeId) {
    message.warning(t('auth.mfaPage.requestCodeFirst'));
    return;
  }

  const params = authStore.paramsCache;
  if (!params) {
    message.error(t('auth.mfaPage.contextExpired'));
    return;
  }

  verifying.value = true;
  try {
    await authStore.authLogin({
      ...params,
      code: code.value,
      password: verifyCodeId,
      loginMethod: curType.value,
      trustMfa: trustMfa.value,
    }, authStore.oAuthParmsCache ?? {});
  } catch {
    // 不丢弃邮件或短信发码记录，仅清除本次失败的动态口令。
    if (curType.value === 'TOTP') code.value = '';
  } finally {
    verifying.value = false;
  }
}
</script>

<template>
  <div class="mfa">
    <NResult
      v-if="!request"
      status="error"
      :title="t('auth.mfaPage.expiredTitle')"
      :description="t('auth.mfaPage.expiredDesc')"
    />

    <template v-else>
      <div class="mfa__head">
        <h1 class="mfa__title">{{ t('auth.mfaTitle') }}</h1>
        <p class="mfa__subtitle">
          {{ t('auth.mfaPage.currentMethod', { method: methodLabel(curType) }) }}
        </p>
      </div>

      <NForm class="mfa__form" label-placement="top" @submit.prevent @keyup.enter="handleVerify">
        <NFormItem :show-label="false">
          <SendCode
            :key="request.mfaVerifyId"
            class="mfa__code"
            v-model:code="code"
            :application-id="application?.id"
            :captcha-provider="captchaProvider"
            :disable-destination="true"
            :disable-send="verifying"
            :resend="handleResend"
            size="large"
            :type="curType"
          />
        </NFormItem>
      </NForm>

      <NCheckbox v-model:checked="trustMfa">{{ t('auth.trustMfa') }}</NCheckbox>

      <NButton
        :loading="verifying || authStore.loginLoading"
        block
        size="large"
        type="primary"
        @click="handleVerify"
      >
        {{ t('auth.mfaVerify') }}
      </NButton>

      <template v-if="alternativeMethods.length > 0">
        <NDivider />
        <div class="mfa__switch">
          <span class="mfa__switch-title">{{ t('auth.useAnotherMfa') }}</span>
          <div class="mfa__switch-list">
            <NButton
              v-for="item in alternativeMethods"
              :key="item"
              :disabled="verifying"
              text
              type="primary"
              @click="switchMethod(item)"
            >
              {{ t('auth.mfaPage.useMethod', { method: methodLabel(item) }) }}
            </NButton>
          </div>
        </div>
      </template>
    </template>

    <NButton :disabled="verifying" @click="goLogin">{{ t('auth.backToLogin') }}</NButton>
  </div>
</template>

<style lang="scss" scoped>
.mfa {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.mfa__head {
  text-align: center;
}

.mfa__title {
  margin: 0;
  color: var(--app-text);
  font-size: 20px;
  font-weight: 600;
}

.mfa__subtitle {
  margin: 6px 0 0;
  color: var(--app-text-muted);
  font-size: 12px;
}

.mfa__form {
  display: flex;
  flex-direction: column;
}

.mfa__code {
  width: 100%;
  min-width: 0;
}

.mfa__switch {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.mfa__switch-title {
  color: var(--app-text-muted);
  font-size: 12px;
}

.mfa__switch-list {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}
</style>
