<script lang="ts" setup>
import type { CountdownProps, StepsProps } from 'naive-ui';

import { computed, ref } from 'vue';
import { useRoute } from 'vue-router';

import {
  NAlert,
  NButton,
  NCountdown,
  NFlex,
  NInput,
  NInputOtp,
  NQrCode,
  NSpace,
  NStep,
  NSteps,
  useMessage,
} from 'naive-ui';

import { enableMfaApi, enableMfaSetupApi } from '@/api';
import AppPage from '@/components/AppPage.vue';
import VerifyUserPanel from '@/components/VerifyUserPanel.vue';
import { t } from '@/locales';
import { useAuthStore } from '@/stores/auth';

defineOptions({ name: 'EnableMfa' });

/** 校验接口返回体：启用成功时带回一次性恢复代码 */

/**
 * 启用 MFA：身份验证 → 验证 MFA（TOTP 展示二维码 / 邮件短信发码）→ 展示一次性恢复代码。
 * 启用成功后后端会吊销全部会话，点击完成后退出到登录页。
 */
const route = useRoute();
const authStore = useAuthStore();
const message = useMessage();

const mfaType = computed(() => String(route.params.mfaType ?? ''));
const validMfaType = computed(() => ['Email', 'SMS', 'TOTP'].includes(mfaType.value));
const mfaLabel = computed(() => {
  if (mfaType.value === 'TOTP') return t('account.mfa.typeTotp');
  return mfaType.value === 'Email' ? t('account.mfa.typeEmail') : t('account.mfa.typeSms');
});

const currentStep = ref(1);
const stepStatus = ref<StepsProps['status']>('process');
const loading = ref(false);

const curVerifyId = ref('');
const mfaEnableId = ref('');
const totpUri = ref('');
const totpSecret = ref('');
const recoveryCode = ref('');
const otpValue = ref<string[]>([]);

const countdownActive = ref(false);
const countdownDuration = ref(60_000);

const otpComplete = computed(() => otpValue.value.join('').length >= 6);


const countRender: CountdownProps['render'] = (data) =>
  ` (${String(data.minutes * 60 + data.seconds).padStart(2, '0')}s)`;

function handleCountdownFinish() {
  countdownActive.value = false;
}

async function handleVerifiedUser(verifyId: string) {
  if (loading.value || currentStep.value !== 1) return;
  curVerifyId.value = verifyId;
  await setupMfa();
}

function restartVerification() {
  curVerifyId.value = '';
  mfaEnableId.value = '';
  totpUri.value = '';
  totpSecret.value = '';
  otpValue.value = [];
  countdownActive.value = false;
  currentStep.value = 1;
}

/** 初始化 MFA 绑定；邮件 / 短信场景重复调用即为重新发送验证码 */
async function setupMfa() {
  if (loading.value) return;
  if (!curVerifyId.value) {
    message.error(t('account.validation.verifyExpired'));
    return;
  }

  loading.value = true;
  try {
    const res = await enableMfaSetupApi({
      cacheOptionId: curVerifyId.value,
      requestValue: mfaType.value,
    });
    if (typeof res?.mfaEnableId !== 'string' || !res.mfaEnableId) {
      message.error(t('error.requestFailed'));
      return;
    }

    totpUri.value = typeof res.totpUri === 'string' ? res.totpUri : '';
    totpSecret.value = res.secret ?? '';
    mfaEnableId.value = res.mfaEnableId;
    otpValue.value = [];
    currentStep.value = 2;
    stepStatus.value = 'process';
    countdownDuration.value = 60_000;
    countdownActive.value = mfaType.value !== 'TOTP';
  } catch {
    // 发码所需的身份票据可能先于验证码过期。重发失败仍可提交原挑战。
  } finally {
    loading.value = false;
  }
}

async function handleOtpFinish() {
  if (loading.value) return;
  const code = otpValue.value.join('');
  if (code.length < 6) {
    message.error(t('account.validation.codeIncomplete'));
    return;
  }

  loading.value = true;
  try {
    const res = await enableMfaApi({
      authType: mfaType.value,
      cacheOptionId: mfaEnableId.value,
      requestValue: code,
    });
    recoveryCode.value = res?.recoveryCode ?? '';
    currentStep.value = 3;
    stepStatus.value = 'finish';
    countdownActive.value = false;
  } catch {
    message.error(t('account.validation.verifyFailed'));
    otpValue.value = [];
  } finally {
    loading.value = false;
  }
}

async function copyText(content: string, tip: string) {
  try {
    await navigator.clipboard.writeText(content);
    message.success(tip);
  } catch {
    message.error(t('account.mfa.copyFailed'));
  }
}

/** 启用 MFA 会吊销全部会话，完成后退出到登录页 */
async function handleFinish() {
  await authStore.logoutLocal(false);
}
</script>

<template>
  <AppPage :title="t('account.mfa.pageTitle')">
    <div class="mfa">
      <NAlert v-if="!validMfaType" type="error" :bordered="false">
        {{ t('account.mfa.invalidType') }}
      </NAlert>

      <section v-else class="app-card mfa__card">
        <NSteps :current="currentStep" size="small" :status="stepStatus">
          <NStep
            :description="t('account.mfa.stepVerifyDesc')"
            :title="t('account.mfa.stepVerifyTitle')"
          />
          <NStep :description="t('account.mfa.stepMfaDesc')" :title="t('account.mfa.stepMfaTitle')" />
          <NStep
            :description="t('account.mfa.stepRecoveryDesc')"
            :title="t('account.mfa.stepRecoveryTitle')"
          />
        </NSteps>

        <div class="mfa__body">
          <VerifyUserPanel
            v-if="currentStep === 1"
            type="MFA"
            @after-verify-user="handleVerifiedUser"
          />

          <template v-else-if="currentStep === 2">
            <div class="mfa__title">{{ t('account.mfa.verifyTitle', { type: mfaLabel }) }}</div>

            <template v-if="mfaType === 'TOTP'">
              <div class="mfa__qr">
                <NQrCode v-if="totpUri" :size="200" :value="totpUri" />
              </div>
              <NFlex align="center" :size="8">
                <NInput :value="totpSecret" readonly />
                <NButton secondary @click="copyText(totpSecret, t('account.mfa.secretCopied'))">
                  {{ t('common.copy') }}
                </NButton>
              </NFlex>
              <p class="app-hint mfa__hint">
                {{ t('account.mfa.totpHint') }}
              </p>
            </template>

            <template v-else>
              <p class="app-hint mfa__hint">
                {{
                  mfaType === 'Email'
                    ? t('account.mfa.codeSentEmail')
                    : t('account.mfa.codeSentPhone')
                }}
              </p>
              <NButton
                :disabled="countdownActive"
                :loading="loading"
                secondary
                type="primary"
                @click="setupMfa"
              >
                {{ t('account.mfa.resendCode') }}
                <NCountdown
                  v-if="countdownActive"
                  :active="countdownActive"
                  :duration="countdownDuration"
                  :on-finish="handleCountdownFinish"
                  :render="countRender"
                />
              </NButton>
            </template>

            <NInputOtp v-model:value="otpValue" :disabled="loading" @finish="handleOtpFinish" />

            <NSpace justify="end">
              <NButton :disabled="loading" @click="restartVerification">
                {{ t('account.mfa.reverify') }}
              </NButton>
              <NButton
                :disabled="!otpComplete"
                :loading="loading"
                type="primary"
                @click="handleOtpFinish"
              >
                {{ t('account.mfa.verifyAndEnable') }}
              </NButton>
            </NSpace>
          </template>

          <template v-else>
            <div class="mfa__title">{{ t('account.mfa.enabledTitle') }}</div>

            <template v-if="recoveryCode">
              <p class="app-hint mfa__hint">
                {{ t('account.mfa.recoveryHint') }}
              </p>
              <p class="mfa__recovery">{{ recoveryCode }}</p>
              <NButton secondary @click="copyText(recoveryCode, t('account.mfa.recoveryCopied'))">
                {{ t('account.mfa.copyRecoveryCode') }}
              </NButton>
            </template>
            <p v-else class="app-hint mfa__hint">
              {{ t('account.mfa.recoveryMissingHint') }}
            </p>

            <NButton block type="primary" @click="handleFinish">
              {{ t('account.mfa.done') }}
            </NButton>
          </template>
        </div>
      </section>
    </div>
  </AppPage>
</template>

<style lang="scss" scoped>
.mfa {
  display: flex;
  justify-content: center;
  padding-top: 16px;
}

.mfa__card {
  display: flex;
  width: 100%;
  max-width: 640px;
  flex-direction: column;
  gap: 20px;
  padding: 24px;
}

.mfa__body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.mfa__title {
  color: var(--app-text);
  font-size: 15px;
  font-weight: 600;
}

.mfa__qr {
  display: flex;
  justify-content: center;
  padding: 8px 0;

  img {
    width: 200px;
    height: 200px;
  }
}

.mfa__hint {
  margin: 0;
  line-height: 1.6;
}

.mfa__recovery {
  margin: 0;
  padding: 12px;
  border: 1px dashed var(--app-border-strong);
  border-radius: 8px;
  background-color: var(--app-hover-bg);
  color: var(--app-text);
  font-family: ui-monospace, sfmono-regular, menlo, monospace;
  font-size: 13px;
  text-align: center;
  word-break: break-all;
}
</style>
