<script lang="ts" setup>
import type { CountdownProps } from 'naive-ui';

import { computed, reactive, ref, watch } from 'vue';

import { NButton, NCountdown, NFlex, NInput, NInputOtp } from 'naive-ui';

import Captcha from '@/components/Captcha.vue';
import PhoneInput from '@/components/PhoneInput.vue';
import { t } from '@/locales';

/**
 * 验证码输入 + 发送按钮（内嵌图形/行为验证码）。
 * 发送动作由父级通过 resend(captchaId, captchaCode, type) 注入，组件本身不碰业务。
 */
const props = withDefaults(
  defineProps<{
    applicationId?: number;
    beforeSend?: () => boolean;
    captchaProvider?: Record<string, any>;
    disableCodeInput?: boolean;
    disableDestination?: boolean;
    disableSend?: boolean;
    resend: (captchaId: string, captchaCode: string, type: string) => Promise<unknown>;
    size?: 'large' | 'medium' | 'small';
    type?: string;
  }>(),
  {
    applicationId: undefined,
    captchaProvider: undefined,
    disableCodeInput: false,
    disableDestination: false,
    disableSend: false,
    size: 'medium',
    type: 'Email',
  },
);

const code = defineModel<string>('code', { default: '' });
const value = defineModel<string>('value', { default: '' });

// 保留编辑时中间的空格位；父级清空 code 时同步清空六个输入框。
const otpDigits = ref<string[]>([]);
watch([() => props.type, code], ([type, input]) => {
  if (type !== 'TOTP' || !input) otpDigits.value = [];
  else if (input !== otpDigits.value.join('')) otpDigits.value = Array.from(input);
}, { immediate: true });

function updateOtp(items: string[]) {
  otpDigits.value = items;
  code.value = items.join('');
}

// MFA 共用一个 SendCode。切走再切回时按该渠道的截止时间恢复剩余秒数。
const cooldownUntil = reactive(new Map<string, number>());
const sending = reactive(new Set<string>());
const isLoading = computed(() => sending.has(props.type));
const duration = computed(() => Math.max(0, (cooldownUntil.get(props.type) ?? 0) - Date.now()));
const sendDisabled = computed(() =>
  props.disableSend || !props.captchaProvider || isLoading.value || duration.value > 0,
);

const captchaRef = ref<InstanceType<typeof Captcha> | null>(null);
const captchaCode = ref('');
const captchaId = ref('');

const countRender: CountdownProps['render'] = (data) =>
  ` (${(data.minutes * 60 + data.seconds).toString().padStart(2, '0')}s)`;

async function sendCode(type: string) {
  if (type !== props.type || sendDisabled.value) return;
  sending.add(type);
  try {
    const result = await props.resend(captchaId.value, captchaCode.value, type);
    // 有的调用方自行保存校验 ID 并返回 void；显式取消/缺少 ID 时不进入冷却。
    if (result !== false && result !== '') cooldownUntil.set(type, Date.now() + 60_000);
  } catch {
    // 请求层已提示，保留此前的验证记录；下次点发送会重新打开验证码。
  } finally {
    sending.delete(type);
  }
}

function handleResend() {
  if (sendDisabled.value || props.beforeSend?.() === false) return;
  const type = props.type;
  captchaRef.value?.showPopupCaptcha(() => void sendCode(type), {});
}

defineExpose({ captchaCode, captchaId });
</script>

<template>
  <NFlex class="send-code" vertical>
    <template v-if="!disableDestination">
      <PhoneInput v-if="type === 'SMS'" v-model:value="value" :size="size" class="mt-2" />
      <NInput
        v-else-if="type === 'Email'"
        v-model:value="value"
        class="mt-2"
        :placeholder="t('ui.placeholderInput')"
        :size="size"
      />
    </template>

    <div
      v-if="!disableSend && !disableCodeInput && captchaProvider && type !== 'TOTP' && type !== 'RecoveryCode'"
      class="send-code__captcha"
    >
      <Captcha
        :key="type"
        ref="captchaRef"
        v-model:captcha-id="captchaId"
        v-model:value="captchaCode"
        :application-id="applicationId"
        :provider="captchaProvider"
      />
    </div>

    <div v-if="!disableCodeInput" class="send-code__row">
      <NInput
        v-if="type !== 'TOTP'"
        v-model:value="code"
        :placeholder="
          type === 'RecoveryCode'
            ? t('auth.sendCodePanel.recoveryCodePlaceholder')
            : t('auth.sendCodePanel.codePlaceholder')
        "
        :size="size"
      />
      <NInputOtp
        v-if="type === 'TOTP'"
        class="send-code__otp"
        :value="otpDigits"
        @update:value="updateOtp"
      />
      <NButton
        v-if="type !== 'TOTP' && type !== 'RecoveryCode'"
        :disabled="sendDisabled"
        :loading="isLoading"
        :size="size"
        @click="handleResend"
        @keyup.enter.stop
      >
        {{ t('auth.sendCodePanel.send') }}
        <NCountdown
          v-if="duration > 0"
          :key="type"
          active
          :duration="duration"
          :on-finish="() => cooldownUntil.delete(type)"
          :render="countRender"
        />
      </NButton>
    </div>

    <!-- 后端发送验证码时强制要求验证码提供商（mustVerify），没配置时点了必然报错，提前说明 -->
    <div v-if="!captchaProvider && type !== 'TOTP' && type !== 'RecoveryCode'" class="app-hint">
      {{ t('auth.sendCodePanel.noProvider') }}
    </div>
  </NFlex>
</template>

<style lang="scss" scoped>
.send-code__captcha {
  position: relative;
  display: flex;
  width: 100%;
  align-items: center;
}

.send-code__row {
  display: flex;
  width: 100%;
  align-items: center;
  gap: 8px;
}

.send-code__otp {
  margin: 0 auto;
}
</style>
