<script lang="ts" setup>
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from 'vue';

import { NButton, NFlex, NInput, NModal, NSpin } from 'naive-ui';

import { getCaptchaApi } from '@/api';
import { t } from '@/locales';
import { usePreferencesStore } from '@/stores/preferences';
import { loadScript } from '@/utils/captcha';
import { toast } from '@/utils/toast';

/**
 * 多形态验证码：
 * - 默认图形验证码：弹窗内输入 + 图片刷新
 * - 第三方行为验证码：阿里云 / Cloudflare Turnstile / hCaptcha / reCAPTCHA v2 / 腾讯验证码
 *
 * 父组件通过 ref 调用 showPopupCaptcha(callback, params)，验证成功后回调 (params, true)。
 */
const props = withDefaults(
  defineProps<{
    applicationId?: number;
    placeholder?: string;
    provider?: null | Record<string, any>;
  }>(),
  {
    applicationId: undefined,
    placeholder: undefined,
    provider: null,
  },
);

const value = defineModel<string>('value', { default: '' });
const captchaId = defineModel<string>('captchaId', { default: '' });

const preferences = usePreferencesStore();

const captchaImg = ref('');
const captchaLoading = ref(false);
const showModal = ref(false);

// 图片按显示高度向后端取图，避免把高分辨率验证码压缩到小尺寸后字迹发糊。
const CAPTCHA_IMAGE_HEIGHT = 52;
const captchaInputThemeOverrides = {
  fontSizeLarge: '18px',
  heightLarge: `${CAPTCHA_IMAGE_HEIGHT}px`,
};

// 同页可有多个实例，第三方 SDK 还会记住挂载节点；每次重开用全新的节点与 ID。
const captchaInstanceId = useId();
const mountId = ref(captchaInstanceId);
const divId = computed(() => `captcha-${mountId.value}`);
const divIdModal = computed(() => `captcha-modal-${mountId.value}`);

const subType = () => props.provider?.subType as string | undefined;

/** 图形验证码（弹窗内输入）还是第三方行为验证码（弹窗内渲染 SDK 挂件） */
const isImageCaptcha = computed(() => {
  const type = subType();
  return !type || type === 'Default';
});

// 关闭、切换渠道或离开页面后，旧请求和 SDK 的迟到回调不能提交下一次操作。
let attempt = 0;
let onAnswer: ((code: string, id: string) => void) | undefined;

function closePopup() {
  attempt++;
  onAnswer = undefined;
  showModal.value = false;
  captchaLoading.value = false;
}

watch([() => props.applicationId, () => props.provider], closePopup);
onBeforeUnmount(closePopup);

/** 打开验证码；验证通过后以 (params, true) 回调 authFunc */
function showPopupCaptcha(
  func: (params: any, jump?: boolean) => void,
  params: Record<string, any>,
) {
  if (!props.provider || showModal.value || captchaLoading.value) return;
  attempt++;
  mountId.value = `${captchaInstanceId}-attempt-${attempt}`;
  onAnswer = (code, id) => func({ ...params, captchaId: id, code }, true);
  value.value = '';
  captchaId.value = '';
  if (subType() === 'Aliyun' || subType() === 'TencentTsec') {
    void createCaptchaInstance();
    return;
  }
  showModal.value = true;
  if (isImageCaptcha.value) void refetchCaptcha();
}

function finish(code: string, id: string) {
  if (!onAnswer || !code || !id) return;
  const callback = onAnswer;
  closePopup();
  captchaId.value = id;
  value.value = code;
  callback(code, id);
}

async function refetchCaptcha(): Promise<void> {
  // 每次打开时取新图，提交完或未配置提供商时不在后台预取。
  if (!showModal.value || !props.provider || !isImageCaptcha.value || captchaLoading.value) return;
  const current = attempt;
  captchaLoading.value = true;
  captchaImg.value = '';
  captchaId.value = '';
  value.value = '';
  try {
    const info = await getCaptchaApi({
      applicationId: props.applicationId,
      height: CAPTCHA_IMAGE_HEIGHT,
    });
    if (current !== attempt) return;
    if (!info?.captchaId || !info.captchaImg) {
      toast.error(t('validation.captchaUnavailable'));
      return;
    }
    captchaId.value = info.captchaId;
    captchaImg.value = `data:image/png;base64,${info.captchaImg}`;
  } catch {
    // 请求层已提示，弹窗内保留换图重试入口。
  } finally {
    if (current === attempt) captchaLoading.value = false;
  }
}

async function createCaptchaInstance() {
  if (!onAnswer || isImageCaptcha.value || captchaLoading.value) return;
  const current = attempt;
  captchaLoading.value = true;
  const provider = props.provider ?? {};
  const win = window as any;
  const theme = preferences.isDark ? 'dark' : 'light';
  const fail = () => {
    if (current !== attempt) return;
    closePopup();
    toast.error(t('validation.captchaUnavailable'));
  };
  const accept = (token?: string, id = '-') => {
    if (current !== attempt) return;
    if (token) finish(token, id);
    else fail();
  };

  try {
    switch (subType()) {
      case 'Aliyun': {
        // 登录页的 provider 在挂载后才返回；加载脚本前读取最新的前缀。
        win.AliyunCaptchaConfig = { prefix: provider.authEndpoint, region: 'cn' };
        await nextTick();
        if (current !== attempt) return;
        await loadScript(
          'https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js',
          () => typeof win.initAliyunCaptcha === 'function',
        );
        if (current !== attempt) return;
        await win.initAliyunCaptcha({
          SceneId: provider.sceneId,
          element: `#${divId.value}`,
          // 初始化函数可能早于 getInstance 返回；只在收到本次实例时弹出。
          async getInstance(instance: { show: () => void }) {
            if (current !== attempt) return;
            try {
              await instance.show();
            } catch {
              fail();
            }
          },
          mode: 'popup',
          onClose: () => {
            if (current === attempt) closePopup();
          },
          onError: fail,
          slideStyle: { height: 40, width: 360 },
          success: (token: string) => accept(token),
        });
        return;
      }
      case 'Cloudflare': {
        await loadScript(
          'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
          () => typeof win.turnstile?.render === 'function',
        );
        if (current !== attempt) return;
        win.turnstile.render(`#${divIdModal.value}`, {
          callback: (token: string) => accept(token),
          'error-callback': fail,
          sitekey: provider.clientId,
          size: 'flexible',
          theme,
        });
        return;
      }
      case 'HCaptcha': {
        await loadScript(
          'https://js.hcaptcha.com/1/api.js',
          () => typeof win.hcaptcha?.render === 'function',
        );
        if (current !== attempt) return;
        const widgetId = win.hcaptcha.render(divIdModal.value, {
          sitekey: provider.clientId,
          theme,
        });
        captchaLoading.value = false;
        const result = await win.hcaptcha.execute(widgetId, { async: true });
        accept(result?.response, result?.key || '-');
        return;
      }
      case 'ReCaptchaV2': {
        await loadScript(
          'https://www.google.com/recaptcha/api.js',
          () => typeof win.grecaptcha?.ready === 'function',
        );
        if (current !== attempt) return;
        await new Promise<void>((resolve) => win.grecaptcha.ready(resolve));
        if (current !== attempt) return;
        win.grecaptcha.render(divIdModal.value, {
          callback: (token: string) => accept(token),
          'error-callback': fail,
          sitekey: provider.clientId,
          theme,
        });
        return;
      }
      case 'TencentTsec': {
        await loadScript(
          'https://turing.captcha.qcloud.com/TJCaptcha.js',
          () => typeof win.TencentCaptcha === 'function',
        );
        if (current !== attempt) return;
        const captcha = new win.TencentCaptcha(
          provider.authEndpoint,
          (res: { randstr?: string; ticket?: string }) => {
            if (current !== attempt) return;
            if (!res?.ticket) closePopup();
            else accept(res.ticket, res.randstr || '-');
          },
          { enableDarkMode: preferences.isDark },
        );
        await captcha.show();
        return;
      }
      default:
        fail();
    }
  } catch {
    fail();
  } finally {
    if (current === attempt) captchaLoading.value = false;
  }
}

defineExpose({ refetchCaptcha, showPopupCaptcha });
</script>

<template>
  <div class="captcha">
    <div :id="divId" :key="divId"></div>

    <NModal
      :show="showModal"
      preset="dialog"
      :title="t('auth.captcha')"
      @after-enter="createCaptchaInstance"
      @update:show="closePopup"
    >
      <div class="captcha__body">
        <NFlex v-if="isImageCaptcha" align="center" class="captcha__form" :wrap="false">
          <NInput
            v-model:value="value"
            class="captcha__input"
            :placeholder="placeholder || t('auth.captcha')"
            size="large"
            :theme-overrides="captchaInputThemeOverrides"
          />
          <img
            v-if="captchaImg"
            class="captcha__image"
            :src="captchaImg"
            :alt="t('auth.captchaRefresh')"
            :style="{ height: `${CAPTCHA_IMAGE_HEIGHT}px` }"
            :title="t('auth.captchaRefresh')"
            @click="refetchCaptcha"
          />
          <NButton v-else-if="!captchaLoading" @click="refetchCaptcha">
            {{ t('auth.captchaRefresh') }}
          </NButton>
        </NFlex>
        <NSpin v-if="captchaLoading" size="large" />
        <div :id="divIdModal" :key="divIdModal"></div>
      </div>

      <!-- 图形验证码：确认按钮；第三方验证码：只留取消（挂件回调即完成，避免出现点不动的“确定”） -->
      <template v-if="isImageCaptcha" #action>
        <NButton
          :disabled="captchaLoading || !captchaImg || !captchaId || !value"
          type="primary"
          @click="finish(value, captchaId)"
        >
          {{ t('common.confirm') }}
        </NButton>
      </template>
      <template v-else #action>
        <NButton @click="closePopup">
          {{ t('common.cancel') }}
        </NButton>
      </template>
    </NModal>
  </div>
</template>

<style lang="scss" scoped>
/* 阿里云验证码弹窗的暗色适配（挂件内部用固定浅色，需要覆盖） */
:global(#aliyunCaptcha-window-popup) {
  background-color: var(--app-card-bg) !important;
}

:global(#aliyunCaptcha-sliding-text-box) {
  background-color: var(--app-hover-bg) !important;
}

:global(#aliyunCaptcha-sliding-slider) {
  background-color: var(--app-border-strong) !important;
}

:global(#aliyunCaptcha-sliding-text) {
  color: var(--app-text) !important;
}

.captcha {
  width: 100%;
  text-align: center;
}

.captcha__body {
  display: flex;
  min-height: 52px;
  align-items: center;
  justify-content: center;
  gap: 8px;
}

.captcha__form {
  width: 100%;
}

.captcha__input {
  flex: 1 1 140px;
  min-width: 0;
}

.captcha__image {
  flex: 0 0 auto;
  width: auto;
  max-width: 55%;
  object-fit: contain;
  border: 1px solid var(--app-border);
  border-radius: 6px;
  background: #fff;
  cursor: pointer;
  transition:
    border-color 0.2s ease,
    box-shadow 0.2s ease;
}

.captcha__image:hover {
  border-color: var(--app-border-strong);
  box-shadow: var(--app-shadow-sm);
}
</style>
